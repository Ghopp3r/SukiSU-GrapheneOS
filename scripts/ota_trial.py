# SPDX-License-Identifier: GPL-2.0-only
"""Disposable OTA round trip without Magisk. No owner key inputs or release export."""

import os
import secrets
import shutil
import subprocess
import sys

from common import disk, require, run, runner_root, sha, summary
from ota_inputs import tool_name
from ota_layout import (
    CORE,
    DRIVERS,
    DYNAMIC,
    EARLY,
    REPLACED,
    check_avb,
    check_custota_system,
    custota_metadata,
    receipt,
    root_meta,
    unpack_layout,
)
from ota_metadata import compare_targets, custota_offer

TEST_PASS = "EPHEMERAL_OTA_TEST_PASSWORD"


def hosted():
    runner_root()
    workflow = os.environ.get("GITHUB_WORKFLOW")
    require(workflow in ("OTA compatibility", "SukiSU OTA compatibility", "Owner OTA"),
            "Unexpected workflow")
    require(os.environ.get("CHECK_ID", "").isdigit(), "Missing input inspection ID")
    if workflow != "Owner OTA":
        require("GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ,
                "Remove GitHub credentials before starting the trial")


def test_keys(top):
    hosted()
    keys = top / "ephemeral"
    keys.mkdir(mode=0o700)
    os.environ[TEST_PASS] = secrets.token_urlsafe(48)
    password = ["--pass-env-var", TEST_PASS]
    for kind, target in (("mldsa65", "avb.key"), ("rsa4096", "ota.key")):
        run("avbroot", "key", "generate-key", "-t", kind, "-o", keys / target, *password)
    run("avbroot", "key", "encode-avb", "-k", keys / "avb.key", "-o", keys / "avb.pkmd",
        *password)
    run("avbroot", "key", "generate-cert", "-k", keys / "ota.key", "-o", keys / "ota.crt",
        "--subject", "CN=CompatibilityTest", *password)
    require(sha(keys / "ota.crt") != sha(top / "official.crt"), "Test trust domains overlap")
    return keys


def repack(top, bundle, source, installed):
    """Use the authenticated layout. Only replace existing files in their original slots."""
    hosted()
    output = top / "temporary-images"
    output.mkdir()
    shutil.copyfile(bundle / "Image.lz4", source / "boot/kernel.img")
    for p in DRIVERS:
        for name, file in installed[p].items():
            require(file.is_file() and not file.is_symlink(), f"Unexpected driver: {file}")
            shutil.copyfile(bundle / "modules" / name, file)

    for p in REPLACED:
        folder = source / p
        raw = folder / "updated.img"
        if p in DYNAMIC:
            run("afsr", "pack", "-o", raw, cwd=folder, timeout=300)
        else:
            if p == EARLY:
                (folder / "ramdisk.img.0").unlink()
                run("avbroot", "cpio", "pack", "-q", "-o", "ramdisk.img.0", cwd=folder)
            run("avbroot", "boot", "pack", "-q", "-o", raw, cwd=folder)
        # The four original images have unsigned local footers. Their descriptors
        # are protected by the signed root vbmeta, verified again on the final OTA.
        flags = ["--recompute-size"] if p in DYNAMIC else []
        image = output / (p + ".img")
        run("avbroot", "avb", "pack", "-q", "--input-raw", raw, "-o", image, *flags,
            cwd=folder, timeout=300)
        if p not in DYNAMIC:
            require(image.stat().st_size == (source / "images" / image.name).stat().st_size,
                    f"Fixed-size partition resized: {p}")
    return output


def modules(top, pins):
    return {p["project"]: top / tool_name(p) for p in pins["packages"] if not p["tool"]}


def make_package(top, pins, official, keys, label, replacements=None):
    hosted()
    dest = top / label
    dest.mkdir()
    output = dest / f"kodiak-{label}-test-only.zip"
    addons = modules(top, pins)
    arguments = ["--rootless"]
    if replacements is not None:
        for p in REPLACED:
            arguments.extend(["--replace", p, str(replacements / (p + ".img"))])
    run(sys.executable, "patch.py", "--input", official, "--output", output,
        "--verify-public-key-avb", top / "official.pkmd", "--verify-cert-ota", top / "official.crt",
        "--sign-key-avb", keys / "avb.key", "--sign-key-ota", keys / "ota.key",
        "--sign-cert-ota", keys / "ota.crt", "--pass-avb-env-var", TEST_PASS,
        "--pass-ota-env-var", TEST_PASS, "--module-custota", addons["Custota"],
        "--module-oemunlockonboot", addons["OEMUnlockOnBoot"],
        *["--patch-arg=" + x for x in arguments], cwd=top / "setup", timeout=1800)

    run("avbroot", "ota", "verify", "-i", output, "--cert-ota", keys / "ota.crt",
        "--public-key-avb", keys / "avb.pkmd", timeout=900)
    vbmeta = root_meta(output, dest)
    package = custota_metadata(output, keys / "ota.crt", vbmeta, pins["release"])
    apk = check_custota_system(output, dest, keys / "ota.crt", addons["Custota"])
    # Negative control. Require a successful read above and rejection under
    # the other public trust anchor. Neither test archive should be installable on stock.
    rejected = subprocess.run(
        ["custota-tool", "show-csig", "-i", str(output) + ".csig",
         "-c", top / "official.crt", "-r"], capture_output=True, timeout=30, check=False,
    )
    require(rejected.returncode != 0, "An unrelated OTA signer was accepted")
    return output, package, vbmeta, apk


def run_trial(top, pins, official, original_info, original_meta, bundle, installed):
    hosted()
    disk(top, 34)
    source = top / "layout"
    before = receipt(source)
    replacements = repack(top, bundle, source, installed)
    try:
        keys = test_keys(top)
        print("Creating reference control with the published kernel")
        _, control, a, apk = make_package(top, pins, official, keys, "control")
        compare_targets(original_info, control, CORE)
        check_avb(original_meta, a, CORE)
        print("Creating the candidate with the attested kernel and matching modules")
        ota, candidate, b, apk2 = make_package(top, pins, official, keys, "candidate", replacements)
        require(apk == apk2, "Custota changed between test packages")
        delta = compare_targets(control, candidate, {*REPLACED, "vbmeta"})
        check_avb(a, b, delta)
        from_original = compare_targets(original_info, candidate, {*REPLACED, *CORE})
        check_avb(original_meta, b, from_original)
        unpack_layout(ota, top / "readback", bundle, sha(bundle / "Image.lz4"),
                      bundle / "modules")
        require(before == receipt(top / "readback"), "Partition metadata or other files changed")
        require(custota_offer(control.identity, candidate.identity, a["digest"], b["digest"]),
                "Custota v6.13 model would not offer the new package")
        require(not custota_offer(control.identity, control.identity, a["digest"], a["digest"]),
                "Identical control should already be current")
        sizes = {p: {"control": control.targets[p][0], "candidate": candidate.targets[p][0]}
                 for p in REPLACED}
        summary(f"### OTA round trip passed\n\nBoth full OTAs passed verification. "
                f"The only changed partitions relative to the test control were "
                f"{', '.join(delta)}.\n\nThe full candidate contained the expected 386 "
                "module copies. Both Custota signatures and all seven ranges per ZIP passed. "
                "An unrelated signer was rejected. No package is published or device-tested.")
        return {
            "scope": "ephemeral test trust only", "verified_packages": 2,
            "partition_sizes": sizes, "changes_vs_control": delta,
            "changes_vs_official": from_original, "groups": candidate.groups,
            "verified_ranges_per_package": len(candidate.locations),
            "rejected_unrelated_csig_signer": True, "driver_copies_verified": 386,
            "custota_apk_sha256": apk, "verified_system_and_recovery_certificates": True,
            "same_build_changed_digest_offer_model": True, "identical_offer_model": False,
            "security_patch": candidate.identity["patch"], "rollback_index": b["rollback"],
            "device_tested": False, "ota_published": False,
        }
    finally:
        os.environ.pop(TEST_PASS, None)
