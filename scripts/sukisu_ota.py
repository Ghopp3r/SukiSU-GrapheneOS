#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect an attested Nova build against the real OTA; optionally rehearse with test keys."""

import json
import os
import re
import sys
import tempfile
import zipfile
from pathlib import Path

import compare
import reference
from common import (
    CI_REPO,
    ROOT,
    disk,
    git,
    profile,
    require,
    run,
    runner_root,
    sha,
    summary,
    write_json,
)
from diagnose_nova import verify_markers
from kernel import inspect_config, read_image
from ota_check import prior_check
from ota_inputs import fetch, prepare_tools, public_ota, settings
from ota_layout import COUNTS, require_release, root_meta, unpack_layout
from ota_metadata import inspect_ota
from ota_trial import run_trial
from package import DEVICE_FILES
from review_sukisu import content, verify_original
from sukisu_source import VARIANTS, patch_identity, pins, variant
from sukisu_verify import compare_config, read_config, verify_drivers


def bundle_profile():
    return VARIANTS[variant()]


def selected_content(archive):
    return content(archive, selected_profile=variant(), allow_reuse=variant() == "release")


def download(top, run_id):
    require(re.fullmatch(r"[1-9][0-9]{0,18}", run_id), "Invalid Nova build ID")
    record = compare.api(f"runs/{run_id}")
    require(record["path"] == ".github/workflows/sukisu.yml"
            and record["status"] == "completed" and record["conclusion"] == "success"
            and record["head_branch"] == "main" and record["event"] == "workflow_dispatch",
            "Select a successful Nova build including its provenance job")
    for field in ("repository", "head_repository"):
        require(record[field]["full_name"] == CI_REPO, "Unexpected build repository")
    name = f"kodiak-{bundle_profile()}-{run_id}-{record['run_attempt']}"
    items = compare.api(f"runs/{run_id}/artifacts")["artifacts"]
    artifact, = [a for a in items if a["name"] == name and not a["expired"]]
    require(0 < artifact["size_in_bytes"] < 160 * 1024 ** 2, "Unexpected bundle size")
    options = []
    if b"--allow-escape-sequences" in run("gh", "api", "--help", capture=True):
        options.append("--allow-escape-sequences")
    path = top / "bundle.zip"
    path.write_bytes(run("gh", "api", *options,
                         f"repos/{CI_REPO}/actions/artifacts/{artifact['id']}/zip",
                         capture=True, timeout=360))
    require("sha256:" + sha(path) == artifact["digest"], "Artifact checksum mismatch")
    with zipfile.ZipFile(path) as z:
        name, = [n for n in z.namelist() if n != "SHA256SUMS"]
        require(re.fullmatch(r"kodiak-20[0-9]{8}-" + re.escape(bundle_profile())
                             + r"[.]tar[.]zst", name), "Unexpected kernel archive name")
        archive = top / name
        if variant() != "release":
            require(name == f"kodiak-{profile()['os_release']}-{bundle_profile()}.tar.zst",
                    "Only uninstrumented release kernels support platform-only updates")
        require(sorted(z.namelist()) == ["SHA256SUMS", archive.name]
                and sum(e.file_size for e in z.infolist()) < 160 * 1024 ** 2,
                "Unexpected outer archive contents")
        archive.write_bytes(z.read(archive.name))
        require(z.read("SHA256SUMS").decode().strip() == f"{sha(archive)}  {archive.name}",
                "Kernel bundle checksum mismatch")
    run("gh", "attestation", "verify", archive, "--repo", CI_REPO,
        "--signer-workflow", CI_REPO + "/.github/workflows/sukisu.yml",
        "--source-digest", record["head_sha"], "--source-ref", "refs/heads/main",
        "--deny-self-hosted-runners")
    info = json.loads(selected_content(archive)["build.json"])
    require(info["run_id"] == run_id and info["commit"] == record["head_sha"]
            and info["run_attempt"] == str(record["run_attempt"]), "Wrong build identity")
    return archive


def request(archive):
    return {
        "variant": variant(),
        **patch_identity(variant()),
        "repository_commit": os.environ["GITHUB_SHA"],
        "nova_build_id": os.environ["NOVA_BUILD_ID"], "nova_bundle_sha256": sha(archive),
        "nova_lock_sha256": sha(ROOT / "config/sukisu.json"),
        "kernel_lock_sha256": sha(ROOT / "config/kodiak.json"),
        "official_ota_sha256": settings()["ota_sha256"],
        "profile_sha256": sha(ROOT / "config/ota.json"),
    }


def select(top):
    top.mkdir()
    archive = download(top, os.environ["NOVA_BUILD_ID"])
    req = request(archive)
    if os.environ.get("CHECK_ID"):
        prior_check(os.environ["CHECK_ID"], req, "sukisu_ota.yml", "sukisu-ota-inputs")
    write_json(top / "selected.json", req)


def inspect_bundle(archive, dest, original, source_zip):
    files = selected_content(archive)
    entries = verify_original(files, source_zip)
    info = json.loads(files["build.json"])
    dest.mkdir()
    (dest / "modules").mkdir()
    selected = {*DEVICE_FILES, "kernel.config", "module-signer.x509"}
    for name, data in files.items():
        if name in selected or name.startswith("modules/"):
            (dest / name).write_bytes(data)
    for name in DEVICE_FILES:
        if name != "Image.lz4":
            require(files[name] == (original / name).read_bytes(), f"Board file changed: {name}")
    image = read_image(dest / "Image.lz4")
    verify_markers(image, variant())
    version, cfg = read_config(image)
    require(version == info["linux_release"] and cfg.encode() == files["kernel.config"],
            "Kernel report differs from the embedded configuration")
    _, base = inspect_config(read_image(original / "Image.lz4"))
    changes = compare_config(base, cfg)
    require(changes == info["configuration_changes"], "Configuration delta mismatch")
    cert = dest / "module-signer.x509"
    require(cert.read_bytes() in image, "Module signer missing from the kernel")
    pem = dest / "module-signer.pem"
    run("openssl", "x509", "-inform", "DER", "-in", cert, "-out", pem)
    for p in COUNTS:
        name = p + ".modules.load"
        (dest / "modules" / name).write_bytes(files[name])
    drivers = verify_drivers(dest / "modules", version, pem, original)
    require(all(info[k] == v for k, v in drivers.items()), "Driver metadata mismatch")
    return {**info, "original_source_entries": entries, "board_files_match": True,
            "kernel_source_release": json.loads(files["kodiak.json"])["os_release"]}


def check(top):
    require("GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ,
            "No GitHub credentials permitted in the test process")
    archive, = top.glob("*.tar.zst")
    req = request(archive)
    require(json.loads((top / "selected.json").read_text()) == req, "Selected inputs changed")
    disk(top, 42)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=top) as tmp:
        folder = Path(tmp)
        os.environ["TMPDIR"] = str(folder)
        lock = settings()
        prepare_tools(folder, lock)
        official = public_ota(folder, lock)
        pkg = inspect_ota(official, lock["release"])
        original_meta = root_meta(official, folder)
        require_release(lock, pkg, original_meta)
        reference.verify(folder, profile())
        original = folder / "reference/grapheneos/spacecraft"
        p = pins()
        source = folder / "nova-original.zip"
        fetch(f"https://codeload.github.com/{p['repository']}/zip/{p['commit']}",
              source, p["source_sha256"])
        bundle = folder / "attested"
        info = inspect_bundle(archive, bundle, original, source)
        require(info["run_id"] == req["nova_build_id"], "Wrong Nova build")
        installed = unpack_layout(official, folder / "layout", bundle,
                                  profile()["image_sha256"], original)
        checked = {
            "request": req, "release": lock["release"], "kernel": info["linux_release"],
            "nova_commit": info["nova_commit"],
            "kernel_source_release": info["kernel_source_release"],
            "built_image_sha256": info["built_image_sha256"],
            "module_signer_sha256": info["module_signer_sha256"],
            "configuration_changes": info["configuration_changes"],
            "original_source_entries": info["original_source_entries"],
            "board_files_match": True, "module_signatures": info["module_signatures"],
            "placements": COUNTS, "distinct_modules": 385,
            "excluded_modules": len(lock["unused_modules"]),
            "partitions": len(pkg.targets), "dynamic_groups": pkg.groups,
            "rollback": original_meta["rollback"], "hardware_tested": False,
        }
        summary(f"### {bundle_profile()} OTA inputs verified\n\nThe selected sources, board files, "
                "403 module signatures and 386 real OTA driver placements match. "
                "Only the selected Nova configuration differs from the official kernel.")
        if os.environ.get("CHECK_ID"):
            checked["trial"] = run_trial(folder, lock, official, pkg, original_meta,
                                         bundle, installed)
            report = "rehearsal.json"
        else:
            report = "inspection.json"
            summary(f"### Inspection ID {os.environ['GITHUB_RUN_ID']}\n\n"
                    "No test keys or packages created. Review this report before rehearsal.")
    write_json(top / report, checked)


def main():
    top = runner_root()
    require(os.environ.get("GITHUB_WORKFLOW") == "SukiSU OTA compatibility", "Wrong workflow")
    require(git(ROOT, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "Checkout mismatch")
    require(sys.argv[1:] in (["select"], ["check"]), "Expected select or check")
    (select if sys.argv[1] == "select" else check)(top)


if __name__ == "__main__":
    main()
