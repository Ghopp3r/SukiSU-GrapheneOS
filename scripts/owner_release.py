#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Assemble a real OTA on Actions using public keys and a bounded external signer."""

import json
import os
import sys
from pathlib import Path

import delivery
import reference
import sukisu_ota
from common import ROOT, disk, git, profile, require, run, runner_root, sha, summary, write_json
from ota_inputs import fetch, prepare_tools, public_ota, settings
from ota_layout import (
    CORE,
    REPLACED,
    check_avb,
    check_custota_system,
    custota_metadata,
    receipt,
    require_release,
    root_meta,
    unpack_layout,
)
from ota_metadata import compare_targets, inspect_ota
from ota_trial import modules, repack
from owner_csig import metadata as csig_metadata
from owner_io import api, artifacts, response, run_record, small_artifact, upload
from owner_protocol import context, decoded, metadata_request, ota_name, public_trust
from sukisu_source import pins


def base():
    top = runner_root()
    require(os.environ["GITHUB_WORKFLOW"] == "Owner OTA"
            and git(ROOT, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "Wrong owner workflow")
    return top


def successful_report(run_id, workflow, name):
    record = api("actions/runs/" + run_id)
    run_record(run_id, record["head_sha"], workflow, completed=True)
    match = [a for a in artifacts(run_id) if a["name"] == name]
    require(len(match) == 1, "Missing reviewed report")
    return small_artifact(match[0], "rehearsal.json" if workflow == "sukisu_ota.yml"
                          else "verification.json")


def select(top):
    top.mkdir()
    require(os.environ["GITHUB_RUN_ATTEMPT"] == "1", "Dispatch a new signing session")
    archive = sukisu_ota.download(top, os.environ["NOVA_BUILD_ID"])
    reviewed = os.environ["CHECK_ID"]
    require(reviewed.isdigit(), "Expected the successful Nova OTA rehearsal")
    report = successful_report(reviewed, "sukisu_ota.yml", f"sukisu-ota-rehearsal-{reviewed}-1")
    expected = report["request"]
    require(expected == sukisu_ota.request(archive)
            and report["trial"]["verified_packages"] == 2
            and report["trial"]["driver_copies_verified"] == 386
            and report["trial"]["verified_ranges_per_package"] == 7,
            "Rehearsal does not cover this commit and variant")
    trust = json.loads(decoded(os.environ["OWNER_PUBLIC_TRUST"], 32768))
    files = public_trust(trust)
    folder = top / "trust"
    folder.mkdir()
    for name, data in files.items():
        (folder / name).write_bytes(data)
    ctx = context(os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"], "1",
                  os.environ["OWNER_NONCE"], os.environ["OWNER_MODE"], trust,
                  os.environ["NOVA_BUILD_ID"], sha(archive), expected["variant"],
                  recipient=os.environ["OWNER_DELIVERY_RECIPIENT"])
    if ctx["mode"] == "owner":
        pilot = os.environ["OWNER_PILOT_ID"]
        require(pilot.isdigit(), "A successful external-signing test is required")
        trial = successful_report(pilot, "owner_release.yml", f"owner-result-{pilot}")
        require(trial["context"]["commit"] == ctx["commit"]
                and trial["context"]["variant"] == ctx["variant"]
                and trial["context"]["delivery_sha256"] == ctx["delivery_sha256"]
                and trial["rehearsal_id"] == reviewed
                and trial["context"]["build_id"] == ctx["build_id"]
                and trial["built_image_sha256"] == report["built_image_sha256"]
                and trial["context"]["mode"] == "test"
                and trial["context"]["bundle_sha256"] == ctx["bundle_sha256"]
                and trial["verified"] is True, "Repeat the signer pilot on this commit")
    write_json(top / "owner-context.json", {
        "context": ctx, "trust": trust, "image": report["built_image_sha256"],
        "signer": report["module_signer_sha256"],
    })


def verify_trust(top):
    trust = top / "trust"
    run("avbroot", "key", "decode-avb", "-k", trust / "avb.pkmd", "-o", trust / "roundtrip.pem")
    require((trust / "roundtrip.pem").read_bytes() == (trust / "avb.pem").read_bytes(),
            "AVB public key mismatch")
    cert_key = run("openssl", "x509", "-in", trust / "ota.crt", "-pubkey", "-noout", capture=True)
    require(cert_key == (trust / "ota.pem").read_bytes(), "OTA certificate/key mismatch")
    run("openssl", "x509", "-in", trust / "ota.crt", "-checkend", "0", "-noout")
    text = run("openssl", "pkey", "-pubin", "-in", trust / "ota.pem", "-text", "-noout",
               capture=True).decode()
    require("4096 bit" in text, "Expected the existing RSA-4096 OTA identity")


def package(top):
    disk(top, 42)
    os.umask(0o077)
    state = json.loads((top / "owner-context.json").read_bytes())
    ctx = state["context"]
    require(ctx["commit"] == os.environ["GITHUB_SHA"], "Signing inputs changed")
    archive, = top.glob("*.tar.zst")
    require(sha(archive) == ctx["bundle_sha256"], "Kernel archive changed")
    os.environ["TMPDIR"] = str(top)
    lock = settings()
    prepare_tools(top, lock)
    delivery.tools(top / "delivery-tools")
    verify_trust(top)
    official = public_ota(top, lock)
    original_info = inspect_ota(official, lock["release"])
    original_meta = root_meta(official, top)
    require_release(lock, original_info, original_meta)
    reference.verify(top, profile())
    original = top / "reference/grapheneos/spacecraft"
    source = top / "nova-original.zip"
    pin = pins()
    fetch(f"https://codeload.github.com/{pin['repository']}/zip/{pin['commit']}",
          source, pin["source_sha256"])
    bundle = top / "attested"
    info = sukisu_ota.inspect_bundle(archive, bundle, original, source)
    require(info["built_image_sha256"] == state["image"]
            and info["module_signer_sha256"] == state["signer"]
            and info["run_id"] == ctx["build_id"]
            and ctx["variant"] == os.environ["NOVA_VARIANT"], "Kernel differs from rehearsal")
    installed = unpack_layout(official, top / "layout", bundle, profile()["image_sha256"], original)
    before = receipt(top / "layout")
    replacements = repack(top, bundle, top / "layout", installed)

    wrapper = top / "wrapper"
    wrapper.mkdir()
    (wrapper / "avbroot").symlink_to(ROOT / "scripts/owner_tool.py")
    os.environ["OWNER_REAL_BIN"] = str(top / "bin")
    os.environ["OWNER_SIGN_CONTEXT"] = str(top / "owner-context.json")
    os.environ["PATH"] = str(wrapper) + os.pathsep + os.environ["PATH"]
    target = top / "owner-output"
    target.mkdir()
    ota = target / ota_name(ctx)
    trust = top / "trust"
    addons = modules(top, lock)
    options = ["--rootless"]
    for part in REPLACED:
        options.extend(["--replace", part, str(replacements / (part + ".img"))])
    run(sys.executable, "patch.py", "--input", official, "--output", ota,
        "--verify-public-key-avb", top / "official.pkmd", "--verify-cert-ota", top / "official.crt",
        "--sign-key-avb", trust / "avb.pem", "--sign-key-ota", trust / "ota.pem",
        "--sign-cert-ota", trust / "ota.crt", "--skip-custota-tool",
        "--module-custota", addons["Custota"],
        "--module-oemunlockonboot", addons["OEMUnlockOnBoot"],
        *["--patch-arg=" + arg for arg in options], cwd=top / "setup", timeout=7200)

    run("avbroot", "ota", "verify", "-i", ota, "--public-key-avb", trust / "avb.pkmd",
        "--cert-ota", trust / "ota.crt", timeout=900)
    meta = root_meta(ota, target)
    candidate = inspect_ota(ota, lock["release"])
    changed = compare_targets(original_info, candidate, {*REPLACED, *CORE})
    check_avb(original_meta, meta, changed)
    unpack_layout(ota, top / "readback", bundle, sha(bundle / "Image.lz4"), bundle / "modules")
    require(before == receipt(top / "readback"), "Driver metadata or unrelated files changed")
    apk = check_custota_system(ota, target, trust / "ota.crt", addons["Custota"])

    metadata = csig_metadata(ota, candidate, meta["digest"])
    item = metadata_request(ctx, sha(ota), ota.stat().st_size, metadata)
    request_dir = top / "custota-request"
    request_dir.mkdir()
    write_json(request_dir / "request.json", item)
    upload(f"owner-request-{ctx['run_id']}-{item['id']}", request_dir, ["request.json"])
    print("Waiting for local Custota metadata signature", flush=True)
    reply = response(ctx, item["id"])
    require(reply["context"] == ctx and reply["kind"] == "custota"
            and reply["request_id"] == item["id"] and reply["ota_sha256"] == item["ota_sha256"],
            "Custota signature belongs to another OTA")
    Path(str(ota) + ".csig").write_bytes(decoded(reply["csig"], 16384))
    run("custota-tool", "gen-update-info", "--file", target / "kodiak.json", "--location", ota.name)
    verified = custota_metadata(ota, trust / "ota.crt", meta, lock["release"])
    require(verified.targets == candidate.targets, "Final metadata changed the payload identity")
    report = {
        "context": ctx, "verified": True, "ota_sha256": sha(ota),
        "built_image_sha256": info["built_image_sha256"],
        "kernel_source_release": info["kernel_source_release"],
        "module_signer_sha256": info["module_signer_sha256"],
        "diagnostic_patch_sha256": info.get("patch_sha256"),
        "argv_patch_sha256": info.get("argv_patch_sha256"),
        "release_patch_sha256": info.get("release_patch_sha256"),
        "instrumented": ctx["variant"] in ("diagnostic", "argv"),
        "rehearsal_id": os.environ["CHECK_ID"],
        "csig_sha256": sha(Path(str(ota) + ".csig")), "vbmeta_digest": meta["digest"],
        "avb_public_sha256": sha(trust / "avb.pkmd"),
        "ota_certificate_sha256": sha(trust / "ota.crt"),
        "module_signatures": info["module_signatures"], "driver_copies_verified": 386,
        "original_source_entries": info["original_source_entries"], "changes_vs_official": changed,
        "verified_custota_ranges": len(verified.locations), "rollback_index": meta["rollback"],
        "verification_flags": 0, "system_and_recovery_trust_verified": True,
        "custota_apk_sha256": apk, "groups": verified.groups,
        "private_keys_on_runner": False, "hardware_tested": False,
        "installable_package": ctx["mode"] == "owner",
    }
    write_json(target / "verification.json", report)
    names = delivery.result_names(ota.name)
    (target / "SHA256SUMS").write_text(delivery.subjects(target, names[:-1]), newline="\n")
    delivery.seal(top, target, ota.name, os.environ["OWNER_DELIVERY_RECIPIENT"], ctx, upload)
    summary("### External signing verified\n\nThe complete OTA, Custota signature, public trust "
            "stores, AVB policy and all 386 module copies passed verification. "
            "Private signing keys were never present on this runner. Hardware remains untested.")


if __name__ == "__main__":
    require(sys.argv[1:] in (["select"], ["package"]), "Expected select or package")
    (select if sys.argv[1] == "select" else package)(base())
