#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a reviewed SukiSU Nova profile on the verified spacecraft source tree."""

import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import reference
import sources
import sukisu_source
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
from kernel import check_trees, inspect_config, read_image
from ota_inputs import fetch
from owner_io import api, artifacts, command, run_record
from package import DEVICE_FILES, copy_file
from sukisu_source import (
    DIAGNOSTIC_LOCK,
    VARIANTS,
    diagnostic,
    patch_identity,
    patch_inputs,
    patched_files,
    variant,
)
from sukisu_verify import (
    check_config,
    compare_config,
    manager_certificate,
    read_config,
    verify_drivers,
)


def base():
    path = runner_root()
    require(os.environ.get("GITHUB_WORKFLOW") == "SukiSU build", "Wrong workflow")
    require(git(ROOT, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "Checkout mismatch")
    return path


def receipt():
    return {
        "variant": variant(),
        **patch_identity(variant()),
        "overlay_lock": sha(DIAGNOSTIC_LOCK) if diagnostic() else None,
        "commit": os.environ["GITHUB_SHA"],
        "kernel_lock": sha(ROOT / "config/kodiak.json"),
        "nova_lock": sha(ROOT / "config/sukisu.json"),
    }


def operation():
    mode = os.environ.get("NOVA_MODE", "standard")
    check_id = os.environ.get("NOVA_CHECK_ID", "")
    require(mode in ("standard", "stage", "approve"), "Unknown build mode")
    require(not check_id or re.fullmatch(r"[1-9][0-9]{0,18}", check_id),
            "Expected a numeric inspection ID")
    if mode != "standard":
        require(os.environ["GITHUB_RUN_ATTEMPT"] == "1"
                and os.environ["GITHUB_ACTOR"] == CI_REPO.split("/")[0],
                "Stage and approval require fresh owner dispatches")
        require(bool(check_id) == (mode == "approve"), "Only approve takes a staged run ID")
    return mode, check_id


def prepared(top):
    return {
        **receipt(),
        "run_id": os.environ["GITHUB_RUN_ID"],
        "source_sha256": sha(top / "sukisu-source.zip"),
        "manager_sha256": sha(top / sukisu_source.pins()["manager"]["name"]),
        "config_sha256": sha(top / "nova-generated.config"),
        "integration_sha256": sha(top / "sukisu-integration.json"),
        "manifest_sha256": sha(top / "resolved.xml"),
        "inspection_only": operation() == ("standard", ""),
        "staged": operation()[0] == "stage",
    }


def check_receipt(saved, run_id, staged):
    pin = sukisu_source.pins()
    require(all(saved[k] == v for k, v in receipt().items())
            and saved["inspection_only"] is (not staged) and saved["staged"] is staged
            and saved["run_id"] == run_id and saved["source_sha256"] == pin["source_sha256"]
            and saved["manager_sha256"] == pin["manager"]["sha256"],
            "Inspection receipt does not describe these inputs")


def authorize():
    mode, run_id = operation()
    if not run_id:
        return
    staged = mode == "approve"
    record = run_record(run_id, os.environ["GITHUB_SHA"], "sukisu.yml", completed=not staged)
    if staged:
        require(record["status"] == "in_progress"
                and record["display_title"] == f"Stage Nova ({variant()})",
                "Select the active stage for this profile")
    name = f"nova-preflight-{run_id}-{record['run_attempt']}"
    found = [a for a in artifacts(run_id) if a["name"] == name]
    require(len(found) == 1 and not found[0]["expired"], "Missing Nova preflight report")
    meta = found[0]
    require(0 < meta["size_in_bytes"] < 1024 ** 2, "Unexpected inspection artifact size")
    raw = run(*command(f"actions/artifacts/{meta['id']}/zip"), capture=True)
    require("sha256:" + hashlib.sha256(raw).hexdigest() == meta["digest"],
            "Inspection artifact checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(sorted(archive.namelist()) == [
            "nova-generated.config", "nova-preflight.json", "sukisu-integration.json",
        ] and sum(f.file_size for f in archive.infolist()) < 2 * 1024 ** 2,
                "Unexpected inspection files")
        saved = json.loads(archive.read("nova-preflight.json"))
        check_receipt(saved, run_id, staged)
        for key, path in (("config", "nova-generated.config"),
                          ("integration", "sukisu-integration.json")):
            require(hashlib.sha256(archive.read(path)).hexdigest() == saved[key + "_sha256"],
                    "Changed inspection files")
    summary(f"### Inspection verified\n\nRun {run_id} matches this commit and profile.")


def wait_for_approval(top):
    require(operation() == ("stage", ""), "Only a stage can wait for approval")
    run_id = os.environ["GITHUB_RUN_ID"]
    title = f"Approve Nova ({variant()}) / {run_id}"
    summary(f"### Review the preflight artifact\n\nRun SukiSU build again with "
            f"mode **approve**, profile **{variant()}**, check ID **{run_id}** within 30 minutes.")
    until = time.monotonic() + 1800
    while time.monotonic() < until:
        page = api("actions/workflows/sukisu.yml/runs?event=workflow_dispatch"
                   "&branch=main&per_page=50")
        matches = [r for r in page["workflow_runs"] if r["display_title"] == title]
        require(len(matches) <= 1, "Multiple approvals. Start a fresh stage.")
        if matches and matches[0]["status"] == "completed":
            approval = str(matches[0]["id"])
            record = run_record(approval, os.environ["GITHUB_SHA"], "sukisu.yml", completed=True)
            require(record["display_title"] == title and approval != run_id, "Wrong approval")
            state = json.loads((top / "nova-preflight.json").read_bytes())
            require(state == prepared(top), "The staged inputs changed during review")
            write_json(top / "approved.json", {"receipt": state, "approval": approval})
            summary(f"### Inspection approved\n\nReview run {approval} approved stage {run_id}.")
            return
        time.sleep(10)
    raise TimeoutError("Review window expired. Nothing was compiled.")


def build_gate(top):
    mode, prior = operation()
    require(mode == "stage" or (mode == "standard" and prior), "Missing build approval")
    state = json.loads((top / "nova-preflight.json").read_bytes())
    require(state == prepared(top), "Inputs changed since preflight")
    if mode == "stage":
        proof = json.loads((top / "approved.json").read_bytes())
        require(proof["receipt"] == state and proof["approval"].isdigit()
                and proof["approval"] != state["run_id"], "Wrong staged approval")
        return {"inspection_id": state["run_id"], "approval_id": proof["approval"]}
    return {"inspection_id": prior, "approval_id": None}


def config_preflight(top):
    work = top / "kernel"
    sources.analyze(top)
    output = run("./tools/bazel", "cquery", "//common:kernel_aarch64_sources",
                 "--output=files", *sources.flags(top), cwd=work, capture=True, timeout=600)
    paths = output.decode().splitlines()
    required = [
        "common/drivers/kernelsu/core/init.c", "common/drivers/kernelsu/Kbuild",
        "common/drivers/kernelsu/include/uapi/ksu.h",
        "common/drivers/kernelsu/preinit/runner/runner.c",
    ]
    required.extend("common/drivers/kernelsu/" + n.removeprefix("kernel/")
                    for n in patched_files(variant()))
    require(("common/drivers/kernelsu/include/nova_diag.h" in paths) == diagnostic(),
            "Kleaf selected a different diagnostic profile")
    require(all(p in paths for p in required), "Kleaf did not include every driver input")
    run("./tools/bazel", "build", "--config=stamp", "--extra_git_project=private",
        "--config=spacecraft", "//common:kernel_aarch64_config", *sources.flags(top),
        cwd=work, timeout=900)
    path = (work / "bazel-bin/common/kernel_aarch64_config").resolve()
    configs = list(path.rglob(".config"))
    require(len(configs) == 1, "Expected one generated GKI configuration")
    cfg = configs[0].read_text()
    reference_image = top / "reference/grapheneos/spacecraft/Image.lz4"
    _, original = inspect_config(read_image(reference_image))
    compare_config(original, cfg)
    if variant() in ("argv", "release"):
        from argv_check import check
        check(work / "SukiSU/kernel", cfg)
    (top / "nova-generated.config").write_text(cfg)
    sukisu_source.verify(top)
    summary("### Nova preflight passed\n\nKleaf includes the selected driver and UAPI. "
            "The generated configuration enables built-in Nova, preserves the required "
            "hardening and has no SUSFS or KPM. No full kernel compilation has run. "
            f"Profile **{variant()}**, diagnostic counters **{diagnostic()}**.")


def prepare(top):
    top.mkdir()
    disk(top, 90)
    lock = profile()
    sukisu_source.download(top)
    p = sukisu_source.pins()
    manager = p["manager"]
    apk = top / manager["name"]
    fetch(f"https://github.com/{p['repository']}/releases/download/"
          f"{manager['release']}/{manager['name']}", apk, manager["sha256"], 128 * 1024 ** 2)
    run("apksigner", "verify", "--verbose", "--print-certs", apk)
    manager_certificate(apk)
    reference.verify(top, lock)
    sources.sync(top, lock)
    sukisu_source.apply(top)
    config_preflight(top)
    write_json(top / "nova-preflight.json", prepared(top))


def export(top):
    p = sukisu_source.pins()
    integration = sukisu_source.verify(top)
    work = top / "kernel"
    dist = work / "out/spacecraft/dist"
    ref = top / "reference/grapheneos/spacecraft"
    check_trees(dist)
    image = read_image(dist / "Image.lz4")
    version, cfg = read_config(image)
    original_cfg = (top / "nova-generated.config").read_text()
    # The complete final protection policy is checked again from the compressed image.
    check_config(original_cfg)
    _, reference_cfg = inspect_config(read_image(ref / "Image.lz4"))
    delta = compare_config(reference_cfg, cfg)
    cert = work / "bazel-bin/common/kernel_aarch64/certs/signing_key.x509"
    require(cert.read_bytes() in image and (dist / "Image").read_bytes() == image,
            "Wrong compressed image or signing certificate")
    text = (dist / "System.map").read_text()
    for symbol in ("kernelsu_init", "ksu_preinit_init", "ksu_supercalls_init"):
        require(any(line.endswith(" " + symbol) for line in text.splitlines()),
                f"Expected integrated symbol missing: {symbol}")
    version_id = f"v{p['version']}-{p['commit'][:8]}@main"
    require(version_id.encode() in image, "Pinned Nova version string missing")
    verify_markers(image, variant())
    if diagnostic():
        symbols = {line.split()[-1] for line in text.splitlines() if line.strip()}
        require({"nova_diag_emit", "nova_diag_counts", "nova_diag_last", "nova_diag_order"}
                <= symbols, "Diagnostic symbols missing")
    elif variant() == "release":
        require("nova_diag_" not in text, "Unexpected diagnostic symbols in release")
    with tempfile.TemporaryDirectory() as temp:
        pem = Path(temp) / "cert.pem"
        run("openssl", "x509", "-inform", "DER", "-in", cert, "-out", pem)
        modules = verify_drivers(dist, version, pem, ref)
    out = top / "nova-bundle"
    (out / "modules").mkdir(parents=True)
    for file in dist.glob("*.ko"):
        copy_file(file, out / "modules" / file.name)
    for name in DEVICE_FILES:
        copy_file(dist / name, out / name)
    for src, dest in [
        (cert, "module-signer.x509"),
        (ROOT / "config/sukisu.json", "sukisu.json"),
        (ROOT / "config/kodiak.json", "kodiak.json"),
        (top / "resolved.xml", "sources.xml"),
        (ROOT / "docs" / {"original": "sukisu-build.md", "diagnostic": "diagnostic.md",
                          "argv": "argv.md", "release": "release.md"}[variant()], "README.md"),
        (ROOT / "LICENSE", "LICENSE"),
    ]:
        shutil.copyfile(src, out / dest)
    # Ship the complete compiled driver source and UAPI, with their original licenses.
    # The official Manager stays at its upstream release location.
    source = work / "SukiSU"
    for directory in ("kernel", "uapi"):
        shutil.copytree(source / directory, out / "source" / directory, symlinks=True)
    shutil.copyfile(source / "LICENSE", out / "source/LICENSE")
    for path in patch_inputs(variant()):
        shutil.copyfile(path, out / path.name)
    write_json(out / "manager.json", {
        **p["manager"],
        "url": f"https://github.com/{p['repository']}/releases/download/"
               f"{p['manager']['release']}/{p['manager']['name']}",
    })
    (out / "kernel.config").write_text(cfg)
    patch = run("git", "-C", work / "common", "diff", "--binary", capture=True)
    (out / "integration.patch").write_bytes(patch)
    shutil.copyfile(work / "common/sukisu_defconfig", out / "sukisu_defconfig")
    write_json(out / "source-integrity.json", integration)
    output_profile = VARIANTS[variant()]
    write_json(out / "build.json", {
        **receipt(), **modules, "linux_release": version, "profile": output_profile,
        "nova_commit": p["commit"], "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "built_image_sha256": sha(out / "Image.lz4"), "module_signer_sha256": sha(cert),
        "no_susfs": True, "no_kpm": True, "source_files_unchanged": variant() == "original",
        "instrumented": diagnostic(),
        **build_gate(top),
        "configuration_changes": delta,
        "flashable": False, "hardware_tested": False,
    })
    files = sorted(f for f in out.rglob("*") if f.is_file() and not f.is_symlink())
    (out / "SHA256SUMS").write_text("".join(
        f"{sha(f)}  {f.relative_to(out).as_posix()}\n" for f in files))
    run("sha256sum", "--check", "--quiet", "SHA256SUMS", cwd=out)
    target = top / "nova-output"
    target.mkdir()
    archive = target / f"kodiak-{profile()['os_release']}-{output_profile}.tar.zst"
    run("tar", "--sort=name", "--mtime=@0", "--owner=0", "--group=0", "--numeric-owner",
        "--zstd", "-cf", archive, "-C", out, ".", timeout=360)
    run("zstd", "-qt", archive)
    (target / "SHA256SUMS").write_text(f"{sha(archive)}  {archive.name}\n")
    summary(f"### Nova kernel verified\n\n{output_profile} based on {p['commit']}. "
            f"All {modules['module_signatures']} driver signatures verified. "
            "The archive includes the compiled sources and integration diff. "
            "A signed OTA and hardware tests are still required.")


def main():
    top = base()
    task = sys.argv[1:]
    require(task in (["authorize"], ["prepare"], ["wait"], ["build"], ["export"]),
            "Unknown operation")
    if task == ["authorize"]:
        authorize()
    elif task == ["prepare"]:
        prepare(top)
    elif task == ["wait"]:
        wait_for_approval(top)
    else:
        build_gate(top)
        sukisu_source.verify(top)
        if task == ["build"]:
            disk(top, 45)
            run("./build_spacecraft.sh", *sources.flags(top), cwd=top / "kernel", timeout=14400)
            sukisu_source.verify(top)
        else:
            export(top)


if __name__ == "__main__":
    main()
