#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build original SukiSU Nova on the verified spacecraft source tree."""

import json
import hashlib
import io
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

import reference
import sources
import sukisu_source
from common import (
    CI_REPO, ROOT, disk, git, profile, require, run, runner_root, sha, summary, write_json,
)
from kernel import read_image, check_trees, inspect_config
from ota_inputs import fetch
from package import DEVICE_FILES, copy_file
from sukisu_verify import check_config, compare_config, manager_certificate, read_config
from sukisu_verify import verify_drivers
from sukisu_source import (
    DIAGNOSTIC_LOCK, VARIANTS, argv_lock, diagnostic, overlay_lock, patch_inputs, variant,
)
from diagnose_nova import verify_markers

WORKFLOW = ".github/workflows/sukisu.yml"


def base():
    path = runner_root()
    require(os.environ.get("GITHUB_WORKFLOW") == "SukiSU build", "Wrong workflow")
    require(git(ROOT, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "Checkout mismatch")
    return path


def receipt():
    return {
        "variant": variant(),
        "argv_patch_sha256": argv_lock()["patch_sha256"] if variant() == "argv" else None,
        "patch_sha256": overlay_lock()["patch_sha256"] if diagnostic() else None,
        "overlay_lock": sha(DIAGNOSTIC_LOCK) if diagnostic() else None,
        "commit": os.environ["GITHUB_SHA"],
        "kernel_lock": sha(ROOT / "config/kodiak.json"),
        "nova_lock": sha(ROOT / "config/sukisu.json"),
    }


def authorize(run_id):
    # This workflow uses its own receipt and does not reuse the OTA inspection.
    require(run_id.isdigit(), "Expected a numeric inspection ID")
    def api(path):
        return json.loads(run("gh", "api", f"repos/{CI_REPO}/actions/{path}", capture=True))
    record = api(f"runs/{run_id}")
    require(record["status"] == "completed" and record["conclusion"] == "success"
            and record["path"] == WORKFLOW and record["event"] == "workflow_dispatch"
            and record["head_sha"] == os.environ["GITHUB_SHA"]
            and record["head_branch"] == "main", "Repeat Nova preflight on this main commit")
    name = f"nova-preflight-{run_id}-{record['run_attempt']}"
    artifacts = [a for a in api(f"runs/{run_id}/artifacts")["artifacts"] if a["name"] == name]
    require(len(artifacts) == 1 and not artifacts[0]["expired"], "Missing Nova preflight report")
    meta = artifacts[0]
    require(meta["size_in_bytes"] < 1024 ** 2, "Unexpected inspection artifact size")
    options = []
    if b"--allow-escape-sequences" in run("gh", "api", "--help", capture=True):
        options.append("--allow-escape-sequences")
    raw = run("gh", "api", *options,
              f"repos/{CI_REPO}/actions/artifacts/{meta['id']}/zip", capture=True)
    require("sha256:" + hashlib.sha256(raw).hexdigest() == meta["digest"],
            "Inspection artifact checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(archive.getinfo("nova-preflight.json").file_size < 8192, "Oversize receipt")
        saved = json.loads(archive.read("nova-preflight.json"))
    require(all(saved.get(k) == v for k, v in receipt().items())
            and saved["inspection_only"] and saved["run_id"] == run_id,
            "Inspection receipt does not describe these inputs")
    summary(f"### Prior inspection verified\n\nRun {run_id} matches this commit.")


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
    if diagnostic():
        required.extend("common/drivers/kernelsu/" + n.removeprefix("kernel/")
                        for n in overlay_lock()["files"])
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
    if variant() == "argv":
        from argv_check import check
        check(work / "SukiSU/kernel", cfg)
    (top / "nova-generated.config").write_text(cfg)
    sukisu_source.verify(top)
    summary("### Nova preflight passed\n\nKleaf includes the selected driver and UAPI. "
            "The generated configuration enables built-in Nova, preserves the required "
            "hardening and has no SUSFS or KPM. No full kernel compilation has run.")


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
    write_json(top / "nova-preflight.json", {
        **receipt(), "run_id": os.environ["GITHUB_RUN_ID"],
        "source_sha256": p["source_sha256"], "manager_sha256": sha(apk),
        "inspection_only": not bool(os.environ.get("NOVA_CHECK_ID")),
    })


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
    require(b"v3.0.0-1439545f@main" in image, "Pinned Nova version string missing")
    verify_markers(image, variant())
    if diagnostic():
        symbols = {line.split()[-1] for line in text.splitlines() if line.strip()}
        require({"nova_diag_emit", "nova_diag_counts", "nova_diag_last", "nova_diag_order"}
                <= symbols, "Diagnostic symbols missing")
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
                          "argv": "argv.md"}[variant()], "README.md"),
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
        "no_susfs": True, "no_kpm": True, "source_files_unchanged": not diagnostic(),
        "inspection_id": os.environ["NOVA_CHECK_ID"],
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
    require(task in (["authorize"], ["prepare"], ["build"], ["export"]), "Unknown operation")
    if task == ["authorize"]:
        authorize(os.environ["NOVA_CHECK_ID"])
    elif task == ["prepare"]:
        prepare(top)
    else:
        require(os.environ.get("NOVA_CHECK_ID"), "Build requires a reviewed inspection")
        data = json.loads((top / "nova-preflight.json").read_text())
        require(all(data[k] == v for k, v in receipt().items()), "Inputs changed")
        sukisu_source.verify(top)
        if task == ["build"]:
            disk(top, 45)
            run("./build_spacecraft.sh", *sources.flags(top), cwd=top / "kernel", timeout=14400)
            sukisu_source.verify(top)
        else:
            export(top)


if __name__ == "__main__":
    main()
