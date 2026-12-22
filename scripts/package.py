# SPDX-License-Identifier: GPL-2.0-only
"""Package only verified, flat artifacts from a baseline build."""

import os
import re
import shutil
import tempfile
from pathlib import Path

from common import CI_REPO, COMMIT, PROFILE, ROOT, require, run, sha, summary, write_json
from kernel import LOAD_LISTS, TREES, check_trees, inspect_config, inventory, read_image

DEVICE_FILES = [
    "Image.lz4", "dtbo.img", *TREES, *LOAD_LISTS,
    "system_dlkm.modules.blocklist", "vendor_dlkm.modules.blocklist",
    "init.insmod.kodiak.cfg", "init.insmod.spacecraft.cfg", "modules.load",
]


def expected_counts(lock):
    return {lock[k + "_commit"][:12]: n for k, n in lock["module_counts"].items()}


def same_set(expected, actual):
    require(actual == expected,
            f"Module inventory changed: missing {sorted(expected - actual)}, "
            f"extra {sorted(actual - expected)}")


def copy_file(source, dest):
    require(source.is_file() and not source.is_symlink(), f"Not a flat file: {source}")
    require(0 < source.stat().st_size < 128 * 1024 * 1024, f"Unexpected size: {source}")
    shutil.copyfile(source, dest)


def bundle_readme(variant, lock, commit):
    """Keep archived instructions tied to the exact build, independent of docs filenames."""
    require(re.fullmatch(COMMIT, commit), "Expected an exact build revision")
    base = f"https://github.com/{CI_REPO}/blob/{commit}"
    return (
        f"# Pixel 11 Pro XL kernel · {variant}\n\n"
        f"GrapheneOS `{lock['os_release']}` · `{lock['device']}` · `{lock['target']}`\n\n"
        "**Kernel archive only.** Do not flash this archive or select it in Custota. "
        "Keep the kernel and its matching modules together.\n\n"
        "See `build.json` for the workflow identity and `SHA256SUMS` for file checksums. "
        "Verify GitHub provenance before use.\n\n"
        f"[Build reference]({base}/docs/release.md) · [Update guide]({base}/docs/updates.md)\n"
    )


def verify_outputs(dist, cert, reference, lock):
    check_trees(dist)
    data = read_image(dist / "Image.lz4")
    version, cfg = inspect_config(data)
    require(version == lock["linux_release"], f"Unexpected built release: {version}")
    require((dist / "Image").read_bytes() == data, "Image and Image.lz4 disagree")
    require(cert.stat().st_size > 256 and cert.read_bytes() in data,
            "The public module signing certificate is not in the built image")

    with tempfile.TemporaryDirectory() as name:
        pem = Path(name) / "signer.pem"
        run("openssl", "x509", "-inform", "DER", "-in", cert, "-out", pem)
        counts, magic, names = inventory(dist, version, pem)
    require(counts == expected_counts(lock), f"Unexpected module revisions: {counts}")
    _, expected_magic, expected_names = inventory(reference, version)
    same_set(expected_names, names)
    require(magic == expected_magic, "The reference and build disagree on module version magic")
    for item in LOAD_LISTS:
        left = (dist / item).read_text().splitlines()
        right = (reference / item).read_text().splitlines()
        require(left == right, f"Driver load order changed in {item}")
    return cfg, names


def pack(top, lock):
    kernel = top / "kernel"
    dist = kernel / "out/spacecraft/dist"
    reference = top / "reference/grapheneos/spacecraft"
    cert = kernel / "bazel-bin/common/kernel_aarch64/certs/signing_key.x509"
    cfg, names = verify_outputs(dist, cert, reference, lock)
    stage = top / "bundle"
    modules = stage / "modules"
    modules.mkdir(parents=True)
    for name in sorted(names):
        require(re.fullmatch(r"[a-zA-Z0-9._+-]+\.ko", name), "Invalid module filename")
        copy_file(dist / name, modules / name)
    for name in DEVICE_FILES:
        copy_file(dist / name, stage / name)
    copy_file(PROFILE, stage / "kodiak.json")
    copy_file(top / "resolved.xml", stage / "sources.xml")
    (stage / "README.md").write_text(bundle_readme("baseline", lock, os.environ["GITHUB_SHA"]),
                                     encoding="utf-8", newline="\n")
    copy_file(ROOT / "LICENSE", stage / "LICENSE")
    copy_file(cert, stage / "module-signer.x509")
    (stage / "kernel.config").write_text(cfg, encoding="utf-8")
    info = {
        "profile": "baseline",
        "linux_release": lock["linux_release"],
        "os_release": lock["os_release"],
        "repository": os.environ["GITHUB_REPOSITORY"],
        "revision": os.environ["GITHUB_SHA"],
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "module_signatures_verified": len(names),
        "module_certificate_sha256": sha(cert),
        "reference_image_sha256": lock["image_sha256"],
        "built_image_sha256": sha(stage / "Image.lz4"),
        "flashable": False,
        "tested_on_device": False,
    }
    write_json(stage / "build.json", info)
    files = sorted(path for path in stage.rglob("*") if path.is_file())
    checksums = [f"{sha(f)}  {f.relative_to(stage).as_posix()}" for f in files]
    (stage / "SHA256SUMS").write_text("\n".join(checksums) + "\n", encoding="utf-8")
    run("sha256sum", "--check", "--quiet", "SHA256SUMS", cwd=stage)
    output = top / "output"
    output.mkdir()
    package = output / f"kodiak-{lock['os_release']}-baseline.tar.zst"
    run("tar", "--sort=name", "--mtime=@0", "--owner=0", "--group=0", "--numeric-owner",
        "--zstd", "-cf", package, "-C", stage, ".", timeout=360)
    run("zstd", "-qt", package)
    (output / "SHA256SUMS").write_text(f"{sha(package)}  {package.name}\n", encoding="utf-8")
    summary(f"### Verified kernel bundle\n\n{len(names)} module signatures passed. "
            f"The archive contains no OTA or flashable boot image.\n\n"
            f"**SHA-256** \x60{sha(package)}\x60\n\n"
            f"Reference and built image hashes are recorded separately in build.json.")
