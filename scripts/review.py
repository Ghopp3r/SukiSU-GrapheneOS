#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only bundle inspection. Requires Python 3.14+, zstd support and GitHub CLI."""

import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path, PurePosixPath

from common import CI_REPO, COMMIT, DIGEST, require, run, sha, validate
from package import DEVICE_FILES

LIMIT = 128 * 1024 * 1024


def read_files(archive):
    """Hash files directly from the stream. Never extract or execute input files."""
    manifests = {}
    actual = {}
    total = 0
    with tarfile.open(archive, mode="r|zst") as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if member.isdir() and name in (".", "", "modules"):
                continue
            require(member.isfile() and not member.issparse(), f"Unexpected member {name!r}")
            require(name not in actual and name not in manifests, "Duplicate file")
            require(re.fullmatch(r"(?:modules/)?[a-zA-Z0-9._+-]+", name)
                    and ".." not in name, "Unexpected file name")
            total += member.size
            require(0 < member.size <= LIMIT and total <= 4 * LIMIT, "Unexpected file sizes")
            with tar.extractfile(member) as f:
                if name in ("SHA256SUMS", "build.json", "kodiak.json"):
                    require(member.size < 1048576, "Excessive metadata")
                    data = f.read()
                    manifests[name] = data.decode("utf-8")
                    if name != "SHA256SUMS":
                        actual[name] = hashlib.sha256(data).hexdigest()
                else:
                    h = hashlib.sha256()
                    while block := f.read(1024 * 1024):
                        h.update(block)
                    actual[name] = h.hexdigest()
    listed = {}
    for line in manifests["SHA256SUMS"].splitlines():
        digest, name = line.split("  ", 1)
        require(re.fullmatch(DIGEST, digest) and name not in listed, "Invalid inner checksums")
        listed[name] = digest
    require(actual == listed, "Inner checksum mismatch")
    lock = validate(json.loads(manifests["kodiak.json"]))
    info = json.loads(manifests["build.json"])
    fixed = {*DEVICE_FILES, "build.json", "kernel.config", "LICENSE", "README.md",
             "module-signer.x509", "kodiak.json", "sources.xml"}
    modules = {name for name in actual if PurePosixPath(name).parent == PurePosixPath("modules")}
    require(all(x.endswith(".ko") for x in modules), "Unexpected file in modules")
    require(actual.keys() == fixed | modules, "Archive allowlist mismatch")
    require(len(modules) == sum(lock["module_counts"].values())
            == info["module_signatures_verified"], "Driver count mismatch")
    require(info["built_image_sha256"] == actual["Image.lz4"], "Image checksum mismatch")
    require(info["module_certificate_sha256"] == actual["module-signer.x509"],
            "Module certificate checksum mismatch")
    require(info["profile"] == "baseline" and info["flashable"] is False
            and info["tested_on_device"] is False, "Unexpected profile")
    require(info["os_release"] == lock["os_release"]
            and info["linux_release"] == lock["linux_release"]
            and info["reference_image_sha256"] == lock["image_sha256"],
            "Build report does not match the profile")
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Unzipped GitHub Actions artifact")
    parser.add_argument("--commit", required=True, help="Full reviewed repository commit")
    args = parser.parse_args()
    require(re.fullmatch(COMMIT, args.commit), "Use a full 40-character commit")
    archive, = args.directory.glob("kodiak-*-baseline.tar.zst")
    require(archive.is_file() and not archive.is_symlink(), "Invalid archive")
    expected = (args.directory / "SHA256SUMS").read_text(encoding="utf-8").strip()
    require(expected == f"{sha(archive)}  {archive.name}", "Outer checksum mismatch")
    run("gh", "attestation", "verify", archive.resolve(), "--repo", CI_REPO,
        "--signer-workflow", CI_REPO + "/.github/workflows/baseline.yml",
        "--source-digest", args.commit, "--source-ref", "refs/heads/main",
        "--deny-self-hosted-runners")
    info = read_files(archive)
    require(info["revision"] == args.commit and info["repository"] == CI_REPO,
            "The build report does not identify this repository revision")
    print(f"Verified the provenance and file checksums for {info['linux_release']}.")
    print("Research output only. No device or installation checks performed.")


if __name__ == "__main__":
    main()
