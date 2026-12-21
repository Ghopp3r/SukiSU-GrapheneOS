#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read an attested Nova bundle without extracting or executing its source files."""

import argparse
import hashlib
import json
import re
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from common import CI_REPO, COMMIT, ROOT, profile, require, run, sha
from kernel import split_module, verify_module
from package import DEVICE_FILES
from sukisu_source import DIAGNOSTIC_LOCK, PATCH, effective, overlay_lock, pins
from sukisu_verify import read_config

MAX_FILE = 128 * 1024 ** 2


def verify_original(files, archive):
    """Compare the complete source inventory with the independently pinned upstream ZIP."""
    pin = pins()
    require(sha(archive) == pin["source_sha256"], "Wrong original Nova source archive")
    source = json.loads(files["source-integrity.json"])["source"]
    prefix = f"SukiSU-Nova-{pin['commit']}/"
    with zipfile.ZipFile(archive) as original:
        names = {e.filename.removeprefix(prefix) for e in original.infolist()
                 if not e.is_dir()}
        require(names == source.keys(), "Source inventory differs from upstream")
        for name, expected in source.items():
            data = original.read(prefix + name)
            record = ({"link": data.decode()} if "link" in expected else
                      {"sha256": hashlib.sha256(data).hexdigest()})
            require(record == expected, f"Source inventory changed: {name}")
    return len(source)


def content(archive, *, diagnostic=False):
    files = {}
    links = {}
    total = 0
    with tarfile.open(archive, "r|zst") as tar:
        for entry in tar:
            name = entry.name.removeprefix("./")
            path = PurePosixPath(name)
            require(not path.is_absolute() and ".." not in path.parts and "\\" not in name,
                    "Invalid archive path")
            if entry.isdir():
                continue
            require(name not in files and name not in links, "Duplicate archive entry")
            if entry.issym():
                require(name == "source/kernel/include/uapi" and entry.linkname == "../../uapi",
                        "Unexpected source symlink")
                links[name] = entry.linkname
                continue
            require(entry.isfile() and not entry.issparse() and entry.size < MAX_FILE,
                    "Unexpected member type or size")
            total += entry.size
            require(total < 512 * 1024 ** 2, "Unexpected archive size")
            files[name] = tar.extractfile(entry).read()
    expected = {}
    for line in files["SHA256SUMS"].decode().splitlines():
        digest, name = line.split("  ", 1)
        require(re.fullmatch("[0-9a-f]{64}", digest) and name not in expected,
                "Invalid checksum entry")
        expected[name] = digest
    actual = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()
              if name != "SHA256SUMS"}
    require(actual == expected, "File checksum mismatch")
    pin = pins()
    require(json.loads(files["sukisu.json"]) == pin, "Different driver inputs")
    require(json.loads(files["kodiak.json"]) == profile(), "Different kernel inputs")
    fixed = {*DEVICE_FILES, "SHA256SUMS", "build.json", "kernel.config", "LICENSE",
             "README.md", "module-signer.x509", "kodiak.json", "sukisu.json", "sources.xml",
             "manager.json", "integration.patch", "sukisu_defconfig", "source-integrity.json"}
    modules = {n for n in files if re.fullmatch(r"modules/[A-Za-z0-9._+-]+\.ko", n)}
    if diagnostic:
        fixed.update({PATCH.name, DIAGNOSTIC_LOCK.name})
    sources = {n for n in files if n.startswith("source/")}
    require(files.keys() == fixed | modules | sources, "Unexpected bundle contents")
    info = json.loads(files["build.json"])
    variant = "sukisu-diagnostic" if diagnostic else "sukisu"
    require(info["profile"] == variant and info["source_files_unchanged"] is (not diagnostic)
            and info["no_susfs"] is True and info["no_kpm"] is True
            and info["flashable"] is False and info["hardware_tested"] is False,
            "Unexpected build profile")
    require(info["built_image_sha256"] == actual["Image.lz4"]
            and info["module_signer_sha256"] == actual["module-signer.x509"]
            and info["nova_commit"] == pin["commit"]
            and info["nova_lock"] == sha(ROOT / "config/sukisu.json")
            and info["kernel_lock"] == sha(ROOT / "config/kodiak.json")
            and len(modules) == info["module_signatures"] == 403, "Build report mismatch")
    integrity = json.loads(files["source-integrity.json"])
    require(integrity["commit"] == pin["commit"]
            and integrity["source_zip_sha256"] == pin["source_sha256"],
            "Unexpected source identity")
    source = integrity["source"]
    if diagnostic:
        lock = overlay_lock()
        require(files[PATCH.name] == PATCH.read_bytes()
                and files[DIAGNOSTIC_LOCK.name] == DIAGNOSTIC_LOCK.read_bytes()
                and info["patch_sha256"] == lock["patch_sha256"]
                and info["overlay_lock"] == sha(DIAGNOSTIC_LOCK)
                and integrity["diagnostic_files"] == lock["files"], "Unexpected diagnostic patch")
        source = effective(source, lock["files"])
    selected = {k for k in source if k.startswith(("kernel/", "uapi/")) or k == "LICENSE"}
    actual_src = {n.removeprefix("source/") for n in files.keys() | links.keys()
                  if n.startswith("source/")}
    require(actual_src == selected, "Corresponding sources are incomplete")
    for name in selected:
        record = source[name]
        if "link" in record:
            require(links["source/" + name] == record["link"], "Original source link changed")
        else:
            data = files["source/" + name]
            require(hashlib.sha256(data).hexdigest() == record["sha256"],
                    f"Original driver source changed: {name}")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--diagnostic", action="store_true", help="Require the diagnostic build")
    parser.add_argument("--source-zip", required=True, type=Path,
                        help="Original upstream ZIP selected by config/sukisu.json")
    args = parser.parse_args()
    require(re.fullmatch(COMMIT, args.commit), "Use a full reviewed Git commit")
    profile_name = "sukisu-diagnostic" if args.diagnostic else "sukisu"
    archive, = args.directory.glob(f"kodiak-*-{profile_name}.tar.zst")
    require((archive.parent / "SHA256SUMS").read_text().strip()
            == f"{sha(archive)}  {archive.name}", "Archive hash mismatch")
    run("gh", "attestation", "verify", archive.resolve(), "--repo", CI_REPO,
        "--signer-workflow", CI_REPO + "/.github/workflows/sukisu.yml",
        "--source-digest", args.commit, "--source-ref", "refs/heads/main",
        "--deny-self-hosted-runners")
    files = content(archive, diagnostic=args.diagnostic)
    count = verify_original(files, args.source_zip)
    info = json.loads(files["build.json"])
    require(info["commit"] == args.commit, "Wrong source commit")
    with tempfile.TemporaryDirectory() as name:
        temp = Path(name)
        image = temp / "Image.lz4"
        image.write_bytes(files["Image.lz4"])
        from kernel import read_image, modinfo
        raw = read_image(image)
        version, cfg = read_config(raw)
        require((b"NOVA_DIAG1 sample=" in raw) == args.diagnostic, "Diagnostic marker mismatch")
        require(version == info["linux_release"], "Kernel version mismatch")
        require(cfg.encode() == files["kernel.config"], "Configuration mismatch")
        cert = files["module-signer.x509"]
        require(cert in raw, "Module certificate missing from kernel")
        (temp / "cert.der").write_bytes(cert)
        pem = temp / "cert.pem"
        run("openssl", "x509", "-inform", "DER", "-in", temp / "cert.der", "-out", pem)
        modules = {n: data for n, data in files.items() if n.startswith("modules/")}
        require(len(modules) == info["module_signatures"] == 403, "Wrong driver count")
        for data in modules.values():
            payload, signature = split_module(data)
            require(modinfo(payload, b"vermagic").startswith(version + " "), "Wrong module ABI")
            verify_module(payload, signature, pem, temp)
    print(f"Verified {count} original source entries and {len(modules)} module signatures.")
    print(f"Kernel: {version}")
    print("A signed OTA and hardware testing are separate steps. No device operation performed.")


if __name__ == "__main__":
    main()
