#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check a verified update against one Pixel. Only --copy publishes the local manifest."""

import argparse
import io
import json
import re
import subprocess
import zipfile
from pathlib import Path

from common import DIGEST, ROOT, require, sha
from delivery import result_names
from ota_metadata import custota_offer
from owner_protocol import ota_name
from receive_ota import verify
from verify_existing import local_only

REMOTE = "/sdcard/Custota/Nova"


class Phone:
    def __init__(self, adb, serial):
        local_only()
        require(re.fullmatch(r"[a-zA-Z0-9]{6,32}", serial), "Supply one USB device serial")
        self.base = [adb, "-s", serial]

    def read(self, *args):
        result = subprocess.run([*self.base, *args], capture_output=True, timeout=600, check=False)
        require(result.returncode == 0, "ADB operation failed. Check USB authorization and space.")
        return result.stdout

    def prop(self, key):
        return self.read("exec-out", "getprop", key).decode().strip()

    def check(self, config, candidate, vbmeta):
        expected = {
            "ro.product.device": "kodiak",
            "ro.boot.flash.locked": "1",
            "ro.boot.vbmeta.device_state": "locked",
            "ro.boot.verifiedbootstate": "yellow",
            "ro.boot.veritymode": "enforcing",
            "ro.boot.vbmeta.public_key_digest": config["expected_avb_public_sha256"],
            "sys.boot_completed": "1",
        }
        for key, value in expected.items():
            require(self.prop(key) == value, f"Unexpected phone state for {key}")
        cert = Path(config["ota_certificate"])
        require(sha(cert) == config["expected_ota_certificate_sha256"],
                "Local OTA identity changed")
        raw = self.read("exec-out", "cat", "/system/etc/security/otacerts.zip")
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            require(len(z.infolist()) == 1 and z.infolist()[0].file_size < 16384
                    and z.read(z.infolist()[0]) == cert.read_bytes(), "Wrong system OTA trust")
        current = {
            "device": "kodiak", "release": self.prop("ro.build.version.incremental"),
            "timestamp": int(self.prop("ro.build.date.utc")),
            "patch": self.prop("ro.build.version.security_patch"),
            "fingerprint": self.prop("ro.build.fingerprint"),
        }
        require(re.fullmatch(r"20[0-9]{8}", current["release"])
                and current["release"] <= candidate["release"]
                and current["timestamp"] > 0
                and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", current["patch"])
                and current["fingerprint"].startswith("google/kodiak/kodiak:17/"),
                "Unexpected OS identity or older release")
        digest = self.prop("ro.boot.vbmeta.digest")
        require(custota_offer(current, candidate, digest, vbmeta), "This image is already running")
        return digest

    def remote_hash(self, path):
        fields = self.read("exec-out", "sha256sum", path).decode().split()
        require(len(fields) == 2 and fields[1] == path and re.fullmatch(DIGEST, fields[0]),
                "Invalid on-device hash response")
        return fields[0]

    def copy(self, source, hashes, before):
        require(list(hashes)[-1] == "kodiak.json", "Publish the manifest last")
        self.read("shell", "mkdir", "-p", REMOTE)
        for name, digest in hashes.items():
            require(re.fullmatch(r"[a-zA-Z0-9.-]+", name) and ".." not in name
                    and re.fullmatch(DIGEST, digest), "Invalid local update member")
            final = f"{REMOTE}/{name}"
            if name != "kodiak.json":
                exists = self.read("shell", f"if [ -e {final} ]; then echo yes; fi").strip()
                if exists:
                    require(exists == b"yes" and self.remote_hash(final) == digest,
                            "A different package already uses this name")
                    continue
            partial = f"{REMOTE}/.{name}.incoming"
            self.read("push", str(source / name), partial)
            require(self.remote_hash(partial) == digest, "Transfer hash mismatch")
            require(self.prop("ro.boot.vbmeta.digest") == before, "Device state changed")
            self.read("shell", "mv", "-f", partial, final)
            require(self.remote_hash(final) == digest, "Published file changed")


def main():
    local_only()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="Local owner session JSON")
    parser.add_argument("--output", type=Path, required=True, help="Result of receive_ota.py")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", required=True, help="USB serial of the intended Pixel")
    parser.add_argument("--copy", action="store_true",
                        help="Replace the local Custota offer. Automatic install may then start.")
    args = parser.parse_args()
    folder = args.output.resolve()
    require(not folder.is_relative_to(ROOT), "Use a private delivery directory")
    config = json.loads(args.config.read_bytes())
    proof = json.loads((folder / "verified.json").read_bytes())
    ctx = proof["context"]
    require(ctx["mode"] == "owner" and ctx["variant"] == "release"
            and ctx["build_id"] == config["build_id"] and ctx["commit"] == config["commit"]
            and ctx["nonce"] == config["nonce"], "Wrong release session")
    source = folder / "Custota"
    candidate = folder / "candidate"
    pkg = verify(config, ctx, candidate, proof["ota_sha256"])
    report = json.loads((candidate / "verification.json").read_bytes())
    names = result_names(ota_name(ctx))[:3]
    hashes = {n: sha(candidate / n) for n in names}
    require({p.name for p in source.iterdir()} == set(names)
            and all((source / n).is_file() and not (source / n).is_symlink()
                    and sha(source / n) == hashes[n] for n in names),
            "Custota files differ from the verified package")
    phone = Phone(args.adb, args.serial)
    before = phone.check(config, pkg.identity, report["vbmeta_digest"])
    if args.copy:
        phone.copy(source, hashes, before)
        print(f"Verified the three files in {REMOTE}. Custota controls installation.")
    else:
        print("Package and device checks passed. No files copied.")


if __name__ == "__main__":
    main()
