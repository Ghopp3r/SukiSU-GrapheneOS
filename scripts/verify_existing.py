#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline checks for an existing rootless Custota package with the original kernel."""

import argparse
import os
import re
import tempfile
from pathlib import Path

from common import DIGEST, require, run, sha
from ota_inputs import settings
from ota_layout import CORE, check_avb, check_custota_system, custota_metadata, root_meta
from ota_metadata import compare_targets, custota_offer, inspect_ota


def local_only():
    require(os.environ.get("GITHUB_ACTIONS") != "true", "Keep private package inputs offline")


def path_arg(value):
    path = Path(value).expanduser().resolve(strict=True)
    require(path.is_file() and path.suffix.lower() not in (".key", ".p12", ".pfx"),
            "Expected a public verification input")
    return path


def verify_package(ota, avb, cert):
    run("avbroot", "ota", "verify", "-i", ota, "--public-key-avb", avb, "--cert-ota", cert,
        "--log-level", "warn", timeout=900)


def check(args, scratch):
    pins = settings()
    require(sha(args.official) == pins["ota_sha256"], "Wrong official OTA")
    require(re.fullmatch(DIGEST, args.expected_vbmeta), "Expected 64 lowercase hex characters")
    require(args.ota_certificate.read_bytes().startswith(b"-----BEGIN CERTIFICATE-----"),
            "Use a public OTA certificate")
    require(args.avb_public_key.suffix.lower() == ".bin", "Supply the AVB public metadata")
    apk_pin, = [p for p in pins["packages"] if p["project"] == "Custota" and not p["tool"]]
    require(sha(args.custota_zip) == apk_pin["sha256"], "Wrong Custota release module")
    official_key, official_cert = scratch / "official.bin", scratch / "official.crt"
    run("avbroot", "ota", "extract", "-n", "-i", args.official,
        "--public-key-avb", official_key, "--cert-ota", official_cert, "--log-level", "warn")
    require(sha(official_key) == pins["upstream_avb_sha256"]
            and sha(official_cert) == pins["upstream_cert_sha256"], "Wrong official keys")
    verify_package(args.official, official_key, official_cert)
    verify_package(args.package, args.avb_public_key, args.ota_certificate)
    source = inspect_ota(args.official, pins["release"])
    vb = root_meta(args.official, scratch)
    dest = scratch / "check"
    dest.mkdir()
    actual = root_meta(args.package, dest)
    require(actual["digest"] == args.expected_vbmeta, "Unexpected vbmeta digest")
    check_avb(vb, actual, CORE)
    candidate = custota_metadata(args.package, args.ota_certificate, actual, pins["release"])
    delta = compare_targets(source, candidate, CORE)
    apk_hash = check_custota_system(args.package, dest, args.ota_certificate, args.custota_zip)
    require(not custota_offer(candidate.identity, candidate.identity,
                              actual["digest"], actual["digest"]), "Unexpected reinstall offer")
    print(f"Verified {len(candidate.targets)} payload targets, {len(actual['descriptors'])} "
          f"AVB descriptors and {len(candidate.locations)} signed Custota ranges.")
    print("Changes from the official full package: " + ", ".join(delta))
    print(f"Custota APK SHA-256: {apk_hash}")
    print("System and recovery trust match the supplied certificate.")
    print("The original kernel and driver images are intact. No device was queried.")


def main():
    local_only()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--official", type=path_arg, required=True, help="Stock GrapheneOS ZIP")
    parser.add_argument("--package", type=path_arg, required=True, help="Existing full OTA ZIP")
    parser.add_argument("--avb-public-key", type=path_arg, required=True, help="Public PKMD .bin")
    parser.add_argument("--ota-certificate", type=path_arg, required=True, help="Public OTA .crt")
    parser.add_argument("--custota-zip", type=path_arg, required=True, help="Pinned Custota ZIP")
    parser.add_argument("--expected-vbmeta", required=True, help="Previously recorded digest")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        check(args, Path(folder))


if __name__ == "__main__":
    main()
