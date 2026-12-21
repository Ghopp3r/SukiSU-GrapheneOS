# SPDX-License-Identifier: GPL-2.0-only
"""Verify the original driver integration without relaxing the baseline policy."""

import hashlib
import re
import struct
import tempfile
import zipfile

from common import TRUST, profile, require, run, sha
from kernel import modinfo, split_module, verify_module, LOAD_LISTS
from sukisu_source import pins


def read_config(image):
    import zlib
    found = set(re.findall(rb"Linux version ([^\0\s]+)", image))
    require(len(found) == 1, "Missing or ambiguous Linux version")
    version = found.pop().decode()
    expected = profile()["linux_release"].replace("-spacecraft", "-dirty-spacecraft")
    require(version == expected, f"Unexpected integrated kernel version: {version}")
    start = image.index(b"IKCFG_ST\x1f\x8b") + 8
    cfg = zlib.decompress(image[start:], 31).decode()
    check_config(cfg)
    return version, cfg


def values(cfg):
    data = {}
    for line in cfg.splitlines():
        enabled = re.fullmatch(r"CONFIG_(\w+)=(.+)", line)
        disabled = re.fullmatch(r"# CONFIG_(\w+) is not set", line)
        if enabled:
            require(enabled[1] not in data, "Duplicate configuration key")
            data[enabled[1]] = enabled[2]
        elif disabled:
            require(disabled[1] not in data, "Duplicate configuration key")
            data[disabled[1]] = "n"
    return data


def check_config(cfg):
    parsed = values(cfg)
    for name in TRUST["required_settings"]:
        require(parsed.get(name) == "y", f"Kernel hardening changed: {name}")
    for name, value in pins()["settings"].items():
        require(parsed.get(name, "n") == value, f"Unexpected Nova setting: {name}")
    require(not any("SUSFS" in k and v in ("y", "m") for k, v in parsed.items()),
            "SUSFS unexpectedly enabled")
    return parsed


def compare_config(reference, integrated):
    expected, actual = values(reference), check_config(integrated)
    changed = {k for k in expected.keys() | actual.keys() if expected.get(k) != actual.get(k)}
    require(changed <= pins()["settings"].keys(),
            f"Unexpected changes outside Nova configuration: {sorted(changed)}")
    return {k: actual.get(k, "n") for k in sorted(changed)}


def manager_certificate(apk):
    """Parse the certificate inside the v2 block after apksigner verifies the APK."""
    raw = apk.read_bytes()
    with zipfile.ZipFile(apk) as z:
        require(z.testzip() is None, "Corrupt Manager APK")
    end = raw.rfind(b"PK\x05\x06")
    require(end > 0, "APK has no end-of-directory")
    central = struct.unpack_from("<I", raw, end + 16)[0]
    require(raw[central - 16:central] == b"APK Sig Block 42", "Missing signing block")
    size = struct.unpack_from("<Q", raw, central - 24)[0]
    start = central - size - 8
    require(start > 0 and struct.unpack_from("<Q", raw, start)[0] == size, "Invalid block")
    cursor = start + 8
    v2 = []
    while cursor < central - 24:
        n = struct.unpack_from("<Q", raw, cursor)[0]
        require(n >= 4 and cursor + 8 + n <= central - 24, "Invalid APK block entry")
        key = struct.unpack_from("<I", raw, cursor + 8)[0]
        if key == 0x7109871A:
            v2.append(raw[cursor + 12:cursor + 8 + n])
        cursor += 8 + n
    require(len(v2) == 1, "Expected one v2 signing block")

    def prefixed(blob, offset=0):
        length = struct.unpack_from("<I", blob, offset)[0]
        require(0 < length <= len(blob) - offset - 4, "Truncated APK signature")
        return blob[offset + 4:offset + 4 + length], offset + 4 + length

    signers, _ = prefixed(v2[0])
    signer, finish = prefixed(signers)
    require(finish == len(signers), "Expected one APK signer")
    signed, _ = prefixed(signer)
    _, offset = prefixed(signed)
    certificates, _ = prefixed(signed, offset)
    certificate, _ = prefixed(certificates)
    expected = pins()["manager"]
    require(len(certificate) == expected["certificate_size"] and
            hashlib.sha256(certificate).hexdigest() == expected["certificate_sha256"],
            "Manager certificate differs from the original driver's trust")
    return expected["certificate_sha256"]


def verify_drivers(dist, version, pem, reference):
    originals = {f.name for f in reference.glob("*.ko")}
    actual = {f.name for f in dist.glob("*.ko")}
    require(originals == actual and len(actual) == 403, "Unexpected module set")
    magic = set()
    revisions = {}
    with tempfile.TemporaryDirectory() as temp:
        from pathlib import Path
        for name in sorted(actual):
            data = (dist / name).read_bytes()
            payload, signature = split_module(data)
            verify_module(payload, signature, pem, Path(temp))
            vm = modinfo(payload, b"vermagic")
            require(vm.startswith(version + " "), "Driver kernel release mismatch")
            magic.add(vm)
            rev = modinfo(payload, b"scmversion")
            revisions[rev] = revisions.get(rev, 0) + 1
    lock = profile()
    expected = {
        "g" + lock["pixel_commit"][:12]: lock["module_counts"]["pixel"],
        "g" + lock["common_commit"][:12] + "-dirty": lock["module_counts"]["common"],
    }
    require(revisions == expected and len(magic) == 1, "Module revision or ABI mismatch")
    for name in LOAD_LISTS:
        require((dist / name).read_bytes() == (reference / name).read_bytes(),
                "Driver load list changed")
    return {"module_signatures": len(actual), "scm_versions": revisions, "vermagic": magic.pop()}
