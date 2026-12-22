# SPDX-License-Identifier: GPL-2.0-only
"""Inspect kernel data without loading any of the binaries."""

import collections
import re
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

from common import BANNER, TRUST, require, run

SIGNATURE_END = b"~Module signature appended~\n"
LOAD_LISTS = ["system_dlkm.modules.load", "vendor_dlkm.modules.load",
              "vendor_kernel_boot.modules.load"]
TREES = ["malibu-a0.dtb", "malibu-b0.dtb"]


def read_image(path):
    if shutil.which("lz4"):
        image = run("lz4", "-d", "-c", path, capture=True)
    else:
        # Optional fallback for read-only inspection on a desktop.
        import lz4.block
        raw = path.read_bytes()
        require(raw[:4] == b"\x02\x21\x4c\x18", "Expected a legacy LZ4 stream")
        out = bytearray()
        pos = 4
        while pos < len(raw):
            size = int.from_bytes(raw[pos:pos + 4], "little")
            pos += 4
            require(0 < size <= len(raw) - pos, "Truncated LZ4 frame")
            out.extend(lz4.block.decompress(raw[pos:pos + size], uncompressed_size=8388608))
            pos += size
        image = bytes(out)
    require(image[56:60] == b"ARMd", "Expected an arm64 Linux image")
    return image


def inspect_config(image):
    banners = set(re.findall(rb"Linux version ([^\0\s]+)", image))
    require(len(banners) == 1, "Kernel banner is missing or ambiguous")
    version = banners.pop().decode("ascii")
    require(re.fullmatch(BANNER, version), f"Unexpected kernel version: {version}")
    start = image.index(b"IKCFG_ST\x1f\x8b") + 8
    cfg = zlib.decompress(image[start:], wbits=31).decode("utf-8")
    check_settings(cfg)
    return version, cfg


def check_settings(cfg):
    lines = set(cfg.splitlines())
    for name in TRUST["required_settings"]:
        require(f"CONFIG_{name}=y" in lines, f"Missing required setting: CONFIG_{name}")
    for line in lines:
        if line.startswith(("CONFIG_KSU", "CONFIG_KPM", "CONFIG_SUSFS")):
            require(line.endswith("=n"), f"Unexpected extension in baseline: {line}")


def modinfo(data, field):
    values = set(re.findall(rb"(?:^|\x00)" + field + rb"=([^\x00]+)\x00", data))
    require(len(values) == 1, f"Missing or ambiguous {field!r}")
    return values.pop().decode("ascii")


def split_module(data):
    """Split the outermost Linux module signature from its signed payload."""
    require(data.endswith(SIGNATURE_END), "Missing module signature")
    end = len(data) - len(SIGNATURE_END) - 12
    require(end > 0, "Missing module signature descriptor")
    algo, digest, kind, signer, key_id, n = struct.unpack(">5B3xI", data[end:end + 12])
    require((algo, digest, kind, signer, key_id) == (0, 0, 2, 0, 0),
            "Expected an appended PKCS#7 signature")
    require(0 < n < end, "Invalid signature length")
    return data[:end - n], data[end - n:end]


def verify_module(payload, signature, cert, temp):
    (temp / "payload").write_bytes(payload)
    (temp / "signature").write_bytes(signature)
    # Force OpenSSL to use the exact certificate from the just-built kernel.
    result = subprocess.run(
        ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", "signature",
         "-nointern", "-certfile", cert, "-noverify", "-content", "payload"],
        cwd=temp, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30, check=False,
    )
    require(result.returncode == 0, result.stderr.decode(errors="replace")[:400])


def inventory(dist, version, cert=None):
    """Validate metadata for every driver. Also check CMS for newly produced outputs."""
    modules = sorted(dist.glob("*.ko"))
    require(modules, "No flat kernel modules found")
    versions = collections.Counter()
    magics = set()
    with tempfile.TemporaryDirectory() as name:
        for path in modules:
            require(path.is_file() and not path.is_symlink(), f"Unexpected module: {path}")
            data = path.read_bytes()
            require(data[:4] == b"\x7fELF", f"Not an ELF file: {path.name}")
            try:
                payload, sig = split_module(data)
                if cert:
                    verify_module(payload, sig, cert, Path(name))
                magic = modinfo(payload, b"vermagic")
                require(magic.startswith(version + " "), "Wrong kernel release")
                magics.add(magic)
                rev = modinfo(payload, b"scmversion")
                require(re.fullmatch("g[0-9a-f]{12}", rev), "Unexpected SCM revision")
                versions[rev[1:]] += 1
            except Exception as exc:
                raise ValueError(f"{path.name}: {exc}") from exc
    require(len(magics) == 1, "Module version magic differs within the same build")
    names = {path.name for path in modules}
    for filename in LOAD_LISTS:
        lines = (dist / filename).read_text(encoding="utf-8").splitlines()
        expected = {Path(line.strip()).name for line in lines if line.strip()}
        require(expected and expected <= names, f"{filename}: missing {expected - names}")
    return versions, magics.pop(), names


def check_trees(dist):
    for name in TREES + ["dtbo.img"]:
        path = dist / name
        require(path.is_file() and not path.is_symlink(), f"Missing {name}")
        magic = b"\xd0\x0d\xfe\xed" if name.endswith(".dtb") else b"\xd7\xb7\xab\x1e"
        with path.open("rb") as f:
            require(f.read(4) == magic, f"Unexpected header in {name}")
