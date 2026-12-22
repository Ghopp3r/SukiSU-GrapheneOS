# SPDX-License-Identifier: GPL-2.0-only
"""Retrieve public, hash-pinned OTA test fixtures on a disposable runner."""

import ast
import json
import os
import re
import subprocess
import sys
import tomllib
import zipfile
from datetime import date

from common import COMMIT, DIGEST, ROOT, profile, require, run, sha


def settings():
    pins = json.loads((ROOT / "config/ota.json").read_text(encoding="utf-8"))
    lock = profile()
    require((pins["device"], pins["release"]) == (lock["device"], lock["os_release"]),
            "Review the official OTA pins for this kernel release first")
    require(re.fullmatch(COMMIT, pins["setup_commit"]), "Bad setup revision")
    require(date.fromisoformat(pins["security_patch"]).isoformat() == pins["security_patch"],
            "Invalid security patch level")
    require(all(type(pins[k]) is int and pins[k] > 0
                for k in ("timestamp", "rollback_index", "ota_bytes", "partition_count")),
            "Review the signed release metadata")
    for key in ("ota", "upstream_avb", "upstream_cert", "setup"):
        require(re.fullmatch(DIGEST, pins[key + "_sha256"]), f"Bad {key} digest")
    return pins


def fetch(url, path, expected, limit=16 * 1024 * 1024):
    require(url.startswith("https://") and re.fullmatch(DIGEST, expected), "Invalid input")
    require(not path.exists(), f"Refusing to reuse {path.name}")
    run("curl", "--fail", "--location", "--silent", "--show-error", "--proto", "=https",
        "--retry", "3", "--connect-timeout", "30", "--max-time", "900",
        "--max-filesize", limit, "--output", path, url, timeout=1800)
    require(sha(path) == expected, f"SHA-256 mismatch for {path.name}")
    print(f"Verified public download {path.name}")


def tool_name(p):
    project, ver, tool = p["project"], p["version"], p["tool"]
    require((project, tool) in {("avbroot", "avbroot"), ("afsr", "afsr"),
                                ("Custota", "custota-tool"), ("Custota", None),
                                ("OEMUnlockOnBoot", None)}, "Unrecognized tool")
    require(re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", ver), "Invalid tool version")
    return (f"{tool}-{ver}-x86_64-unknown-linux-gnu.zip" if tool else
            f"{project}-{ver}-release.zip")


def extract_setup(archive, folder, commit):
    with zipfile.ZipFile(archive) as z:
        require(sum(i.file_size for i in z.infolist()) < 2 ** 20, "Oversize setup archive")
        prefix = "my-avbroot-setup-" + commit + "/"
        for member in z.infolist():
            name = member.filename.removeprefix(prefix)
            if not member.filename.startswith(prefix) or member.is_dir():
                continue
            if name not in ("uv.lock", "patch.py") and not name.startswith("lib/"):
                continue
            target = folder / name
            require(target.resolve().is_relative_to(folder.resolve()) and not target.exists(),
                    "Invalid setup path")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(member))


def signer_list(setup):
    """Read the upstream signers from the exact pinned archive, without importing its code."""
    module = setup / "lib/modules/__init__.py"
    tree = ast.parse(module.read_bytes())
    values = [ast.literal_eval(node.value) for node in tree.body
              if isinstance(node, ast.Assign) and len(node.targets) == 1
              and getattr(node.targets[0], "id", "") == "SSH_PUBLIC_KEYS_CHENXIAOLONG"]
    require(len(values) == 1 and isinstance(values[0], str), "Missing tool signing keys")
    return values[0]


def check_signature(path, signers):
    with path.open("rb") as data:
        subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "trusted",
                        "-n", "file", "-s", str(path) + ".sig"],
                       stdin=data, check=True, timeout=60)


def requirements(setup):
    packages = tomllib.loads((setup / "uv.lock").read_text())["package"]
    lines = []
    for item in packages:
        if item["name"] == "my-avbroot-setup":
            continue
        require(item["source"] == {"registry": "https://pypi.org/simple"},
                "Unexpected package registry")
        hashes = [entry["hash"] for entry in item["wheels"]]
        require(hashes and all(re.fullmatch("sha256:" + DIGEST, h) for h in hashes),
                "Missing or invalid wheel hashes")
        label = item["name"] + "==" + item["version"]
        require(re.fullmatch(r"[a-z0-9-]+==[0-9.]+", label), "Unexpected dependency")
        lines.append(label + "".join(" --hash=" + h for h in hashes))
    require(len(lines) == 6, "Review setup dependency changes")
    return "\n".join(lines) + "\n"


def prepare_tools(top, pins, *, verifier_only=False):
    archive = top / "setup.zip"
    commit = pins["setup_commit"]
    fetch(f"https://codeload.github.com/chenxiaolong/my-avbroot-setup/zip/{commit}",
          archive, pins["setup_sha256"])
    setup = top / "setup"
    extract_setup(archive, setup, commit)
    signers = top / "tool-signers"
    signers.write_text(signer_list(setup), encoding="utf-8")
    tools = top / "bin"
    tools.mkdir()
    for p in pins["packages"]:
        if verifier_only and p["tool"] != "avbroot":
            continue
        name = tool_name(p)
        base = f"https://github.com/chenxiaolong/{p['project']}/releases/download/v{p['version']}"
        fetch(f"{base}/{name}", top / name, p["sha256"])
        fetch(f"{base}/{name}.sig", top / (name + ".sig"), p["signature_sha256"])
        check_signature(top / name, signers)
        if p["tool"]:
            binary = tools / p["tool"]
            with zipfile.ZipFile(top / name) as z:
                binary.write_bytes(z.read(p["tool"]))
            binary.chmod(0o700)
            version = run(binary, "--version", capture=True).decode().strip()
            require(version.split()[-1].lstrip("v") == p["version"], "Wrong tool version")
            print(version)
    require(len(pins["packages"]) == 5, "Unexpected tool inventory")
    os.environ["PATH"] = str(tools) + os.pathsep + os.environ["PATH"]
    require((tools / "avbroot").is_file(), "Missing verified OTA tool")
    if verifier_only:
        return
    req = top / "requirements.txt"
    req.write_text(requirements(setup))
    run(sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
        "--no-deps", "--require-hashes", "--only-binary=:all:", "-r", req, timeout=360)
    run(sys.executable, "patch.py", "--help", cwd=setup, capture=True)


def public_ota(top, pins):
    name = f"kodiak-ota_update-{pins['release']}.zip"
    ota = top / name
    fetch("https://releases.grapheneos.org/" + name, ota, pins["ota_sha256"], pins["ota_bytes"])
    require(ota.stat().st_size == pins["ota_bytes"], "Official OTA size mismatch")
    authenticate_ota(top, pins, ota)
    return ota


def authenticate_ota(top, pins, ota):
    """Verify signatures against existing pins before trusting new package metadata."""
    avb, cert = top / "official.pkmd", top / "official.crt"
    run("avbroot", "ota", "extract", "-n", "-i", ota, "--public-key-avb", avb,
        "--cert-ota", cert)
    require(sha(avb) == pins["upstream_avb_sha256"] and sha(cert) == pins["upstream_cert_sha256"],
            "Official verification key mismatch")
    run("avbroot", "ota", "verify", "-i", ota, "--public-key-avb", avb,
        "--cert-ota", cert, timeout=900)
