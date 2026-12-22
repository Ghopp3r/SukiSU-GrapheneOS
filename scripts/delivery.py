#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Protect the transfer of build results. The delivery key never signs firmware."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

from common import ROOT, require, run, runner_root, sha
from ota_inputs import fetch

PINS = json.loads((ROOT / "config/delivery.json").read_bytes())
SYSTEM = "windows-amd64" if os.name == "nt" else "linux-amd64"
SUFFIX = ".exe" if os.name == "nt" else ""
BINARY_HASHES = {"age": "age_binary_sha256", "age-keygen": "generator_binary_sha256"}


def program(folder, tool):
    require(tool in BINARY_HASHES, "Unexpected transfer tool")
    path = Path(folder).resolve() / (tool + SUFFIX)
    require(path.is_file() and not path.is_symlink()
            and sha(path) == PINS[SYSTEM][BINARY_HASHES[tool]],
            "Verify the pinned age tools first")
    return path


def tools(folder):
    """Use only the two digest-pinned upstream binaries. No installer is run."""
    require(sys.platform in ("win32", "linux"), "Expected Windows or Linux x86_64")
    folder = Path(folder).resolve()
    require(not folder.is_relative_to(ROOT), "Keep delivery tools outside the repository")
    folder.mkdir(exist_ok=True, parents=True)
    suffix = "zip" if SUFFIX else "tar.gz"
    version = PINS["version"]
    filename = f"age-v{version}-{SYSTEM}.{suffix}"
    url = f"https://github.com/FiloSottile/age/releases/download/v{version}/{filename}"
    archive = folder / filename
    if not archive.exists():
        fetch(url, archive, PINS[SYSTEM]["archive_sha256"], 32 * 1024 ** 2)
    require(sha(archive) == PINS[SYSTEM]["archive_sha256"], "Wrong age archive")
    for tool, field in BINARY_HASHES.items():
        path = folder / (tool + SUFFIX)
        if not path.exists():
            entry = "age/" + path.name
            if SUFFIX:
                with zipfile.ZipFile(archive) as z:
                    data = z.read(entry)
            else:
                with tarfile.open(archive, "r:gz") as t:
                    require(t.getmember(entry).isfile(), "Expected an ordinary executable")
                    data = t.extractfile(entry).read()
            require(hashlib.sha256(data).hexdigest() == PINS[SYSTEM][field],
                    "Unexpected age binary")
            with path.open("xb") as dest:
                dest.write(data)
            path.chmod(0o700)
        program(folder, tool)
    return program(folder, "age")


def validate_recipient(value):
    require(isinstance(value, str) and re.fullmatch(r"age1pq1[a-z0-9]{1952}", value),
            "Use one public age 1.4 recipient")
    return value


def local_recipient(config):
    require(os.environ.get("GITHUB_ACTIONS") != "true", "The transfer identity stays local")
    identity = Path(config["delivery_identity"]).resolve()
    require(identity.is_file() and not identity.is_relative_to(ROOT),
            "Expected an existing delivery identity outside the repository")
    keygen = program(config["delivery_tools"], "age-keygen")
    return validate_recipient(run(keygen, "-y", identity, capture=True).decode().strip())


def create_identity(folder):
    require(os.environ.get("GITHUB_ACTIONS") != "true", "Generate delivery keys locally")
    folder = folder.resolve()
    require(not folder.exists() and not folder.is_relative_to(ROOT),
            "Use a fresh private directory outside the repository")
    folder.mkdir(mode=0o700, parents=True)
    tools(folder)
    keygen = program(folder, "age-keygen")
    identity = folder / "delivery.agekey"
    subprocess.run([keygen, "-o", identity], check=True, capture_output=True, timeout=30)
    local_recipient({"delivery_identity": identity, "delivery_tools": folder})
    print("Transfer identity created locally. Keep delivery.agekey private.")


def result_names(ota):
    require(re.fullmatch(r"kodiak-[a-zA-Z0-9-]+[.]zip", ota), "Invalid package name")
    return [ota, ota + ".csig", "kodiak.json", "verification.json", "SHA256SUMS"]


def subjects(folder, names):
    return "".join(f"{sha(folder / name)}  {name}\n" for name in names)


def seal(top, output, ota, recipient, ctx, upload):
    """Encrypt the five owner files. The pilot exports only a report and its proof."""
    runner_root()
    validate_recipient(recipient)
    require(ctx["delivery_sha256"] == hashlib.sha256(recipient.encode()).hexdigest(),
            "Delivery recipient changed after review")
    binary = program(top / "delivery-tools", "age")
    sealed = top / "sealed"
    sealed.mkdir(mode=0o700)
    pilot = ctx["mode"] == "test"
    names = ["verification.json"] if pilot else result_names(ota)
    encrypted = []
    for name in names:
        require((output / name).is_file() and not (output / name).is_symlink(),
                "Unexpected delivery input")
        target = sealed / (name + ".age")
        run(binary, "-e", "-r", recipient, "-o", target, output / name, timeout=600)
        require(target.stat().st_size > (output / name).stat().st_size, "Short encrypted file")
        encrypted.append(target.name)
    run_id = ctx["run_id"]
    if pilot:
        upload(f"owner-proof-{run_id}", sealed, encrypted)
        upload(f"owner-result-{run_id}", output, names)
        return
    require(ctx["mode"] == "owner", "Unexpected delivery mode")
    checks = subjects(output, names) + subjects(sealed, encrypted)
    (sealed / "subjects.txt").write_text(checks, encoding="ascii", newline="\n")
    upload(f"owner-result-{run_id}", sealed, encrypted)
    upload(f"owner-subjects-{run_id}", sealed, ["subjects.txt"])


def decrypt(config, source, dest):
    """Only decrypt authenticated downloads into a fresh private destination."""
    require(os.environ.get("GITHUB_ACTIONS") != "true", "Only the owner can receive this file")
    require(not dest.exists() and not dest.resolve().is_relative_to(ROOT),
            "Choose a fresh local destination outside Git")
    binary = program(config["delivery_tools"], "age")
    with dest.open("xb") as out:
        subprocess.run([binary, "--decrypt", "-i", config["delivery_identity"], source],
                       check=True, stdout=out, stderr=subprocess.PIPE, timeout=600)


def check_pilot_delivery(config, report):
    from owner_io import artifacts, small_member

    run_id = config["pilot_id"]
    proof = [a for a in artifacts(run_id) if a["name"] == f"owner-proof-{run_id}"]
    require(len(proof) == 1, "Missing encrypted delivery proof")
    body = small_member(proof[0], "verification.json.age")
    with tempfile.TemporaryDirectory(dir=Path(config["work_directory"])) as tmp:
        source, dest = Path(tmp) / "report.age", Path(tmp) / "report.json"
        source.write_bytes(body)
        decrypt(config, source, dest)
        require(json.loads(dest.read_bytes()) == report, "Wrong encrypted test report")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="New local folder for one pilot and owner run")
    create_identity(parser.parse_args().folder)
