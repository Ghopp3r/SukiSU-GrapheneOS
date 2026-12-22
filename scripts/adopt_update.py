#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Review one completed, hosted stable-channel check and optionally copy its three pins."""

import argparse
import difflib
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

from common import DIGEST, ROOT, git, profile, require, sha, validate
from ota_inputs import settings
from owner_io import api, artifacts, command, run_record
from reference import channel
from sukisu_source import pins
from updates import forward
from verify_existing import local_only

NAMES = ("kodiak.json", "ota.json", "sukisu.json")


def read_proposal(raw, run_id, head):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(sorted(z.namelist()) == sorted((*NAMES, "update-review.json"))
                and sum(info.file_size for info in z.infolist()) < 128 * 1024,
                "Unexpected update report contents")
        report = json.loads(z.read("update-review.json"))
        proposals = {n: z.read(n) for n in NAMES}
    require(report["commit"] == head and report["run_id"] == run_id,
            "The proposal belongs to another review")
    for name in NAMES:
        body = proposals[name]
        require(report["before"][name] == sha(ROOT / "config" / name)
                and report["after"][name] == hashlib.sha256(body).hexdigest(),
                "Changed base or proposal")
        require(body == (json.dumps(json.loads(body), indent=2) + "\n").encode(),
                "Unexpected JSON representation")
    kernel = validate(json.loads(proposals["kodiak.json"]))
    ota = json.loads(proposals["ota.json"])
    nova = json.loads(proposals["sukisu.json"])
    require(ota["release"] == kernel["os_release"] == report["release"]
            and ota["security_patch"] == report["security_patch"],
            "Mismatched OTA and kernel release")
    previous = settings()
    forward(previous, ota)
    allowed = {
        "release", "ota_bytes", "ota_sha256", "timestamp", "security_patch", "rollback_index",
    }
    require(ota.keys() == previous.keys() and re.fullmatch(DIGEST, ota["ota_sha256"])
            and all(ota[k] == previous[k] for k in previous.keys() - allowed)
            and type(ota["ota_bytes"]) is int and 0 < ota["ota_bytes"] < 4 * 1024 ** 3,
            "Changes to trust, tools or layout need separate review")
    upstream = pins()
    changed = nova["integration_files"]
    require(nova == {**upstream, "integration_files": changed}
            and changed.keys() == upstream["integration_files"].keys()
            and all(re.fullmatch(DIGEST, v) for v in changed.values()),
            "Changes to the Nova source, Manager or features need separate review")
    if kernel["os_release"] == profile()["os_release"]:
        require(kernel == profile() and nova == upstream, "Refusing same-release drift")
    return proposals


def reviewed(run_id):
    require(re.fullmatch(r"[1-9][0-9]{0,18}", run_id), "Expected an update check run ID")
    head = git(ROOT, "rev-parse", "HEAD")
    require(api("commits/main")["sha"] == head
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "Start from a clean checkout of the reviewed main commit")
    run_record(run_id, head, "updates.yml", completed=True)
    name = f"proposed-profile-{run_id}-1"
    result, = [a for a in artifacts(run_id) if a["name"] == name]
    require(not result["expired"] and 0 < result["size_in_bytes"] < 128 * 1024,
            "Review a fresh proposal")
    raw = subprocess.check_output(command(f"actions/artifacts/{result['id']}/zip"), timeout=90)
    require("sha256:" + hashlib.sha256(raw).hexdigest() == result["digest"],
            "Update archive checksum mismatch")
    proposals = read_proposal(raw, run_id, head)
    ota = json.loads(proposals["ota.json"])
    require(channel() == (ota["release"], ota["timestamp"]), "Stable moved. Check again.")
    return proposals


def apply_proposal(proposals, originals):
    directory = ROOT / "config"
    require(all((directory / n).read_bytes() == originals[n] for n in NAMES),
            "Local changes detected after review")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        for name in NAMES:
            (Path(tmp) / name).write_bytes(proposals[name])
        replaced = []
        try:
            for name in NAMES:
                if originals[name] != proposals[name]:
                    os.replace(Path(tmp) / name, directory / name)
                    replaced.append(name)
            settings()
            pins()
        except (OSError, KeyError, TypeError, ValueError):
            for name in replaced:
                (directory / name).write_bytes(originals[name])
            raise


def main():
    local_only()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, help="Successful Check for updates run ID")
    parser.add_argument("--apply", action="store_true", help="Copy reviewed files locally")
    args = parser.parse_args()
    proposed = reviewed(args.run)
    originals = {n: (ROOT / "config" / n).read_bytes() for n in NAMES}
    if proposed == originals:
        print("The checked-in kernel, integration and OTA pins match stable.")
        return
    for name in NAMES:
        before = originals[name].decode().splitlines(True)
        after = proposed[name].decode().splitlines(True)
        print("".join(difflib.unified_diff(before, after, f"config/{name}", f"new/{name}")), end="")
    if args.apply:
        apply_proposal(proposed, originals)
        print("Local pins updated. Review the diff and run the tests before committing.")
    else:
        print("Preview only. Use --apply with the same run after reviewing this diff.")


if __name__ == "__main__":
    main()
