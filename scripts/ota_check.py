#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""GitHub-hosted input inspection and optional disposable OTA verification."""

import hashlib
import io
import json
import os
import re
import sys
import tempfile
import zipfile
from pathlib import Path

import compare
import reference
from common import (
    CI_REPO,
    ROOT,
    disk,
    git,
    profile,
    require,
    run,
    runner_root,
    sha,
    summary,
    write_json,
)
from ota_inputs import prepare_tools, public_ota, settings
from ota_layout import COUNTS, inspect_bundle, root_meta, unpack_layout
from ota_metadata import inspect_ota
from ota_trial import run_trial

PATH = ".github/workflows/ota.yml"


def check_inspection(record, workflow_id, commit, path=PATH):
    require(record["workflow_id"] == workflow_id and record["path"] == path,
            "Expected an OTA compatibility run")
    require(record["event"] == "workflow_dispatch" and record["head_branch"] == "main"
            and record["head_sha"] == commit, "Repeat the input inspection on this commit")
    require(record["conclusion"] == "success" and record["status"] == "completed",
            "Input inspection must be complete and successful")
    for repo in ("repository", "head_repository"):
        require(record[repo]["full_name"] == CI_REPO, "Unexpected repository")


def request(lock, archive, build):
    return {
        "repository_commit": os.environ["GITHUB_SHA"],
        "baseline_id": build,
        "baseline_sha256": sha(archive),
        "official_ota_sha256": lock["ota_sha256"],
        "profile_sha256": sha(ROOT / "config/ota.json"),
    }


def prior_check(check_id, expected, workflow_file="ota.yml", prefix="ota-inputs"):
    require(re.fullmatch(r"[1-9][0-9]{0,18}", check_id), "Expected a numeric inspection ID")
    require(workflow_file in ("ota.yml", "sukisu_ota.yml"), "Unexpected OTA workflow")
    workflow = compare.api("workflows/" + workflow_file)
    record = compare.api(f"runs/{check_id}")
    check_inspection(record, workflow["id"], expected["repository_commit"],
                     ".github/workflows/" + workflow_file)
    name = f"{prefix}-{check_id}-{record['run_attempt']}"
    items = compare.api(f"runs/{check_id}/artifacts")["artifacts"]
    match = [a for a in items if a["name"] == name and not a["expired"]]
    require(len(match) == 1, "Select an unexpired inspection, not a rehearsal")
    data = match[0]
    require(0 < data["size_in_bytes"] < 65536, "Unexpected receipt size")
    args = ["gh", "api"]
    if b"--allow-escape-sequences" in run("gh", "api", "--help", capture=True):
        args.append("--allow-escape-sequences")
    blob = run(*args, f"repos/{CI_REPO}/actions/artifacts/{data['id']}/zip", capture=True)
    require("sha256:" + hashlib.sha256(blob).hexdigest() == data["digest"], "Receipt mismatch")
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        require(z.namelist() == ["inspection.json"]
                and z.infolist()[0].file_size <= 65536, "Unexpected inspection files")
        report = json.loads(z.read("inspection.json"))
    require(report["request"] == expected, "Rehearsal inputs differ from the inspected inputs")


def select(top):
    """Only this step receives a read-only GitHub token."""
    top.mkdir()
    source = os.environ["BASELINE_ID"]
    bundle = compare.download(top, source)
    req = request(settings(), bundle, source)
    check_id = os.environ.get("CHECK_ID")
    if check_id:
        prior_check(check_id, req)
    write_json(top / "selected.json", req)


def check(top):
    require("GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ,
            "No GitHub credentials permitted in the test process")
    archive, = top.glob("*.tar.zst")
    lock = settings()
    req = request(lock, archive, os.environ["BASELINE_ID"])
    require(json.loads((top / "selected.json").read_text()) == req, "Selected bundle changed")
    disk(top, 42)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=top) as tmp:
        folder = Path(tmp)
        os.environ["TMPDIR"] = str(folder)
        prepare_tools(folder, lock)
        official = public_ota(folder, lock)
        pkg = inspect_ota(official, lock["release"])
        require(len(pkg.targets) == 38, "Review OTA partition count")
        original_meta = root_meta(official, folder)
        reference.verify(folder, profile())
        original = folder / "reference/grapheneos/spacecraft"
        bundle = folder / "attested"
        info = inspect_bundle(archive, bundle)
        require(info["run_id"] == req["baseline_id"], "Wrong baseline")
        comparison = compare.compare(folder, archive, original)
        files = unpack_layout(official, folder / "layout", bundle, profile()["image_sha256"],
                              original)
        checked = {
            "request": req, "release": lock["release"], "kernel": info["linux_release"],
            "placements": COUNTS, "distinct_modules": 385,
            "excluded_modules": len(lock["unused_modules"]),
            "partitions": len(pkg.targets), "dynamic_groups": pkg.groups,
            "rollback": original_meta["rollback"],
            "btf_differences": len(comparison["btf_section_differs"]),
        }
        summary("### Public inputs verified\n\nTwo signed tags and a full OTA verified. "
                "Matched the board data, all 386 driver placements and 385 unique drivers. "
                "The other 18 kernel outputs stay outside the OTA.")
        if os.environ.get("CHECK_ID"):
            checked["trial"] = run_trial(folder, lock, official, pkg, original_meta,
                                         bundle, files)
            report = "rehearsal.json"
        else:
            summary(f"### Inspection ID {os.environ['GITHUB_RUN_ID']}\n\n"
                    "No test packages were assembled. Review the report before continuing.")
            report = "inspection.json"
    # Only a summary is exported. Temporary images and test credentials have gone out of scope.
    write_json(top / report, checked)


def main():
    top = runner_root()
    require(git(ROOT, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "Checkout mismatch")
    require(sys.argv[1:] in (["select"], ["check"]), "Expected select or check")
    if sys.argv[1] == "select":
        select(top)
    else:
        check(top)


if __name__ == "__main__":
    main()
