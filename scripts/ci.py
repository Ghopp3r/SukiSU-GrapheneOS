#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Manually dispatched, hosted-only operations."""

import argparse
import json
import os
import re

import reference
import sources
from common import (
    CI_REPO,
    PROFILE,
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
from package import pack


def check_run(record, current, workflow_id):
    # A custom run-name can replace name in the run API. Match the workflow identity.
    require(record["workflow_id"] == workflow_id, "Use a Preflight run")
    require(record["path"] == ".github/workflows/preflight.yml", "Unexpected workflow")
    require(record["status"] == "completed" and record["conclusion"] == "success",
            "The preflight run must finish successfully")
    require(record["event"] == "workflow_dispatch", "Expected a manually reviewed run")
    require(record["head_branch"] == "main" and record["head_sha"] == current,
            "Run Preflight again on the current main commit")
    for field in ("repository", "head_repository"):
        require(record[field]["full_name"].lower() == CI_REPO.lower(), "Unexpected repository")


def authorize(run_id):
    require(re.fullmatch(r"[1-9][0-9]{0,18}", run_id), "Expected a numeric Preflight run ID")
    workflow = json.loads(run("gh", "api", f"repos/{CI_REPO}/actions/workflows/preflight.yml",
                              capture=True))
    record = json.loads(run("gh", "api", f"repos/{CI_REPO}/actions/runs/{run_id}",
                            capture=True))
    require(str(record["id"]) == run_id, "Run ID mismatch")
    check_run(record, os.environ["GITHUB_SHA"], workflow["id"])
    summary(f"### Preflight approved\n\nVerified successful run [{run_id}]"
            f"(https://github.com/{CI_REPO}/actions/runs/{run_id}) for this commit.")


def receipt(top, lock):
    return {
        "profile_sha256": sha(PROFILE),
        "manifest_sha256": sha(top / "resolved.xml"),
        "commit": os.environ["GITHUB_SHA"],
        "runner_job": os.environ["GITHUB_JOB"],
        "run_id": os.environ["GITHUB_RUN_ID"],
        "linux_release": lock["linux_release"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=("authorize", "updates", "prepare", "build", "pack"))
    task = parser.parse_args().task
    top = runner_root()
    lock = profile()
    require(git(ROOT, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "Checkout mismatch")
    if task == "authorize":
        authorize(os.environ["PREFLIGHT_ID"])
        return
    if task in ("prepare", "updates"):
        top.mkdir()
        if task == "updates":
            from updates import propose
            propose(top)
            return
        disk(top, 90)
        reference.verify(top, lock)
        sources.sync(top, lock)
        sources.analyze(top)
        write_json(top / "ready.json", receipt(top, lock))
        return
    require(os.environ["GITHUB_WORKFLOW"] == "Build baseline", "Unexpected build workflow")
    require(json.loads((top / "ready.json").read_text()) == receipt(top, lock),
            "This job did not verify the current source lock")
    if task == "build":
        sources.verify_sources(top, lock)
        disk(top, 45)
        run("./build_spacecraft.sh", *sources.flags(top), cwd=top / "kernel", timeout=14400)
    elif task == "pack":
        pack(top, lock)


if __name__ == "__main__":
    main()
