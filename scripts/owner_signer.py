#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Local, run-bound signing assistant. Never compiles or assembles firmware."""

import argparse
import getpass
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from common import CI_REPO, ROOT, git, require, write_json
from delivery import check_pilot_delivery, local_recipient
from owner_crypto import custota_signature, sign, trust_files, unlock_check
from owner_io import api, artifacts, dispatch_response, run_record, small_artifact
from owner_protocol import (
    canonical,
    check_metadata_request,
    check_request,
    context,
    encoded,
)


def status(folder, phase, **extra):
    existing = folder / "status.json"
    old = json.loads(existing.read_bytes()) if existing.exists() else {}
    state = {**old, "phase": phase, **extra}
    temp = folder / "status.pending.json"
    write_json(temp, state)
    os.replace(temp, folder / "status.json")
    print(phase + (" " + str(extra.get("run_id", "")) if extra else ""), flush=True)


def start(config, trust):
    require(api("commits/main")["sha"] == config["commit"], "Reviewed main commit changed")
    inputs = {
        "variant": config["variant"],
        "build_id": config["build_id"], "rehearsal_id": config["rehearsal_id"],
        "mode": config["mode"], "pilot_id": config.get("pilot_id", ""),
        "nonce": config["nonce"], "public_trust": encoded(canonical(trust)),
        "delivery_recipient": config["recipient"],
    }
    api("actions/workflows/owner_release.yml/dispatches", {"ref": "main", "inputs": inputs})
    title = f"Package Nova {config['mode']} {config['nonce']}"
    for _ in range(30):
        rows = api("actions/workflows/owner_release.yml/runs?event=workflow_dispatch&per_page=30")
        selected = [r for r in rows["workflow_runs"] if r["display_title"] == title]
        require(len(selected) <= 1, "Ambiguous dispatched signing run")
        if selected:
            return str(selected[0]["id"])
        time.sleep(3)
    raise TimeoutError("The dispatched owner run did not appear")


def service(config, folder, trust, password):
    run_id = start(config, trust)
    ctx = context(config["commit"], run_id, "1", config["nonce"], config["mode"], trust,
                  config["build_id"], config["bundle_sha256"], config["variant"],
                  recipient=config["recipient"])
    write_json(folder / "session.json", {"context": ctx, "trust": trust})
    counts = {"avb": 0, "ota": 0}
    completed = set()
    status(folder, "waiting-for-signatures", run_id=run_id)
    print(f"https://github.com/{CI_REPO}/actions/runs/{run_id}", flush=True)
    until = time.monotonic() + 9000
    while time.monotonic() < until:
        record = run_record(run_id, ctx["commit"], "owner_release.yml")
        require(record["status"] != "completed", "Packaging stopped before metadata was signed")
        known = artifacts(run_id)
        prefix = f"owner-request-{run_id}-"
        for meta in known:
            if not meta["name"].startswith(prefix):
                continue
            request_id = meta["name"][len(prefix):]
            require(re.fullmatch(r"[a-f0-9]{64}", request_id), "Invalid request artifact name")
            if request_id in completed:
                continue
            item = small_artifact(meta, "request.json")
            require(item["id"] == request_id, "Artifact and request identities disagree")
            write_json(folder / (request_id + "-request.json"), item)
            if item["kind"] == "signature":
                check_request(item, ctx, trust)
                role = item["role"]
                counts[role] += 1
                limits = config.get("signature_limits", {"avb": 2, "ota": 6})
                require(counts[role] <= limits[role], "Unexpected number of signing operations")
                reply = sign(config, item, ctx, trust, password, folder)
                dispatch_response(ctx, request_id, reply, folder)
                status(folder, "signature-returned", run_id=run_id, counts=counts)
                completed.add(request_id)
            else:
                require(counts["avb"] >= 1 and counts["ota"] >= 3, "Incomplete OTA signing")
                status(folder, "signing-custota-metadata", run_id=run_id, counts=counts)
                metadata = check_metadata_request(item, ctx)
                csig = custota_signature(config, metadata, password, folder)
                reply = {"context": ctx, "request_id": request_id, "kind": "custota",
                         "ota_sha256": item["ota_sha256"], "csig": encoded(csig)}
                dispatch_response(ctx, request_id, reply, folder)
                status(folder, "signing-finished", run_id=run_id, counts=counts,
                       ota_sha256=item["ota_sha256"])
                return
        time.sleep(4)
    raise TimeoutError("Signing session expired")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--fixture-pass-file", type=Path)
    args = parser.parse_args()
    require(os.environ.get("GITHUB_ACTIONS") != "true", "Private signing stays on the owner's PC")
    config = json.loads(args.config.read_bytes())
    require(config["mode"] in ("test", "owner")
            and git(ROOT, "rev-parse", "HEAD") == config["commit"]
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "Use the exact reviewed, clean local commit")
    account = subprocess.check_output(["gh", "api", "user", "--jq", ".login"], text=True).strip()
    require(account == CI_REPO.split("/")[0], "Wrong GitHub account")
    folder = Path(config["work_directory"]).resolve()
    require(not folder.is_relative_to(ROOT) and not folder.exists(),
            "Use a new local session directory outside the public repository")
    folder.mkdir(parents=True)
    try:
        trust = trust_files(config, folder / "public")
        config["recipient"] = local_recipient(config)
        planned = context(config["commit"], "0", "1", config["nonce"], config["mode"], trust,
                          config["build_id"], config["bundle_sha256"], config["variant"],
                          recipient=config["recipient"])
        require(config["rehearsal_id"].isdigit(), "Invalid rehearsal ID")
        require(api("commits/main")["sha"] == config["commit"], "Reviewed main commit changed")
        if config["mode"] == "owner":
            from owner_release import successful_report
            pilot = config.get("pilot_id")
            if not pilot:
                finished = json.loads((args.config.parent / "pilot/status.json").read_bytes())
                require(finished["phase"] == "signing-finished", "Pilot signatures incomplete")
                pilot = config["pilot_id"] = finished["run_id"]
            require(pilot.isdigit(), "Missing external-signing pilot")
            report = successful_report(pilot, "owner_release.yml", f"owner-result-{pilot}")
            require(report["verified"] is True and report["context"]["mode"] == "test"
                    and report["context"]["variant"] == planned["variant"]
                    and report["context"]["delivery_sha256"] == planned["delivery_sha256"]
                    and report["context"]["build_id"] == config["build_id"]
                    and report["rehearsal_id"] == config["rehearsal_id"]
                    and report["context"]["commit"] == config["commit"]
                    and report["context"]["bundle_sha256"] == config["bundle_sha256"],
                    "The pilot does not cover this owner session")
            check_pilot_delivery(config, report)
        status(folder, "ready-for-passphrase")
        print(f"GrapheneOS {profile_release(config)} / {config['variant']} "
              f"/ kernel run {config['build_id']}", flush=True)
        print("Private keys stay on this PC. Firmware assembly runs on GitHub Actions.", flush=True)
        if args.fixture_pass_file:
            require(config["mode"] == "test", "Fixture passwords are forbidden for owner keys")
            password = args.fixture_pass_file.read_bytes().rstrip(b"\r\n")
            require(password and b"\n" not in password and b"\r" not in password,
                    "Expected one nonempty test passphrase line")
            unlock_check(config, trust, password)
        else:
            require(config["mode"] == "owner", "Use a dedicated test identity for the pilot")
            require(sys.stdin.isatty(), "Open an interactive terminal for the hidden passphrase")
            for attempt in range(3):
                password = getpass.getpass("GrapheneOS key passphrase (hidden): ").encode()
                try:
                    require(password and not any(c in password for c in (b"\n", b"\r", b"\0")),
                            "Enter one nonempty passphrase line")
                    unlock_check(config, trust, password)
                    break
                except ValueError:
                    del password
                    if attempt == 2:
                        raise
                    status(folder, "retry-passphrase", attempts_left=2 - attempt)
                    print("Key check failed. Check keyboard layout and try again.", flush=True)
        status(folder, "keys-verified")
        service(config, folder, trust, password)
    except Exception as exc:
        # Keep private key errors and subprocess argument dumps out of reports and public logs.
        reason = str(exc)[:240] if isinstance(exc, ValueError) else "See the failed public step"
        status(folder, "stopped", error=type(exc).__name__, reason=reason)
        raise RuntimeError("Signing stopped. No key or passphrase was uploaded.") from None
    finally:
        if "password" in locals():
            del password


def profile_release(config):
    from common import profile
    return profile()["os_release"]


if __name__ == "__main__":
    main()
