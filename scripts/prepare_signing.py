#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare one private signing workspace from a successful release rehearsal."""

import argparse
import json
import os
import secrets
import subprocess
from pathlib import Path

from common import ROOT, git, require, sha, write_json
from delivery import create_identity
from ota_inputs import settings
from owner_io import api, run_record
from owner_release import successful_report
from sukisu_source import patch_identity
from verify_existing import local_only

TOOLS = ("avbroot", "openssl", "custota_tool")
IDENTITY = ("avb_private", "avb_public", "ota_private", "ota_certificate",
            "expected_avb_public_sha256", "expected_ota_certificate_sha256")


def trial_keys(work, avbroot):
    work.mkdir(mode=0o700)
    password = secrets.token_urlsafe(48)
    env = dict(os.environ, PILOT_KEY_PASSWORD=password)
    private = work / "fixture.pass"
    with private.open("x", encoding="ascii") as dest:
        dest.write(password)
    private.chmod(0o600)
    paths = {k: str(work / n) for k, n in {
        "avb_private": "avb.key", "ota_private": "ota.key",
        "avb_public": "avb.pkmd", "ota_certificate": "ota.crt",
    }.items()}

    def command(*args):
        subprocess.run([avbroot, "key", *args, "--pass-env-var", "PILOT_KEY_PASSWORD"],
                       check=True, env=env, capture_output=True, timeout=180)

    for name, kind in (("avb", "mldsa65"), ("ota", "rsa4096")):
        command("generate-key", "-t", kind, "-o", paths[name + "_private"])
    command("encode-avb", "-k", paths["avb_private"], "-o", paths["avb_public"])
    command("generate-cert", "-k", paths["ota_private"], "-o", paths["ota_certificate"],
            "--subject", "CN=CompatibilityTest")
    return paths


def reviewed(archive, rehearsal, commit):
    run_record(rehearsal, commit, "sukisu_ota.yml", completed=True)
    data = successful_report(rehearsal, "sukisu_ota.yml", f"sukisu-ota-rehearsal-{rehearsal}-1")
    req = data["request"]
    require(req["repository_commit"] == commit and req["variant"] == "release"
            and req["nova_bundle_sha256"] == sha(archive)
            and all(req[k] == v for k, v in patch_identity("release").items())
            and req["profile_sha256"] == sha(ROOT / "config/ota.json")
            and req["kernel_lock_sha256"] == sha(ROOT / "config/kodiak.json")
            and req["nova_lock_sha256"] == sha(ROOT / "config/sukisu.json")
            and data["release"] == settings()["release"]
            and data["trial"]["verified_packages"] == 2
            and data["trial"]["verified_ranges_per_package"] == 7
            and data["trial"]["rejected_unrelated_csig_signer"] is True,
            "The rehearsal does not cover these inputs")
    return {"variant": "release", "commit": commit, "build_id": req["nova_build_id"],
            "bundle_sha256": req["nova_bundle_sha256"], "rehearsal_id": rehearsal}


def prepare(paths, archive, rehearsal, out):
    local_only()
    require(not out.exists() and not out.is_relative_to(ROOT)
            and not paths.is_relative_to(ROOT), "Use private paths and a fresh output directory")
    require(rehearsal.isdigit() and api("commits/main")["sha"] == git(ROOT, "rev-parse", "HEAD")
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "Review a clean main checkout")
    config = json.loads(paths.read_bytes())
    require(set(config) == set(TOOLS + IDENTITY), "Use only the documented owner input fields")
    for key in ("avb_private", "ota_private", "avb_public", "ota_certificate"):
        path = Path(config[key])
        require(path.is_absolute() and path.is_file() and not path.resolve().is_relative_to(ROOT),
                "Use the existing signing identity outside the repository")
    require(sha(Path(config["avb_public"])) == config["expected_avb_public_sha256"]
            and sha(Path(config["ota_certificate"])) == config["expected_ota_certificate_sha256"],
            "Owner public identities do not match the recorded fingerprints")
    commit = git(ROOT, "rev-parse", "HEAD")
    common = reviewed(archive, rehearsal, commit)
    out.mkdir(mode=0o700, parents=True)
    transport = out / "transport"
    create_identity(transport)
    common.update({name: config[name] for name in TOOLS})
    common.update(delivery_tools=str(transport),
                  delivery_identity=str(transport / "delivery.agekey"),
                  signature_limits={"avb": 1, "ota": 4})
    trial = trial_keys(out / "fixture", config["avbroot"])
    require(sha(Path(trial["avb_public"])) != config["expected_avb_public_sha256"]
            and sha(Path(trial["ota_certificate"])) != config["expected_ota_certificate_sha256"],
            "Test and owner identities overlap")
    write_json(out / "pilot.json", {
        **common, **trial, "mode": "test", "nonce": secrets.token_hex(16),
        "work_directory": str(out / "pilot"),
    })
    write_json(out / "owner.json", {
        **common, **config, "mode": "owner", "nonce": secrets.token_hex(16),
        "work_directory": str(out / "owner"),
    })
    print("Private session files prepared. Run the disposable pilot next.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--rehearsal", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.identity.resolve(), args.kernel.resolve(), args.rehearsal, args.output.resolve())
