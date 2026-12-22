#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Receive a signed OTA locally. No build, key export, ADB or installation."""

import argparse
import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from common import CI_REPO, ROOT, git, require, run, sha, write_json
from delivery import decrypt, local_recipient, result_names, subjects
from ota_inputs import settings
from ota_layout import CORE, REPLACED, root_meta
from ota_metadata import inspect_ota
from owner_crypto import read_custota
from owner_io import artifacts, download_large, run_record, small_member
from owner_protocol import context, ota_name
from sukisu_source import patch_identity
from verify_existing import local_only


def attest(path, commit):
    run("gh", "attestation", "verify", path, "--repo", CI_REPO,
        "--signer-workflow", CI_REPO + "/.github/workflows/owner_release.yml",
        "--source-digest", commit, "--source-ref", "refs/heads/main",
        "--deny-self-hosted-runners", timeout=180)


def session(config):
    require(config["mode"] == "owner" and config["variant"] == "release",
            "Use the reviewed release owner session")
    require(git(ROOT, "rev-parse", "HEAD") == config["commit"]
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "Check out the reviewed packaging commit")
    folder = Path(config["work_directory"])
    status = json.loads((folder / "status.json").read_bytes())
    require(status["phase"] == "signing-finished", "Signing did not finish")
    record = json.loads((folder / "session.json").read_bytes())
    ctx = context(config["commit"], status["run_id"], "1", config["nonce"], "owner",
                  record["trust"], config["build_id"], config["bundle_sha256"],
                  config["variant"], recipient=local_recipient(config))
    require(ctx == record["context"], "Local session inputs changed")
    run_record(ctx["run_id"], ctx["commit"], "owner_release.yml", completed=True)
    return ctx, status["ota_sha256"]


def receive(config, ctx, folder):
    run_id = ctx["run_id"]
    files = artifacts(run_id)
    meta, = [a for a in files if a["name"] == f"owner-result-{run_id}"]
    checks, = [a for a in files if a["name"] == f"owner-subjects-{run_id}"]
    manifest = small_member(checks, "subjects.txt")
    archive = folder / "transfer.zip"
    if not archive.exists():
        download_large(meta, archive)
    require("sha256:" + sha(archive) == meta["digest"], "Transfer archive changed")
    names = result_names(ota_name(ctx))
    encrypted = [name + ".age" for name in names]
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        sealed = Path(tmp)
        plain = sealed / "plain"
        plain.mkdir()
        with zipfile.ZipFile(archive) as z:
            require(sorted(z.namelist()) == sorted(encrypted), "Unexpected transfer members")
            for name in encrypted:
                item = z.getinfo(name)
                limit = 4 * 1024 ** 3 if name.endswith(".zip.age") else 1024 ** 2
                require(0 < item.file_size < limit and not item.is_dir(), "Bad member size")
                with z.open(item) as src, (sealed / name).open("xb") as dest:
                    shutil.copyfileobj(src, dest, length=4 * 1024 ** 2)
                attest(sealed / name, ctx["commit"])
        for name in names:
            decrypt(config, sealed / (name + ".age"), plain / name)
            attest(plain / name, ctx["commit"])
        require(manifest == (subjects(plain, names) + subjects(sealed, encrypted)).encode(),
                "Delivery checksums differ from the attested files")
        require((plain / "SHA256SUMS").read_bytes() == subjects(plain, names[:-1]).encode(),
                "Invalid package checksums")
        candidate = folder / "candidate"
        require(not candidate.exists(), "Use a fresh destination")
        plain.rename(candidate)
    return candidate


def verify(config, ctx, candidate, expected_hash):
    pins = settings()
    report = json.loads((candidate / "verification.json").read_bytes())
    ota = candidate / ota_name(ctx)
    csig = Path(str(ota) + ".csig")
    avb, cert = Path(config["avb_public"]), Path(config["ota_certificate"])
    require(report["verified"] is True and report["context"] == ctx
            and report["rehearsal_id"] == config["rehearsal_id"]
            and report["installable_package"] is True and report["private_keys_on_runner"] is False
            and report["system_and_recovery_trust_verified"] is True
            and report["instrumented"] is False
            and report["release_patch_sha256"] == patch_identity("release")["release_patch_sha256"]
            and report["diagnostic_patch_sha256"] is None and report["argv_patch_sha256"] is None,
            "Unexpected profile or owner verification report")
    require(sha(avb) == config["expected_avb_public_sha256"] == report["avb_public_sha256"]
            and sha(cert) == config["expected_ota_certificate_sha256"]
            == report["ota_certificate_sha256"], "Owner signing identities changed")
    require(sha(ota) == expected_hash == report["ota_sha256"]
            and sha(csig) == report["csig_sha256"],
            "Signed hashes changed")
    expected = {"version": 2, "full": {"location_ota": ota.name, "location_csig": csig.name}}
    require(json.loads((candidate / "kodiak.json").read_bytes()) == expected,
            "Unexpected local Custota manifest")
    binary = Path(config["avbroot"]).resolve(strict=True)
    require(binary.name in ("avbroot", "avbroot.exe"), "Expected the verified avbroot binary")
    os.environ["PATH"] = str(binary.parent) + os.pathsep + os.environ["PATH"]
    require(Path(shutil.which("avbroot")).resolve() == binary, "Wrong avbroot on PATH")
    run(binary, "ota", "verify", "-i", ota, "--public-key-avb", avb, "--cert-ota", cert,
        "--log-level", "warn", timeout=1200)
    with tempfile.TemporaryDirectory(dir=candidate.parent) as tmp:
        vb = root_meta(ota, Path(tmp))
    require(vb["digest"] == report["vbmeta_digest"] and report["verification_flags"] == 0
            and vb["location"] == 0
            and vb["rollback"] == report["rollback_index"] == pins["rollback_index"],
            "Unexpected signed vbmeta or rollback policy")
    with zipfile.ZipFile(ota) as z:
        require(z.read("META-INF/com/android/otacert") == cert.read_bytes(), "Wrong certificate")
    signed = json.loads(read_custota(config, csig))
    package = inspect_ota(ota, pins["release"], signed, vb["digest"])
    require(len(package.targets) == pins["partition_count"]
            and package.identity["patch"] == pins["security_patch"]
            and package.identity["timestamp"] == pins["timestamp"]
            and report["verified_custota_ranges"] == len(package.locations) == 7
            and set(report["changes_vs_official"]) == {*CORE, *REPLACED},
            "Unexpected update identity, partitions or signed ranges")
    return package


def stage(candidate, folder, ota):
    dest = folder / "Custota"
    require(not dest.exists(), "Refusing to overwrite an existing Custota directory")
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        delivery = Path(tmp) / "Custota"
        delivery.mkdir()
        for name in result_names(ota)[:3]:
            shutil.copyfile(candidate / name, delivery / name)
            require(sha(delivery / name) == sha(candidate / name), "Local delivery copy changed")
        delivery.rename(dest)
    return dest


def main():
    local_only()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="Local owner session JSON")
    parser.add_argument("--output", type=Path, required=True, help="Private output directory")
    args = parser.parse_args()
    folder = args.output.resolve()
    require(not folder.is_relative_to(ROOT), "Keep owner results outside the repository")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not any((folder / n).exists() for n in ("candidate", "Custota")),
            "Choose a new output directory")
    config = json.loads(args.config.read_bytes())
    ctx, expected = session(config)
    candidate = receive(config, ctx, folder)
    package = verify(config, ctx, candidate, expected)
    write_json(folder / "verified.json", {"identity": package.identity, "ota_sha256": expected,
                                         "target_count": len(package.targets), "context": ctx})
    dest = stage(candidate, folder, ota_name(ctx))
    print(f"Verified the signed release and staged three local files in {dest}.")
    print("No phone operation performed.")


if __name__ == "__main__":
    main()
