# SPDX-License-Identifier: GPL-2.0-only
"""Propose a matching kernel, integration and signed full OTA without changing Git."""

import json
import os
from datetime import date
from pathlib import Path

import reference
from common import (
    ROOT,
    disk,
    profile,
    require,
    run,
    runner_root,
    same_kernel_inputs,
    sha,
    summary,
    write_json,
)
from ota_inputs import authenticate_ota, prepare_tools, settings
from ota_layout import COUNTS, check_placement, root_meta
from ota_metadata import inspect_ota
from sources import read_projects
from sukisu_source import integration_text, pins, release_lock


def forward(previous, proposed):
    """Treat backports with the same patch level as normal, but never lower a floor."""
    require(proposed["device"] == previous["device"] == "kodiak", "Unexpected device")
    require(proposed["release"] >= previous["release"], "Older release on the channel")
    require(proposed["timestamp"] >= previous["timestamp"], "Older build timestamp")
    require(date.fromisoformat(proposed["security_patch"]) >=
            date.fromisoformat(previous["security_patch"]), "Older Android security patch")
    require(proposed["rollback_index"] >= previous["rollback_index"], "Rollback index decreased")
    require(proposed["partition_count"] == previous["partition_count"],
            "Review the new partition layout")
    if proposed["release"] == previous["release"]:
        require(proposed == previous, "Existing release was republished with different inputs")


def integration(top, kernel):
    """Record new Kbuild inputs only after checking the integration still applies."""
    import hashlib

    old = pins()
    release_lock()
    files = {}
    base = "https://raw.githubusercontent.com/GrapheneOS/kernel_common-6.18/"
    base += kernel["common_commit"]
    for name in old["integration_files"]:
        data = reference.download(f"{base}/{name}", 4 * 1024 ** 2)
        integration_text(name, data.decode(), old)
        files[name] = hashlib.sha256(data).hexdigest()
    updated = {**old, "integration_files": files}
    write_json(top / "sukisu.json", updated)
    return updated


def verify_layout(dist, official):
    lists = {}
    for part in COUNTS:
        rows = (dist / f"{part}.modules.load").read_text().splitlines()
        names = [Path(row).name for row in rows]
        require(len(names) == len(set(names)), "Duplicate driver in load order")
        lists[part] = names
    used = check_placement(lists)
    available = {p.name for p in dist.glob("*.ko")}
    require(used <= available and sorted(available - used) == official["unused_modules"],
            "Review changes to the signed driver inventory")


def signed_ota(top, old, release, timestamp):
    prepare_tools(top, old, verifier_only=True)
    name = f"kodiak-ota_update-{release}.zip"
    ota = top / name
    run("curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
        "--retry", "3", "--connect-timeout", "30", "--max-time", "900",
        "--max-filesize", 4 * 1024 ** 3, "--output", ota,
        "https://releases.grapheneos.org/" + name, timeout=1800)
    authenticate_ota(top, old, ota)
    package = inspect_ota(ota, release)
    header = root_meta(ota, top)
    require(package.identity["timestamp"] == timestamp and header["location"] == 0,
            "Channel timestamp or rollback location mismatch")
    proposed = {
        **old, "release": release, "ota_sha256": sha(ota), "ota_bytes": ota.stat().st_size,
        "security_patch": package.identity["patch"], "timestamp": timestamp,
        "rollback_index": header["rollback"], "partition_count": len(package.targets),
    }
    forward(old, proposed)
    write_json(top / "ota.json", proposed)
    return proposed


def propose(top):
    runner_root()
    require(os.environ["GITHUB_WORKFLOW"] == "Check for updates", "Wrong update workflow")
    disk(top, 7)
    before = profile()
    previous = settings()
    release, timestamp = reference.channel()
    require(release >= before["os_release"], "Unexpected stable rollback")
    manifest = reference.candidate(top, before, release=release)
    kernel = json.loads((top / "kodiak.json").read_bytes())
    read_projects(manifest, kernel)
    verify_layout(top / "reference/grapheneos/spacecraft", previous)
    nova = integration(top, kernel)
    ota = signed_ota(top, previous, release, timestamp)
    if release == before["os_release"]:
        require(before == kernel and pins() == nova, "Changed kernel for an existing release")
    require(reference.channel() == (release, timestamp), "Stable changed during review")
    changes = {}
    for name, old, new in (("kodiak", before, kernel), ("sukisu", pins(), nova),
                           ("ota", previous, ota)):
        changes[name] = sorted(k for k in old if old[k] != new[k])
    changed = any(changes.values())
    reuse = same_kernel_inputs(before, kernel) and not changes["sukisu"]
    files = ("kodiak.json", "sukisu.json", "ota.json")
    report = {
        "commit": os.environ["GITHUB_SHA"], "run_id": os.environ["GITHUB_RUN_ID"],
        "before": {n: sha(ROOT / "config" / n) for n in files},
        "after": {n: sha(top / n) for n in files}, "changed": changes,
        "release": release, "security_patch": ota["security_patch"],
        "update_available": changed, "kernel_inputs_unchanged": reuse,
        "operator_review_required": True,
    }
    write_json(top / "update-review.json", report)
    action = ("No change." if not changed else
              "Review reuse of the matching release kernel." if reuse else
              "Rebuild the kernel and verify the full OTA.")
    summary(f"### GrapheneOS {release} · patch {ota['security_patch']}\n\n{action}\n\n"
            "The complete OTA was verified with the pinned upstream identities. "
            "Review all three files together. No branch or device was changed.")
