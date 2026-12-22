# SPDX-License-Identifier: GPL-2.0-only
"""Authenticate upstream tags and infer the source revisions from published modules."""

import hashlib
import json
import re
import urllib.request
import xml.etree.ElementTree as ET

from common import (
    BANNER,
    COMMIT,
    ORG,
    PREBUILTS,
    RELEASE,
    TRUST,
    checkout,
    require,
    retry_transfer,
    sha,
    summary,
    validate,
    write_json,
)
from kernel import check_trees, inspect_config, inventory, read_image


def download(url, limit=1048576):
    def read():
        request = urllib.request.Request(url, headers={"User-Agent": "kernel-source-review"})
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read(limit + 1)
        require(0 < len(data) <= limit, f"Unexpected response length from {url}")
        return data

    return retry_transfer(read, url)


def channel():
    fields = download("https://releases.grapheneos.org/kodiak-stable", 1024).decode().split()
    require(len(fields) == 4 and fields[2:] == ["kodiak", "stable"], "Invalid stable channel")
    require(re.fullmatch(RELEASE, fields[0]) and fields[1].isdigit(), "Invalid channel fields")
    return fields[0], int(fields[1])


def stable():
    return channel()[0]


def verify_platform(xml, expected):
    root = ET.fromstring(xml)
    rows = root.findall(f"./project[@name='{PREBUILTS}']")
    require(len(rows) == 1, "Missing or ambiguous spacecraft kernel in OS manifest")
    row = rows[0]
    require(row.get("path") == "device/google/spacecraft-kernels/6.18", "Kernel path changed")
    require(row.get("revision") == expected, "OS manifest and prebuilt tag disagree")


def official(top, release):
    """Both the platform and the device prebuilts must be signed by GrapheneOS."""
    signers = download("https://grapheneos.org/allowed_signers", 8192)
    require(hashlib.sha256(signers).hexdigest() == TRUST["allowed_signers_sha256"],
            "GrapheneOS signers changed. Verify the rotation before updating the pin.")
    (top / "allowed_signers").write_bytes(signers)
    platform = checkout(top / "platform", ORG + "platform_manifest.git", release, tag=True)
    ref = top / "reference"
    prebuilts = checkout(ref, ORG + PREBUILTS + ".git", release, tag=True)
    verify_platform((top / "platform/default.xml").read_bytes(), prebuilts)
    return platform, prebuilts


def resolve(repo, prefix):
    require(re.fullmatch("[0-9a-f]{12}", prefix), "Invalid SCM prefix")
    url = f"https://api.github.com/repos/GrapheneOS/{repo}/commits/{prefix}"
    commit = json.loads(download(url, 16 * 1024 * 1024))["sha"]
    require(re.fullmatch(COMMIT, commit) and commit.startswith(prefix), "Unexpected Git commit")
    return commit


def observe(dist):
    image = dist / "Image.lz4"
    version, _ = inspect_config(read_image(image))
    check_trees(dist)
    counts, _, _ = inventory(dist, version)
    common = re.fullmatch(BANNER, version)[1]
    require(common in counts and len(counts) == 2, f"Unexpected module origins: {counts}")
    pixel = next(key for key in counts if key != common)
    return {
        "linux_release": version,
        "image_sha256": sha(image),
        "module_counts": {"common": counts[common], "pixel": counts[pixel]},
    }, pixel, common


def verify(top, lock):
    platform, prebuilts = official(top, lock["os_release"])
    require(platform == lock["platform_commit"], "Unexpected platform commit")
    require(prebuilts == lock["prebuilt_commit"], "Unexpected prebuilt commit")
    facts, pixel, common = observe(top / "reference/grapheneos/spacecraft")
    require(lock["common_commit"].startswith(common), "Wrong common module source")
    require(lock["pixel_commit"].startswith(pixel), "Wrong Pixel module source")
    for key, value in facts.items():
        require(lock[key] == value, f"Reference mismatch in {key}")
    summary(f"### Official reference verified\n\n{facts['linux_release']}\n\n"
            f"Pixel {pixel} · Common {common} · {sum(facts['module_counts'].values())} modules")


def candidate(top, lock, *, release=None):
    """Read-only release discovery. The output cannot trigger a build."""
    release = release or stable()
    platform, prebuilts = official(top, release)
    facts, px, base = observe(top / "reference/grapheneos/spacecraft")
    pixel = resolve("kernel_pixel", px)
    common = resolve("kernel_common-6.18", base)
    path = f"GrapheneOS/kernel_pixel/{pixel}/aosp_manifest.xml"
    data = download(f"https://raw.githubusercontent.com/{path}")
    xml = ET.fromstring(data)
    updated = validate({
        "schema": 1, "device": "kodiak", "target": "spacecraft",
        "os_release": release, **facts, "pixel_commit": pixel, "common_commit": common,
        "platform_commit": platform, "prebuilt_commit": prebuilts,
        "manifest_sha256": hashlib.sha256(data).hexdigest(),
        "manifest_common": xml.find("./project[@path='common']").get("revision"),
        "dependency_count": len(xml.findall("project")),
    })
    # Preserve the reviewed order so an unchanged release produces a byte-identical file.
    write_json(top / "kodiak.json", {key: updated[key] for key in lock})
    changes = [f"- {k}: {v}" for k, v in updated.items() if v != lock[k]]
    if not changes:
        changes = ["The checked-in profile matches stable."]
    summary("### Candidate profile · review only\n\n" + "\n".join(changes))
    return data
