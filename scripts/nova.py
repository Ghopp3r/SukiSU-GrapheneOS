#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare reviewed Nova metadata as text. Never execute upstream files."""

import argparse
import hashlib
import json
import re

from common import COMMIT, DIGEST, ROOT, profile, require, runner_root, summary, write_json
from kernel import inspect_config, read_image
from reference import download, official

PIN_FILE = ROOT / "config/nova.json"
REPOSITORY = "SukiSU-Nova/SukiSU-Nova"
SKIP = "not declared"
FILE_SETS = [
    {"Kconfig", "Kbuild"},
    {"Kconfig", "Makefile", "ksu_main.c"},
    {"Kconfig", "Makefile", "ksu.c"},
]


def kconfig_value(source, key):
    """Report just the declared default, never infer an effective runtime value."""
    blocks = re.split(r"(?m)^(?:menu)?config\s+", source)[1:]
    hits = [b for b in blocks if b.splitlines()[0].strip() == key]
    if not hits:
        return SKIP
    require(len(hits) == 1, f"Multiple declarations of {key}")
    values = re.findall(r"(?m)^[ \t]*default[ \t]+([ny])[ \t]*$", hits[0])
    return {"y": "on", "n": "off"}.get(values[0], "review") if len(values) == 1 else "review"


def inspect_one(pin, read):
    commit = pin["commit"]
    require(re.fullmatch(COMMIT, commit), "Expected an immutable source revision")
    require(set(pin["files"]) in FILE_SETS, "Unexpected metadata file list")
    files = {}
    for path, digest in pin["files"].items():
        require(re.fullmatch(DIGEST, digest), "Invalid SHA-256 pin")
        data = read(commit, path)
        require(hashlib.sha256(data).hexdigest() == digest, f"Changed input {commit}/{path}")
        files[path] = data.decode("utf-8")
    config = files["Kconfig"]
    require(re.search(r"(?m)^config KSU$", config), "Missing KSU settings")
    sources = "\n".join(files.values())
    feature_lines = re.findall(
        r"(?m)^(?:kernelsu-objs\s*\+=|#include)\s+.*(?:_hide|_spoof).*\.(?:o|c)\b",
        sources,
    )
    return {
        "label": pin["label"],
        "commit": commit,
        "kpm_default": kconfig_value(config, "KPM"),
        "susfs_default": kconfig_value(config, "KSU_SUSFS"),
        "adb_root_default": kconfig_value(config, "KSU_FEATURE_ADBROOT"),
        "visibility_or_spoof_references": len(feature_lines),
        "dynamic_version_queries": "CURL_BIN" in sources,
        "requires_review": True,
    }


def fetch(commit, path):
    return download(f"https://raw.githubusercontent.com/{REPOSITORY}/{commit}/kernel/{path}")


def inspect_pins(read, cfg):
    pins = json.loads(PIN_FILE.read_text(encoding="utf-8"))
    require(pins["schema"] == 1 and pins["profiles"], "Invalid Nova metadata lock")
    reports = [inspect_one(pin, read) for pin in pins["profiles"]]
    require(len({r["commit"] for r in reports}) == len(reports), "Duplicate source revision")
    settings = ("KPROBES", "KRETPROBES", "EXT4_FS", "HAVE_SYSCALL_TRACEPOINTS",
                "MODULE_SIG_FORCE", "RANDSTRUCT_FULL")
    return {
        "scope": "static review only",
        "kernel_config": {key: f"CONFIG_{key}=y" in cfg.splitlines() for key in settings},
        "candidates": reports,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    top = runner_root()
    top.mkdir()
    lock = profile()
    refs = official(top, lock["os_release"])
    require(refs == (lock["platform_commit"], lock["prebuilt_commit"]), "Unexpected release")
    image = top / "reference/grapheneos/spacecraft/Image.lz4"
    require(hashlib.sha256(image.read_bytes()).hexdigest() == lock["image_sha256"],
            "Unexpected reference kernel")
    version, cfg = inspect_config(read_image(image))
    require(version == lock["linux_release"], "Unexpected Linux version")
    report = inspect_pins(fetch, cfg)
    report["kernel"] = version
    write_json(top / "nova-review.json", report)
    lines = [
        "### Static review of pinned Nova revisions",
        "",
        version,
        "",
        "| Source | KPM default | SUSFS switch | ADB root switch | Review flags |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["candidates"]:
        url = f"https://github.com/{REPOSITORY}/tree/{row['commit']}"
        lines.append(
            f"| [{row['label']}]({url}) | {row['kpm_default']} | {row['susfs_default']} "
            f"| {row['adb_root_default']} | {row['visibility_or_spoof_references']} |"
        )
    lines += [
        "",
        "Review flags count references to hiding and spoofing components. "
        "Conditional references may be inactive.",
        "",
        "Defaults describe source declarations. A missing switch does not establish absence.",
        "",
        "**No upstream scripts executed. No compilation or installation.**",
    ]
    summary("\n".join(lines))


if __name__ == "__main__":
    main()
