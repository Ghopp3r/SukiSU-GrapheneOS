#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Sanity checks for the Git index. This complements manual review of the diff."""

import re
from pathlib import PurePosixPath

from common import ROOT, TRUST, git, profile, require, run

FILES = {"README.md", "LICENSE", "SECURITY.md", ".gitattributes", ".gitignore"}
FILES.update({"config/nova-diagnostic.patch", "config/nova-argv.patch", "ci/argv_test.c"})
FILES.update({"config/nova-release.patch", "ruff.toml"})
SUFFIXES = {
    "scripts": (".py", ".sh"),
    "config": (".json",),
    "tests": (".py",),
    "docs": (".md",),
    ".github/workflows": (".yml",),
    "ci": (".json", ".mjs"),
}
FORBIDDEN = [
    rb"AGE-SECRET-KEY-[A-Z0-9-]{40,}",
    rb"(?i)https?://[A-Za-z0-9.-]{2,}:[a-z0-9_~!.-]{10,}@",
    rb"(?i)\b(?:boot_id|android_id|serial_number)[\"']?\s*[:=]\s*[\"'][A-Z0-9-]{12,}",
    rb"(?i)\"(?:avb_private|ota_private|delivery_identity)\"\s*:\s*\"(?:[a-z]:|/)",
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    rb"\bgh[pousr]_[A-Za-z0-9]{30,}",
    rb"\bgithub_pat_[A-Za-z0-9_]{35,}",
    rb"(?i)\b(?:[a-z]:\\(?:users|projects)\\|/mnt/[a-z]/|/home/[^/\s]+/\.ssh/)",
    rb"(?i)\b(?:adb|fastboot)\s+-s\s+[a-z0-9]{8,}",
]


def policy(name, content):
    path = PurePosixPath(name)
    require(name in FILES or path.suffix in SUFFIXES.get(str(path.parent), ()),
            f"Review unexpected tracked file: {name}")
    limit = 512 * 1024 if name == "ci/package-lock.json" else 128 * 1024
    require(len(content) < limit and b"\0" not in content, f"Unexpected binary: {name}")
    require(b"\r" not in content and content.endswith(b"\n"), f"Use LF and final newline: {name}")
    data = content.decode("utf-8")
    for rule in FORBIDDEN:
        require(not re.search(rule, content), f"Private content detected in {name}")
    if path.suffix in (".py", ".sh"):
        for i, line in enumerate(data.splitlines(), start=1):
            require(len(line) <= 100 and line == line.rstrip(), f"Style: {name}:{i}")
    if path.suffix == ".yml":
        require("workflow_dispatch" in data, f"Manual dispatch required: {name}")
        require(not re.search(r"(?m)^\s*(push|pull_request\S*|workflow_run|schedule):", data),
                f"Unexpected trigger: {name}")
        require("self-hosted" not in data and "secrets." not in data, "Unexpected privileges")
        require("contents: write" not in data, "Repository writes are not needed")
        for action in re.findall(r"(?m)^\s*(?:-\s*)?uses:\s+(\S+)", data):
            require(re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", action),
                    f"Unexpected action or floating version: {action}")
    if path.suffix == ".md":
        for href in re.findall(r"\]\(([^)]+)\)", data):
            if href.startswith(("https://", "#")):
                continue
            dest = (ROOT / path.parent / href.split("#")[0]).resolve()
            require(dest.is_relative_to(ROOT) and dest.is_file(), f"Broken link: {href}")


def main():
    profile()
    require(re.fullmatch(r"[a-f0-9]{64}", TRUST["allowed_signers_sha256"]), "Bad trust pin")
    require(len(TRUST["required_settings"]) >= 16, "Check the kernel settings policy")
    require(not git(ROOT, "diff", "--name-only"), "Stage or review local changes first")
    entries = git(ROOT, "ls-files", "-s").splitlines()
    require(entries, "No files in Git index")
    for entry in entries:
        fields, name = entry.split("\t", 1)
        mode, digest, stage = fields.split()
        require(mode in ("100644", "100755") and stage == "0", "Only regular files allowed")
        policy(name, run("git", "-C", ROOT, "cat-file", "blob", digest, capture=True))
    print(f"Checked {len(entries)} tracked files and the active profile.")


if __name__ == "__main__":
    main()
