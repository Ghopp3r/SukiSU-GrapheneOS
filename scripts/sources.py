# SPDX-License-Identifier: GPL-2.0-only
"""Resolve the signed module identities into an isolated, pinned Kleaf workspace."""

import concurrent.futures
import dataclasses
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath

from common import COMMIT, ORG, checkout, disk, git, require, run, sha, summary

REMOTES = {
    "aosp": "https://android.googlesource.com/",
    "grapheneos": ORG,
    "nanopb": "https://github.com/nanopb/",
}
LINKS = {
    "MODULE.bazel": ("build/kernel", "kleaf/bzlmod/bazel.MODULE.bazel"),
    ".clang-format": ("common", ".clang-format"),
    "aosp": ("common", "."),
    "bionic": ("external/bionic", "."),
    "private/google-modules/dpa/nanopb/runtime": ("external/nanopb-c", "pb*.[ch]"),
}


@dataclasses.dataclass(frozen=True)
class Project:
    path: str
    url: str
    commit: str


def safe_path(name):
    parts = name.split("/")
    require(all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._+-]*", part) for part in parts),
            f"Invalid project name or path: {name}")
    return name


def read_projects(data, lock):
    """Keep the upstream manifest intact. Serialize a separate, effective manifest."""
    root = ET.fromstring(data)
    require(root.tag == "manifest", "Expected an AOSP manifest")
    require(all(x.tag in {"remote", "default", "project"} for x in root),
            "Review new manifest constructs")
    remotes = {e.attrib["name"]: e.attrib["fetch"] for e in root.findall("remote")}
    require(remotes == REMOTES, "Unexpected project remotes")
    require(root.find("default").get("remote") == "aosp", "Default remote changed")
    projects = []
    paths = set()
    links = {}
    for entry in root.findall("project"):
        path = safe_path(entry.attrib["path"])
        require(path == "common" or path.startswith(("build/", "external/", "prebuilts/")),
                f"Unexpected destination {path}")
        require(not any(path == p or path.startswith(p + "/") or p.startswith(path + "/")
                        for p in paths), f"Conflicting project path: {path}")
        paths.add(path)
        repo = safe_path(entry.attrib["name"])
        remote = entry.get("remote", "aosp")
        url = remotes[remote] + repo
        revision = entry.attrib["revision"]
        require(re.fullmatch(COMMIT, revision), f"Moving reference: {path}")
        if path == "common":
            require(url == ORG + "kernel_common-6.18", "Unexpected common repository")
            require(revision == lock["manifest_common"], "Original common revision changed")
            revision = lock["common_commit"]
            entry.set("revision", revision)
        for link in entry:
            require(link.tag == "linkfile", "Only reviewed link files are supported")
            dest = link.attrib["dest"]
            require(dest not in links, "Ambiguous manifest link")
            links[dest] = (path, link.attrib["src"])
        projects.append(Project(path, url, revision))
    require(len(projects) == lock["dependency_count"], "Dependency count changed")
    require(links == LINKS, "Review changes to the Kleaf workspace links")
    return projects, ET.tostring(root, encoding="utf-8", xml_declaration=True)


def validate_links(work):
    # Four links are already tracked by kernel_pixel. The nanopb C runtime is a glob.
    for dest, (project, source) in LINKS.items():
        path = work / dest
        if project == "external/nanopb-c":
            continue
        target = (work / project / source).resolve(strict=True)
        require(path.is_symlink() and path.resolve(strict=True) == target,
                f"Unexpected upstream link: {path}")
    dest = work / "private/google-modules/dpa/nanopb/runtime"
    require(dest.resolve().is_relative_to(work), "Unexpected nanopb path")
    dest.mkdir(exist_ok=True)
    files = sorted((work / "external/nanopb-c").glob("pb*.[ch]"))
    require({"pb.h", "pb_common.c", "pb_encode.c", "pb_decode.c"} <= {f.name for f in files},
            "Incomplete nanopb runtime")
    for file in files:
        require(file.is_file() and not file.is_symlink(), "Invalid nanopb input")
        (dest / file.name).symlink_to(os.path.relpath(file, dest))
    for file in ("tools/bazel", "build_spacecraft.sh", "build/kernel/kleaf/bazel.sh"):
        require(os.access(work / file, os.X_OK), f"Missing executable: {file}")


def verify_sources(top, lock):
    work = top / "kernel"
    manifest = work / "aosp_manifest.xml"
    require(sha(manifest) == lock["manifest_sha256"], "Source manifest checksum mismatch")
    projects, effective = read_projects(manifest.read_bytes(), lock)
    require((top / "resolved.xml").read_bytes() == effective, "Resolved manifest mismatch")
    expected = [(work, lock["pixel_commit"])]
    expected.extend((work / project.path, project.commit) for project in projects)
    for path, commit in expected:
        require(git(path, "rev-parse", "HEAD") == commit, f"Wrong revision in {path}")
        require(not git(path, "status", "--porcelain", "--untracked-files=no"),
                f"Tracked changes in {path}")
    return projects


def sync(top, lock):
    work = top / "kernel"
    checkout(work, ORG + "kernel_pixel.git", lock["pixel_commit"])
    manifest = work / "aosp_manifest.xml"
    require(sha(manifest) == lock["manifest_sha256"], "Review the upstream kernel manifest")
    projects, effective = read_projects(manifest.read_bytes(), lock)
    (top / "resolved.xml").write_bytes(effective)

    def fetch(project):
        path = work / project.path
        require(path.resolve().is_relative_to(work), "Invalid checkout path")
        checkout(path, project.url, project.commit)
        print(f"Verified {project.path} at {project.commit[:12]}", flush=True)

    # Full depth-one fetches keep network access outside the Kleaf sandbox.
    # Limit concurrent transfers, particularly on android.googlesource.com.
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(fetch, project) for project in projects]
        try:
            for future in concurrent.futures.as_completed(futures):
                future.result()
        finally:
            for future in futures:
                future.cancel()
    validate_links(work)
    verify_sources(top, lock)
    disk(work, 50)
    summary(f"### Source revisions verified\n\nAll {len(projects)} dependencies are pinned."
            f"\n\nManifest common {lock['manifest_common'][:12]} · "
            f"Effective common {lock['common_commit'][:12]}")


def flags(top):
    return [f"--repo_manifest={top / 'kernel'}:{top / 'resolved.xml'}", "--jobs=4"]


def analyze(top):
    """Resolve the actual distribution graph without executing compilation actions."""
    run("./tools/bazel", "cquery", "--config=stamp", "--extra_git_project=private",
        "--config=spacecraft", "//private/devices/google/spacecraft:spacecraft/dist",
        *flags(top), cwd=top / "kernel", timeout=900)
    summary("### Kleaf analysis passed\n\nThe spacecraft distribution target resolved.")
