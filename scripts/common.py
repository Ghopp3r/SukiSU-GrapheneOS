# SPDX-License-Identifier: GPL-2.0-only
"""Shared rules for the read-only reference checks and the hosted builder."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "config/kodiak.json"
TRUST = json.loads((ROOT / "config/trust.json").read_text(encoding="utf-8"))
PREBUILTS = "device_google_spacecraft-kernels_6.18"
ORG = "https://github.com/GrapheneOS/"
CI_REPO = "Ghopp3r/SukiSU-GrapheneOS"
COMMIT = r"[0-9a-f]{40}"
DIGEST = r"[0-9a-f]{64}"
RELEASE = r"20[0-9]{8}"
BANNER = r"6\.18\.\d+-android17-\d+-g([0-9a-f]{12})-spacecraft-4k"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")


def validate(p):
    require(isinstance(p, dict), "Expected a JSON object")
    required = {
        "schema", "device", "target", "os_release", "linux_release", "platform_commit",
        "prebuilt_commit", "image_sha256", "pixel_commit", "common_commit",
        "manifest_common", "manifest_sha256", "dependency_count", "module_counts",
    }
    require(set(p) == required, f"Unexpected lock fields: {set(p) ^ required}")
    require(p["schema"] == 1, "Unknown lock schema")
    require((p["device"], p["target"]) == ("kodiak", "spacecraft"), "Unexpected target")
    require(re.fullmatch(RELEASE, p["os_release"]), "Invalid release number")
    for name in ("pixel", "common", "prebuilt", "platform"):
        require(re.fullmatch(COMMIT, p[name + "_commit"]), f"Invalid {name} commit")
    require(re.fullmatch(COMMIT, p["manifest_common"]), "Invalid common revision")
    for name in ("image", "manifest"):
        require(re.fullmatch(DIGEST, p[name + "_sha256"]), f"Invalid {name} checksum")
    banner = re.fullmatch(BANNER, p["linux_release"])
    require(banner and p["common_commit"].startswith(banner[1]), "Linux release mismatch")
    counts = p["module_counts"]
    require(set(counts) == {"pixel", "common"}, "Expected both module groups")
    for n in (*counts.values(), p["dependency_count"]):
        require(type(n) is int and 0 < n < 10000, "Invalid project or module count")
    return p


def profile():
    return validate(json.loads(PROFILE.read_text(encoding="utf-8")))


def same_kernel_inputs(old, new):
    """Only platform tag changes may reuse a reviewed release kernel."""
    validate(old)
    validate(new)
    return all(old[k] == new[k] for k in old if k not in ("platform_commit", "os_release"))


def runner_root():
    """Never start a source sync or build on the maintainer's machine."""
    for name, value in {
        "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main",
    }.items():
        require(os.environ.get(name) == value, f"Unexpected runner setting: {name}")
    require(sys.platform == "linux", "Only Linux is supported")
    require(os.environ.get("GITHUB_REPOSITORY", "").lower() == CI_REPO.lower(),
            "Use the reviewed repository")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve()
    require(temp.is_dir() and temp.is_absolute() and temp != ROOT, "Invalid runner temp")
    return temp / "kodiak"


def run(*args, cwd=None, timeout=180, capture=False):
    return subprocess.run(
        list(map(str, args)), cwd=cwd, check=True, timeout=timeout,
        stdout=subprocess.PIPE if capture else None,
    ).stdout


def git(path, *args):
    return run("git", "-C", path, *args, capture=True).decode().strip()


def retry_transfer(action, label):
    """Retry a transient transfer within one job. Never retry a build or a bad pin."""
    for attempt in range(1, 4):
        try:
            return action()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            if attempt == 3:
                raise
            print(f"{label}: transfer {attempt} failed ({exc}), retrying", flush=True)
            time.sleep(12 * attempt)


def checkout(path, url, ref, *, tag=False):
    """Fetch one public revision, avoiding partial checkouts and moving branches."""
    require(not path.exists(), f"Refusing to overwrite {path}")
    require(re.fullmatch(RELEASE if tag else COMMIT, ref), "Invalid git ref")
    path.mkdir(parents=True)
    run("git", "init", "-q", path)
    src = f"refs/tags/{ref}" if tag else ref
    spec = f"{src}:{src}" if tag else src

    def transfer():
        run("git", "-C", path, "-c", "protocol.version=2", "-c", "http.version=HTTP/1.1",
            "-c", "http.lowSpeedLimit=128", "-c", "http.lowSpeedTime=300",
            "-c", "fetch.fsckObjects=true", "fetch", "--quiet", "--no-tags",
            "--no-recurse-submodules", "--depth=1", url, spec, timeout=2100)

    retry_transfer(transfer, url)
    if tag:
        run("git", "-C", path, "-c", "gpg.format=ssh",
            "-c", f"gpg.ssh.allowedSignersFile={path.parent / 'allowed_signers'}",
            "verify-tag", ref)
    run("git", "-C", path, "checkout", "-q", "--detach", src if tag else "FETCH_HEAD",
        timeout=600)
    rev = git(path, "rev-parse", "HEAD")
    require(tag or rev == ref, f"Git revision mismatch: {url}")
    return rev


def disk(path, minimum):
    free = shutil.disk_usage(path).free / (1024 ** 3)
    print(f"Free storage: {free:.1f} GiB", flush=True)
    require(free >= minimum, f"Need at least {minimum} GiB free on the hosted runner")


def summary(body):
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            print(body, file=f)
    print(body, flush=True)
