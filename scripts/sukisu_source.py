# SPDX-License-Identifier: GPL-2.0-only
"""Integrate a pinned Nova source profile through Kbuild."""

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path

from common import COMMIT, ROOT, require, run, sha, write_json
from ota_inputs import fetch

REPOSITORY = "https://github.com/SukiSU-Nova/SukiSU-Nova"
FRAGMENT = "sukisu_defconfig"
PATCH = ROOT / "config/nova-diagnostic.patch"
DIAGNOSTIC_LOCK = ROOT / "config/diagnostic.json"
ARGV_PATCH = ROOT / "config/nova-argv.patch"
ARGV_LOCK = ROOT / "config/argv.json"
RELEASE_PATCH = ROOT / "config/nova-release.patch"
RELEASE_LOCK = ROOT / "config/release.json"
READER = "kernel/runtime/ksud_integration.c"
VARIANTS = {
    "release": "sukisu-release",
    "original": "sukisu",
    "diagnostic": "sukisu-diagnostic",
    "argv": "sukisu-argv",
}


def variant():
    name = os.environ.get("NOVA_VARIANT", "original")
    require(name in VARIANTS, "Unknown Nova variant")
    return name


def diagnostic():
    return variant() in ("diagnostic", "argv")


def release_lock():
    lock = json.loads(RELEASE_LOCK.read_bytes())
    require(lock["source_sha256"] == pins()["source_sha256"]
            and lock["patch_sha256"] == sha(RELEASE_PATCH), "Release inputs changed")
    require(lock["files"].keys() == {READER}
            and all(re.fullmatch("[a-f0-9]{64}", digest) for digest in
                    (lock["original_sha256"], lock["files"][READER])),
            "The release may only change the startup reader")
    return lock


def patch_identity(name):
    """Keep signing, rehearsal and preflight receipts bound to the same patch set."""
    require(name in VARIANTS, "Unknown patch profile")
    instrumented = name in ("diagnostic", "argv")
    return {
        "release_patch_sha256": release_lock()["patch_sha256"] if name == "release" else None,
        "argv_patch_sha256": argv_lock()["patch_sha256"] if name == "argv" else None,
        "patch_sha256": overlay_lock()["patch_sha256"] if instrumented else None,
    }


def overlay_lock():
    lock = json.loads(DIAGNOSTIC_LOCK.read_bytes())
    require(lock["source_sha256"] == pins()["source_sha256"]
            and sha(PATCH) == lock["patch_sha256"], "Diagnostic inputs changed")
    require(len(lock["files"]) == 12 and all(
        re.fullmatch(r"kernel/[a-z_]+/[a-z_]+[.][ch]", key) for key in lock["files"]),
        "Unexpected diagnostic scope")
    return lock


def effective(original, changes):
    return {**original, **{k: {"sha256": v} for k, v in changes.items()}}


def argv_lock():
    lock = json.loads(ARGV_LOCK.read_bytes())
    require(lock["base_lock_sha256"] == sha(DIAGNOSTIC_LOCK)
            and lock["patch_sha256"] == sha(ARGV_PATCH), "Argument patch inputs changed")
    require(lock["files"].keys() == {"kernel/core/init.c", "kernel/include/nova_diag.h",
                                    "kernel/runtime/ksud_integration.c"},
            "Unexpected argument patch scope")
    return lock


def patched_files(name):
    require(name in VARIANTS, "Unknown source profile")
    if name == "original":
        return {}
    if name == "release":
        return release_lock()["files"]
    files = overlay_lock()["files"]
    return files | argv_lock()["files"] if name == "argv" else files


def patch_inputs(name):
    require(name in VARIANTS, "Unknown patch profile")
    if name == "release":
        return [RELEASE_PATCH, RELEASE_LOCK]
    inputs = [] if name == "original" else [PATCH, DIAGNOSTIC_LOCK]
    if name == "argv":
        inputs.extend([ARGV_PATCH, ARGV_LOCK])
    return inputs


def apply_profile(source, original):
    """Apply only the pinned delta and prove the reverse restores every original byte."""
    profile = variant()
    if profile == "original":
        return {}
    if profile == "release":
        lock = release_lock()
        require(original[READER] == {"sha256": lock["original_sha256"]},
                "The upstream reader changed")
        patches = [(RELEASE_PATCH, lock["files"])]
    else:
        patches = [(PATCH, overlay_lock()["files"])]
        if profile == "argv":
            patches.append((ARGV_PATCH, patched_files(profile)))
    final = patches[-1][1]
    added = "kernel/include/nova_diag.h"
    require(final.keys() - original.keys() == ({added} if diagnostic() else set()),
            "Unexpected new profile files")
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp).resolve()
        originals = {k: original[k] for k in final if k in original}
        for name in originals:
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, stage / name)
        args = ["git", "-c", "core.autocrlf=false", "apply", "--whitespace=error-all"]
        for patch, expected in patches:
            run(*args, "--check", patch, cwd=stage)
            run(*args, patch, cwd=stage)
            require({p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()}
                    == expected.keys(), "Unexpected patch scope")
            verify_source(stage, effective({}, expected))
        applied = {name: (stage / name).read_bytes() for name in final}
        for patch, _ in reversed(patches):
            run(*args, "--reverse", patch, cwd=stage)
        require(not (stage / added).exists(), "Reverse patch left a header")
        verify_source(stage, originals)
        for name, data in applied.items():
            (source / name).write_bytes(data)
    return final


def pins():
    p = json.loads((ROOT / "config/sukisu.json").read_text())
    require(p["repository"] == "SukiSU-Nova/SukiSU-Nova"
            and re.fullmatch(COMMIT, p["commit"]), "Unexpected Nova source")
    require(p["settings"]["KSU"] == "y" and p["settings"]["KPM"] == "n",
            "Expected built-in Nova without KPM")
    return p


def unpack_source(archive, output, pin):
    """Preserve every file, including upstream's UAPI link. Never execute setup.sh."""
    require(not output.exists(), "Source destination exists")
    output.mkdir()
    prefix = f"SukiSU-Nova-{pin['commit']}/"
    inventory = {}
    links = {}
    with zipfile.ZipFile(archive) as z:
        for entry in z.infolist():
            require(entry.filename.startswith(prefix), "Unexpected source archive root")
            name = entry.filename[len(prefix):]
            if not name or entry.is_dir():
                continue
            path = output / name
            require(path.resolve().is_relative_to(output) and name not in inventory,
                    "Invalid or duplicate source path")
            path.parent.mkdir(parents=True, exist_ok=True)
            data = z.read(entry)
            mode = entry.external_attr >> 16
            if stat.S_ISLNK(mode):
                target = data.decode()
                require((path.parent / target).resolve().is_relative_to(output),
                        "Link leaves the source checkout")
                links[path] = target
                inventory[name] = {"link": target}
            else:
                require(stat.S_IFMT(mode) in (0, stat.S_IFREG),
                        f"Unexpected source member type: {name}")
                path.write_bytes(data)
                path.chmod((mode & 0o777) or 0o644)
                inventory[name] = {"sha256": hashlib.sha256(data).hexdigest()}
    for path, target in links.items():
        path.symlink_to(target, target_is_directory=(path.parent / target).is_dir())
    require(len([n for n in inventory if n.startswith("kernel/")]) == 188,
            "Unexpected driver file inventory")
    return inventory


def verify_source(folder, expected):
    for name, record in expected.items():
        path = folder / name
        if "link" in record:
            require(path.is_symlink() and os.readlink(path) == record["link"],
                    "Source link changed")
        else:
            require(path.is_file() and not path.is_symlink()
                    and sha(path) == record["sha256"], f"Nova source changed: {name}")


def integration_text(name, original, pin):
    if name == "drivers/Makefile":
        require("kernelsu" not in original, "An existing root integration was found")
        return original + "\nobj-$(CONFIG_KSU) += kernelsu/\n"
    if name == "drivers/Kconfig":
        require(original.count("\nendmenu") == 1, "Unexpected drivers Kconfig")
        return original.replace("\nendmenu", '\nsource "drivers/kernelsu/Kconfig"\n\nendmenu')
    require(name == "BUILD.bazel", "Unsupported integration file")
    # Use supported Kleaf attributes. These metadata variables do not change Nova code.
    # Command-line make variables avoid upstream's dynamic network-based version lookup.
    begin = original.index('    name = "kernel_aarch64",')
    end = original.index("\n)\n", begin)
    block = original[begin:end]
    anchor = "    make_goals = _GKI_AARCH64_MAKE_GOALS,"
    require(block.count(anchor) == 1 and "pre_defconfig_fragments =" not in block,
            "Unexpected ARM64 build rule")
    version = f"v{pin['version']}-{pin['commit'][:8]}@main"
    arguments = [
        f"KSU_VERSION={pin['version_code']}", f"KSU_VERSION_FULL={version}",
        f"KSU_RELEASE_VER={pin['version']}", "RELEASE_COMMITS=",
    ]
    lines = "    make_goals = _GKI_AARCH64_MAKE_GOALS + [\n"
    lines += "".join(f'        "{a}",\n' for a in arguments) + "    ],"
    block = block.replace(anchor, lines)
    block += f'\n    pre_defconfig_fragments = ["{FRAGMENT}"],'
    return original[:begin] + block + original[end:]


def download(top):
    pin = pins()
    archive = top / "sukisu-source.zip"
    fetch(f"https://codeload.github.com/{pin['repository']}/zip/{pin['commit']}",
          archive, pin["source_sha256"])
    source = top / "nova-original"
    inventory = unpack_source(archive, source, pin)
    verify_source(source, inventory)
    write_json(top / "nova-source.json", inventory)


def apply(top):
    pin = pins()
    work = top / "kernel"
    source = work / "SukiSU"
    archive = top / "sukisu-source.zip"
    require(sha(archive) == pin["source_sha256"], "Wrong source archive")
    inventory = json.loads((top / "nova-source.json").read_text())
    verify_source(top / "nova-original", inventory)
    shutil.copytree(top / "nova-original", source, symlinks=True)
    kconfig = (source / "kernel/Kconfig").read_text()
    require("config KSU_SUSFS" not in kconfig, "Unexpected SUSFS integration")
    makefile = (source / "kernel/Kbuild").read_text()
    for s in ("KSU_EXPECTED_HASH ?= " + pin["manager"]["certificate_sha256"],
              "KSU_EXPECTED_SIZE ?= 0x35c",
              "KSU_PACKAGE_NAME ?= " + pin["manager"]["package"]):
        require(s in makefile, "Manager trust in upstream differs from the reviewed release")

    common = work / "common"
    changed = {}
    for name, digest in pin["integration_files"].items():
        file = common / name
        require(sha(file) == digest, f"Upstream changed: {name}")
        file.write_text(integration_text(name, file.read_text(), pin), newline="\n")
        changed[name] = sha(file)
    fragment = "".join(f"CONFIG_{k}={v}\n" if v != "n" else f"# CONFIG_{k} is not set\n"
                       for k, v in pin["settings"].items())
    (common / FRAGMENT).write_text("# SPDX-License-Identifier: GPL-2.0-only\n" + fragment)
    changed[FRAGMENT] = sha(common / FRAGMENT)
    link = common / "drivers/kernelsu"
    require(not link.exists(), "Driver link already present")
    link.symlink_to(os.path.relpath(source / "kernel", link.parent), target_is_directory=True)
    verify_source(source, inventory)
    changes = apply_profile(source, inventory)
    verify_source(source, effective(inventory, changes))
    write_json(top / "sukisu-integration.json", {
        "diagnostic_files": changes if diagnostic() else {},
        "release_files": changes if variant() == "release" else {},
        "source": inventory, "common": changed, "commit": pin["commit"],
        "source_zip_sha256": sha(archive), "settings": pin["settings"],
    })
    # Explicitly ignored untracked source root. No tracked upstream code is hidden.
    with (work / ".git/info/exclude").open("a") as f:
        f.write("\n/SukiSU/\n")
    return changed


def verify(top):
    pin = pins()
    data = json.loads((top / "sukisu-integration.json").read_text())
    require(data["commit"] == pin["commit"]
            and data["source_zip_sha256"] == pin["source_sha256"], "Wrong Nova inputs")
    work = top / "kernel"
    original = json.loads((top / "nova-source.json").read_bytes())
    require(data["source"] == original, "Source inventory changed")
    changes = patched_files(variant())
    require(data["diagnostic_files"] == (changes if diagnostic() else {})
            and data["release_files"] == (changes if variant() == "release" else {}),
            "Wrong driver source profile")
    require((work / "SukiSU/kernel/include/nova_diag.h").exists() == diagnostic(),
            "Unexpected diagnostic header state")
    verify_source(top / "nova-original", original)
    verify_source(work / "SukiSU", effective(original, changes))
    for name, digest in data["common"].items():
        require(sha(work / "common" / name) == digest, f"Integration changed: {name}")
    changed = run("git", "-C", work / "common", "diff", "--name-only", capture=True).decode()
    require(set(changed.splitlines()) == set(pin["integration_files"]),
            "Unexpected tracked kernel changes")
    require((work / "common/drivers/kernelsu").resolve() == work / "SukiSU/kernel",
            "Unexpected driver link")
    return data
