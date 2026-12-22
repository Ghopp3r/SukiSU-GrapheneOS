# SPDX-License-Identifier: GPL-2.0-only
"""Inspect verified kodiak partitions and preserve their existing driver placement."""

import json
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

from common import profile, require, run, sha
from kernel import inspect_config, inventory, read_image
from ota_inputs import settings
from ota_metadata import inspect_ota
from review import read_files

EARLY = "vendor_kernel_boot"
DYNAMIC = ("system_dlkm", "vendor_dlkm")
DRIVERS = (EARLY, *DYNAMIC)
REPLACED = ("boot", *DRIVERS)
COUNTS = {EARLY: 197, "system_dlkm": 69, "vendor_dlkm": 120}
CORE = {"system", "vendor", "vendor_boot", "vbmeta"}
APK = "system/priv-app/com.chiller3.custota/app-release.apk"


def extract(ota, parts, dest):
    dest.mkdir()
    args = [arg for p in parts for arg in ("-p", p)]
    run("avbroot", "ota", "extract", "-i", ota, "-d", dest, *args, timeout=600)


def unpack_avb(image, directory):
    directory.mkdir()
    run("avbroot", "avb", "unpack", "-q", "-i", image, cwd=directory, timeout=300)
    return tomllib.loads((directory / "avb.toml").read_text())


def unpack_boot(folder, ramdisk):
    run("avbroot", "boot", "unpack", "-q", "-i", "raw.img", cwd=folder)
    if ramdisk:
        require(len(list(folder.glob("ramdisk.img.*"))) == 1, "Check ramdisk layout")
        run("avbroot", "cpio", "unpack", "-q", "-i", "ramdisk.img.0", cwd=folder)


def root_meta(ota, top):
    parts = top / "vbmeta"
    extract(ota, ["vbmeta"], parts)
    image = parts / "vbmeta.img"
    digest = run("avbroot", "avb", "digest", "-i", image, capture=True).decode().strip()
    run("avbroot", "avb", "unpack", "-q", "--no-output-raw", "-i", image, cwd=parts)
    header = tomllib.loads((parts / "avb.toml").read_text())["header"]
    require(header["algorithm_type"] == "MlDsa65" and header["flags"] == 0,
            "Unexpected vbmeta signature or flags")
    rows = [r for r in header["descriptors"] if r["type"] in ("Hash", "HashTree")]
    descriptors = {r["partition_name"]: r["root_digest"] for r in rows}
    require(len(rows) == len(descriptors) == 12, "Missing or duplicate AVB descriptors")
    require(all(row["flags"] == 0 for row in rows), "Unexpected descriptor flags")
    return {
        "digest": digest, "descriptors": descriptors, "rollback": header["rollback_index"],
        "location": header["rollback_index_location"],
    }


def require_release(pins, package, vb):
    require(package.identity["device"] == pins["device"]
            and package.identity["release"] == pins["release"]
            and package.identity["patch"] == pins["security_patch"]
            and package.identity["timestamp"] == pins["timestamp"]
            and len(package.targets) == pins["partition_count"]
            and vb["location"] == 0 and vb["rollback"] == pins["rollback_index"],
            "Signed OTA differs from the reviewed release or rollback policy")


def check_avb(left, right, delta):
    for k in ("rollback", "location"):
        require(left[k] == right[k], f"AVB {k} changed")
    a, b = left["descriptors"], right["descriptors"]
    require(a.keys() == b.keys(), "AVB descriptor inventory changed")
    require({key for key in a if a[key] != b[key]} == set(delta) - {"vbmeta"},
            "AVB descriptor delta mismatch")
    require(left["digest"] != right["digest"], "Unchanged root digest")


def inspect_bundle(archive, dest):
    """No untrusted path is extracted. The caller must also authenticate provenance."""
    info = read_files(archive)
    dest.mkdir()
    with tarfile.open(archive, "r|zst") as tar:
        for entry in tar:
            if not entry.isfile():
                continue
            path = dest / entry.name.removeprefix("./")
            require(path.resolve().is_relative_to(dest), "Unexpected path in kernel bundle")
            path.parent.mkdir(exist_ok=True)
            with path.open("xb") as output:
                output.write(tar.extractfile(entry).read())
    require(json.loads((dest / "kodiak.json").read_bytes()) == profile(), "Wrong kernel profile")
    kernel = read_image(dest / "Image.lz4")
    cert = dest / "module-signer.x509"
    require(cert.read_bytes() in kernel, "Kernel does not contain the module signer")
    pem = dest / "module-signer.pem"
    run("openssl", "x509", "-inform", "DER", "-in", cert, "-out", pem)
    release, config = inspect_config(kernel)
    require(release == profile()["linux_release"], "Wrong kernel release")
    require(config == (dest / "kernel.config").read_text(), "Embedded config mismatch")
    # inventory() expects the three load lists in the same directory as the modules.
    for p in DRIVERS:
        name = p + ".modules.load"
        (dest / "modules" / name).write_bytes((dest / name).read_bytes())
    origins, _, names = inventory(dest / "modules", release, pem)
    expected = {profile()[k + "_commit"][:12]: v for k, v in profile()["module_counts"].items()}
    require(origins == expected and len(names) == 403, "Review module identities")
    return info


def check_placement(paths):
    sets = {p: set(rows) for p, rows in paths.items()}
    require({p: len(rows) for p, rows in sets.items()} == COUNTS, "Driver coverage changed")
    names = set().union(*sets.values())
    repeated = {n for n in names if sum(n in s for s in sets.values()) > 1}
    require(len(names) == 385 and repeated == {"zsmalloc.ko"}
            and repeated == sets[EARLY] & sets["system_dlkm"], "Unexpected overlap")
    return names


def check_lists(tree, partition, bundle):
    files = tree / "lib/modules"
    required = [Path(x).name for x in (bundle / f"{partition}.modules.load").read_text()
                .splitlines()]
    actual = (files / "modules.load").read_text().splitlines()
    require(required == actual and len(set(actual)) == len(actual),
            f"Unexpected {partition} load order")
    modules = {f.name: f for f in files.glob("*.ko")}
    require(set(modules) == set(actual), f"Incomplete driver set in {partition}")
    if partition in DYNAMIC:
        original = (bundle / f"{partition}.modules.blocklist").read_bytes()
        require((files / "modules.blocklist").read_bytes() == original, "Blocklist changed")
    if partition == "vendor_dlkm":
        for label in ("kodiak", "spacecraft"):
            file = f"init.insmod.{label}.cfg"
            require((tree / "etc" / file).read_bytes() == (bundle / file).read_bytes(),
                    f"Incompatible module configuration: {file}")
    return modules


def unpack_layout(ota, top, bundle, expected_kernel, expected_modules):
    """Read all kernel-related images and compare every placed driver with its source."""
    top.mkdir()
    images = top / "images"
    extract(ota, [*REPLACED, "dtbo"], images)
    for p in (*REPLACED, "dtbo"):
        directory = top / p
        info = unpack_avb(images / (p + ".img"), directory)
        require(info["header"]["algorithm_type"] == "None" and info["header"]["flags"] == 0,
                f"Unexpected partition-level AVB layout in {p}")
        if p in ("boot", EARLY):
            unpack_boot(directory, p == EARLY)
        elif p in DYNAMIC:
            run("afsr", "unpack", "-i", "raw.img", cwd=directory)
    require(sha(top / "boot/kernel.img") == expected_kernel, "Unexpected boot kernel")
    dtb = b"".join((bundle / f"malibu-{revision}.dtb").read_bytes() for revision in ("a0", "b0"))
    require((top / EARLY / "dtb.img").read_bytes() == dtb, "Unexpected device trees")
    require(sha(top / "dtbo/raw.img") == sha(bundle / "dtbo.img"), "Different device overlays")

    installed = {}
    for p in DRIVERS:
        tree = top / p / ("cpio_tree" if p == EARLY else "fs_tree")
        installed[p] = check_lists(tree, p, bundle)
        for name, path in installed[p].items():
            require(sha(path) == sha(expected_modules / name), f"Unexpected driver: {p}/{name}")
    required = check_placement(installed)
    extra = {f.name for f in (bundle / "modules").glob("*.ko")} - required
    require(sorted(extra) == settings()["unused_modules"], "Unexpected unused drivers")
    return installed


def receipt(top):
    """Capture paths, metadata and contents of files that must survive repacking."""
    result = {}
    for p in DRIVERS:
        directory = top / p
        cpio = p == EARLY
        tree = directory / ("cpio_tree" if cpio else "fs_tree")
        doc = tomllib.loads((directory / ("cpio.toml" if cpio else "fs_metadata.toml")).read_text())
        entries = doc["entries"]
        fields = ["file_type", "file_mode", "uid", "gid", "xattrs", "symlink_target", "mtime"]
        metadata = {row["path"]: [row.get(k) for k in fields] for row in entries}
        require(len(metadata) == len(entries), "Duplicate partition metadata entry")
        data = {str(f.relative_to(tree)): sha(f) for f in tree.rglob("*")
                if f.is_file() and not f.name.endswith(".ko")}
        result[p] = (metadata, data)
    return result


def check_custota_system(ota, top, cert, module):
    """Verify public trust anchors, app permissions and package bytes in system and recovery."""
    with tempfile.TemporaryDirectory(dir=top) as tmp:
        base = Path(tmp)
        images = base / "images"
        extract(ota, ["system", "vendor_boot"], images)
        unpack_avb(images / "vendor_boot.img", base / "recovery")
        unpack_boot(base / "recovery", True)
        system = base / "system"
        unpack_avb(images / "system.img", system)
        run("afsr", "unpack", "-i", "raw.img", cwd=system, timeout=600)
        fs = system / "fs_tree"
        for folder in (fs, base / "recovery/cpio_tree"):
            with zipfile.ZipFile(folder / "system/etc/security/otacerts.zip") as z:
                entry, = z.namelist()
                require(z.read(entry) == cert.read_bytes(), "Wrong OTA trust anchor")
        with zipfile.ZipFile(module) as z:
            check = [p for p in z.namelist() if p.endswith((".apk", ".xml"))]
            require(APK in check and len(check) >= 3, "Custota inputs incomplete")
            for path in check:
                require((fs / path).read_bytes() == z.read(path), "Wrong Custota APK or XML")
        seapp = (fs / "system/etc/selinux/plat_seapp_contexts").read_text()
        require("name=com.chiller3.custota domain=custota_app" in seapp,
                "Missing Custota app domain")
        return sha(fs / APK)


def custota_metadata(ota, cert, vbmeta, release):
    index = json.loads((ota.parent / "kodiak.json").read_text())
    require(index == {"version": 2, "full": {"location_ota": ota.name,
            "location_csig": ota.name + ".csig"}}, "Wrong Custota manifest or path")
    command = ["custota-tool", "show-csig", "-i", str(ota) + ".csig", "-c", cert, "-r"]
    csig = json.loads(run(*command, capture=True))
    with zipfile.ZipFile(ota) as z:
        require(z.read("META-INF/com/android/otacert") == cert.read_bytes(), "Wrong OTA cert")
    return inspect_ota(ota, release, csig, vbmeta["digest"])
