#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare a previous attested baseline with its signed GrapheneOS release."""

import io
import json
import os
import re
import struct
import tarfile
import zipfile

from common import CI_REPO, profile, require, run, runner_root, sha, summary, write_json
from kernel import SIGNATURE_END, read_image, split_module
from package import DEVICE_FILES
from reference import verify
from review import read_files


def api(endpoint):
    return json.loads(run("gh", "api", f"repos/{CI_REPO}/actions/{endpoint}", capture=True))


def download(top, run_id):
    require(re.fullmatch(r"[1-9][0-9]{0,18}", run_id), "Invalid build run ID")
    record = api(f"runs/{run_id}")
    require(record["path"] == ".github/workflows/baseline.yml", "Expected a baseline build")
    require(record["conclusion"] == "success" and record["head_branch"] == "main",
            "The build and provenance must have succeeded on main")
    require(record["event"] == "workflow_dispatch", "Unexpected build trigger")
    attempt = record["run_attempt"]
    pattern = rf"kodiak-(20[0-9]{{8}})-baseline-{run_id}-{attempt}"
    results = api(f"runs/{run_id}/artifacts")["artifacts"]
    matches = [a for a in results if re.fullmatch(pattern, a["name"]) and not a["expired"]]
    require(len(matches) == 1, "The expected bundle is no longer available")
    item = matches[0]
    require(0 < item["size_in_bytes"] < 160 * 1024 * 1024, "Unexpected ZIP size")
    # Write binary API output directly to a regular file. Never parse it as terminal text.
    path = top / "bundle.zip"
    url = f"repos/{CI_REPO}/actions/artifacts/{item['id']}/zip"
    options = []
    if b"--allow-escape-sequences" in run("gh", "api", "--help", capture=True):
        options.append("--allow-escape-sequences")
    path.write_bytes(run("gh", "api", *options, url, capture=True, timeout=360))
    require(f"sha256:{sha(path)}" == item["digest"], "GitHub artifact checksum mismatch")
    version = re.fullmatch(pattern, item["name"])[1]
    archive = top / f"kodiak-{version}-baseline.tar.zst"
    with zipfile.ZipFile(path) as z:
        require(sorted(z.namelist()) == ["SHA256SUMS", archive.name], "Wrong archive contents")
        require(sum(p.file_size for p in z.infolist()) < 160 * 1024 * 1024, "Oversize bundle")
        archive.write_bytes(z.read(archive.name))
        expected = f"{sha(archive)}  {archive.name}"
        require(z.read("SHA256SUMS").decode().strip() == expected, "Wrong outer checksum")
    run("gh", "attestation", "verify", archive, "--repo", CI_REPO,
        "--signer-workflow", CI_REPO + "/.github/workflows/baseline.yml",
        "--source-digest", record["head_sha"], "--source-ref", "refs/heads/main",
        "--deny-self-hosted-runners")
    info = read_files(archive)
    require(info["run_id"] == run_id and info["revision"] == record["head_sha"]
            and info["run_attempt"] == str(attempt) and info["repository"] == CI_REPO,
            "Bundle does not match the selected run")
    return archive


def check_kernel(a, b, cert):
    """Allow only the GNU build ID and the module certificate to differ."""
    require(len(a) == len(b), "Kernel sizes differ")
    note = struct.pack("<III", 4, 20, 3) + b"GNU\0"
    positions = [m.start() for m in re.finditer(re.escape(note), a)]
    require(positions == [m.start() for m in re.finditer(re.escape(note), b)],
            "Build ID locations changed")
    # Each embedded vDSO has its own note in the first 4 KiB page of its ELF.
    # Only the main kernel's build ID is allowed to change.
    main = [pos for pos in positions if not a.startswith(b"\x7fELF", pos & ~4095)]
    require(len(main) == 1, "Review the layout of the GNU build ID notes")
    start = main[0] + len(note)
    require(len(cert) > 256 and b.count(cert) == 1, "Missing or ambiguous certificate")
    pos = b.index(cert)
    require(cert[:2] == b"\x30\x82" and a[pos:pos + 4] == cert[:4]
            and int.from_bytes(cert[2:4], "big") + 4 == len(cert),
            "Review certificate format or length")
    end = pos + len(cert)
    require(start + 20 < pos, "Unexpected kernel layout")
    require(a[:start] == b[:start] and a[start + 20:pos] == b[start + 20:pos]
            and a[end:] == b[end:], "Unexpected kernel differences")
    return {"gnu_build_id_changed": a[start:start + 20] != b[start:start + 20],
            "module_certificate_changed": a[pos:end] != cert,
            "other_image_differences": False}


def signed_content(data):
    require(data.endswith(SIGNATURE_END), "Missing driver signature")
    while data.endswith(SIGNATURE_END):
        data, _ = split_module(data)
    return data


def sections(data):
    from elftools.elf.elffile import ELFFile

    elf = ELFFile(io.BytesIO(data))
    return [(s.name, s["sh_type"], s["sh_flags"], s["sh_size"],
             None if s["sh_type"] == "SHT_NOBITS" else s.data()) for s in elf.iter_sections()]


def compare_modules(files, reference):
    names = {path.name for path in reference.glob("*.ko")}
    actual = {name.split("/")[1] for name in files if name.startswith("modules/")}
    require(names == actual, "Module names differ from the signed reference")
    changed = []
    for name in sorted(names):
        a = signed_content((reference / name).read_bytes())
        b = signed_content(files["modules/" + name])
        if a == b:
            continue
        left = sections(a)
        right = sections(b)
        require(len(left) == len(right), f"Section count changed: {name}")
        delta = [x[0] for x, y in zip(left, right) if x != y and x[:3] == y[:3]]
        require(all(x[:3] == y[:3] for x, y in zip(left, right)) and delta == [".BTF"],
                f"Review non-BTF or unclassified differences in {name}")
        changed.append(name)
    return {"modules": len(names), "same_payload": len(names) - len(changed),
            "btf_section_differs": changed}


def compare(top, archive, reference):
    # read_files has already validated names, sizes, file types and every inner checksum.
    with tarfile.open(archive, "r|zst") as tar:
        files = {f.name.removeprefix("./"): tar.extractfile(f).read() for f in tar if f.isfile()}
    for name in DEVICE_FILES:
        if name != "Image.lz4":
            require((reference / name).read_bytes() == files[name], f"Changed file: {name}")
    built = top / "rebuilt.lz4"
    built.write_bytes(files["Image.lz4"])
    original_image = read_image(reference / "Image.lz4")
    rebuilt_image = read_image(built)
    image = check_kernel(original_image, rebuilt_image, files["module-signer.x509"])
    drivers = compare_modules(files, reference)
    return {**image, **drivers, "bundle_sha256": sha(archive), "board_files_match": True}


def main():
    top = runner_root()
    top.mkdir()
    run_id = os.environ["BASELINE_ID"]
    archive = download(top, run_id)
    lock = profile()
    with tarfile.open(archive, "r|zst") as tar:
        embedded = next(json.load(tar.extractfile(m)) for m in tar
                        if m.name.removeprefix("./") == "kodiak.json")
    require(embedded == lock, "Select a build for the current reviewed profile")
    verify(top, lock)
    report = compare(top, archive, top / "reference/grapheneos/spacecraft")
    report["run_id"] = run_id
    write_json(top / "comparison.json", report)
    changed = report["btf_section_differs"]
    summary(f"### Reference comparison for run {run_id}\n\n"
            f"Kernel differences are within the build ID and certificate fields. "
            f"All checked board files match.\n\n"
            f"- Signed payloads identical after excluding signatures: {report['same_payload']}\n"
            f"- Drivers with different BTF section data: {len(changed)}\n"
            f"- Drivers checked: {report['modules']}\n\n"
            "Inspect comparison.json for the complete list. "
            "BTF differences are reported, not proof of runtime equivalence.")


if __name__ == "__main__":
    main()
