#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read only numeric Nova markers from a local Android bug report. Never extract the ZIP."""

import argparse
import collections
import io
import json
import re
import sys
import zipfile
from pathlib import Path

from common import require
from sukisu_source import ARGV_PATCH, PATCH, argv_lock, overlay_lock


def labels(version=1):
    require(version in (1, 2), "Unknown counter format")
    overlay_lock()
    pattern = r'^\+    \[NVD_([A-Z0-9_]+)\] = "\1",$'
    names = re.findall(pattern, PATCH.read_text(), re.M)
    if version == 2:
        argv_lock()
        names.extend(re.findall(pattern, ARGV_PATCH.read_text(), re.M))
    require(len(names) == len(set(names)) == (78 if version == 2 else 66),
            "Unexpected event dictionary")
    return names


def latest(lines):
    lines = [line for line in lines if re.search(r"NOVA_DIAG[12] sample=", line)]
    formats = {int(re.search(r"NOVA_DIAG([12]) sample=", l)[1]) for l in lines}
    require(len(formats) == 1, "Missing or mixed diagnostic formats")
    version, = formats
    names = labels(version)
    samples = collections.defaultdict(dict)
    invalid = set()
    for line in lines:
        row = line.split(f"NOVA_DIAG{version} ", 1)[1].strip()
        match = re.fullmatch(r"sample=(\d+) (?:group=(\d+) seq=(\d+) (.*)|end=(\d+))", row)
        if not match:
            continue
        number, group, seq, text, end = match.groups()
        number = int(number)
        if not 1 <= number <= 120:
            continue
        key = int(group) if group is not None else -1
        if key in samples[number]:
            invalid.add(number)
        if key == -1:
            samples[number][key] = (int(end), {})
            continue
        expected = names[key * 6:key * 6 + 6]
        pairs = re.findall(r"([A-Z0-9_]+)=(\d{1,10})/(\d{1,10})", text)
        if (len(pairs) != 6 or [name for name, _, _ in pairs] != expected
                or " ".join(f"{k}={c}/{s}" for k, c, s in pairs) != text):
            invalid.add(number)
            continue
        samples[number][key] = (int(seq), {k: (int(c), int(s)) for k, c, s in pairs})
    for number in sorted(samples.keys() - invalid, reverse=True):
        rows = samples[number]
        if rows.keys() != set(range(-1, len(names) // 6)):
            continue
        seq = rows[-1][0]
        if any(value[0] != seq for value in rows.values()):
            continue
        data = {k: v for _, group in rows.values() for k, v in group.items()}
        if sum(v[0] for v in data.values()) != seq:
            continue
        if not all(0 <= c <= s <= seq and bool(c) == bool(s) for c, s in data.values()):
            continue
        return {"format": version, "sample": number, "sequence": seq,
                "counts": {k: v[0] for k, v in data.items()},
                "last_event": {k: v[1] for k, v in data.items()}}
    raise ValueError("No complete stable Nova sample. Do not infer zero counts.")


def kernel_section(stream):
    active = False
    for line in stream:
        if line.startswith(b"------ KERNEL LOG"):
            active = True
            continue
        if active and line.startswith(b"------ "):
            break
        if active and re.search(rb"NOVA_DIAG[12] sample=", line):
            yield line.decode("utf-8", "replace")


def verify_markers(image, name):
    versions = {"original": 0, "diagnostic": 1, "argv": 2}
    require(name in versions, "Unknown image variant")
    version = versions[name]
    seen = set(re.findall(rb"NOVA_DIAG([0-9]+) sample=", image))
    require(seen == ({str(version).encode()} if version else set()), "Wrong diagnostic marker")
    if version:
        require(all(k.encode() + b"\0" in image for k in labels(version)),
                "Missing diagnostic labels")


def report(source):
    with zipfile.ZipFile(source) as archive:
        entries = [e for e in archive.infolist()
                   if re.fullmatch(r"bugreport-[^/]+\.txt", e.filename)]
        require(len(entries) == 1 and entries[0].file_size < 512 * 1024 ** 2,
                "Expected one Android bugreport text file")
        with archive.open(entries[0]) as stream:
            return latest(kernel_section(stream))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", help="Private bugreport ZIP or - for a binary pipe")
    args = parser.parse_args()
    source = io.BytesIO(sys.stdin.buffer.read()) if args.report == "-" else Path(args.report)
    print(json.dumps(report(source), indent=2))
