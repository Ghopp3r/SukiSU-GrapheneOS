# SPDX-License-Identifier: GPL-2.0-only
"""Read a verified full OTA and cross-check its Android and Custota metadata.

The two protobuf schemas are ota_metadata.proto and update_metadata.proto
in avbroot 3.41.1. Use this reader after avbroot has authenticated the file.
It only accepts the subset used by the full A/B release under test.
"""

import base64
import hashlib
import io
import re
import struct
import zipfile
from dataclasses import dataclass

from common import DIGEST, require

METADATA = "META-INF/com/android/metadata"
PAYLOAD = "payload.bin"
PROPERTIES = "payload_properties.txt"


def number(stream):
    n = 0
    for shift in range(0, 70, 7):
        b = stream.read(1)
        require(b and (shift != 63 or b[0] < 2), "Invalid protobuf integer")
        n |= (b[0] & 127) << shift
        if b[0] < 128:
            return n
    raise ValueError("Invalid protobuf integer")


def message(data):
    """Group wire fields, retaining repeated values instead of overwriting duplicates."""
    stream = io.BytesIO(data)
    result = {}
    while stream.tell() < len(data):
        tag = number(stream)
        key, kind = tag >> 3, tag & 7
        require(key > 0 and kind in {0, 1, 2, 5}, "Invalid protobuf field")
        if kind == 0:
            val = number(stream)
        else:
            size = number(stream) if kind == 2 else (8 if kind == 1 else 4)
            require(size <= len(data) - stream.tell(), "Truncated protobuf field")
            val = stream.read(size)
        result.setdefault(key, []).append(val)
    return result


def one(fields, tag, default=None):
    vals = fields.get(tag, [])
    if not vals and default is not None:
        return default
    require(len(vals) == 1, f"Expected one value for protobuf field {tag}")
    return vals[0]


def properties(text):
    result = {}
    for row in text.splitlines():
        k, sep, v = row.partition("=")
        require(sep and k and k not in result, "Invalid or duplicate property")
        result[k] = v.strip()
    return result


def byte_range(stream, offset, size):
    require(offset >= 0 and size > 0, "Invalid byte range")
    stream.seek(offset)
    h = hashlib.sha256()
    while size:
        chunk = stream.read(min(size, 4 * 1024 * 1024))
        require(chunk, "Truncated byte range")
        h.update(chunk)
        size -= len(chunk)
    return h.digest()


def zip_location(stream, info):
    require(info.compress_type == zipfile.ZIP_STORED, "Expected a stored OTA entry")
    stream.seek(info.header_offset)
    header = stream.read(30)
    require(header[:4] == b"PK\x03\x04", "Invalid ZIP header")
    name, extra = struct.unpack_from("<HH", header, 26)
    require(stream.read(name).decode() == info.filename, "ZIP entry name mismatch")
    return info.header_offset + 30 + name + extra, info.file_size


def mapped_files(raw):
    entries = {}
    for item in raw.strip().split(","):
        name, offset, size = item.split(":")
        require(name not in entries, "Duplicate property file")
        entries[name] = (int(offset), int(size))
    return entries


def verify_csig(stream, csig, locations, digest):
    require(csig["version"] == 2 and csig["vbmeta_digest"] == digest,
            "Custota version or vbmeta digest mismatch")
    require(re.fullmatch(DIGEST, digest), "Invalid vbmeta digest")
    rows = csig["files"]
    require([item["name"] for item in rows] == list(locations), "Custota file list mismatch")
    for row in rows:
        key = row["name"]
        offset, size = locations[key]
        require((offset, size) == (row["offset"], row["size"]), f"Wrong range for {key}")
        require(byte_range(stream, offset, size).hex() == row["digest"], f"Bad digest for {key}")


def device_info(metadata, expected):
    outer = message(metadata)
    require(one(outer, 1) == 1, "Expected A/B OTA")
    for flag in (2, 3, 9):
        require(not one(outer, flag, 0), "Refusing a wipe or downgrade package")
    pre = message(one(outer, 5))
    post = message(one(outer, 6))
    require(pre[1] == [b"kodiak"] and not pre.get(2) and not pre.get(3),
            "Wrong device or an incremental OTA")
    release = one(post, 3).decode()
    require(release == expected, "Wrong release")
    fp = one(post, 2).decode()
    require(fp.startswith("google/kodiak/kodiak:17/") and f"/{release}:" in fp,
            "Unexpected fingerprint")
    pairs = {}
    for item in outer[4]:
        fields = message(item)
        key = one(fields, 1).decode()
        require(key not in pairs, "Duplicate OTA metadata section")
        pairs[key] = one(fields, 2).decode().strip()
    return {
        "device": "kodiak", "release": release, "fingerprint": fp,
        "timestamp": one(post, 4), "patch": one(post, 6).decode(),
    }, pairs["ota-property-files"]


def payload_info(manifest, identity):
    data = message(manifest)
    require(one(data, 12, 0) == 0 and one(data, 16, 0) == 0, "Full OTA required")
    require(one(data, 14) == identity["timestamp"], "Payload timestamp mismatch")
    require(one(data, 18).decode() == identity["patch"], "Payload security patch mismatch")
    targets = {}
    cows = {}
    for blob in data[13]:
        part = message(blob)
        name = one(part, 1).decode()
        require(name not in targets and not part.get(6), f"Duplicate or incremental {name}")
        target = message(one(part, 7))
        size, digest = one(target, 1), one(target, 2)
        require(len(digest) == 32 and size > 0, f"Invalid target for {name}")
        targets[name] = size, digest.hex()
        cows[name] = one(part, 19, 0)
    dynamic = message(one(data, 15))
    groups = {}
    for raw in dynamic[1]:
        group = message(raw)
        name, capacity = one(group, 1).decode(), one(group, 2)
        parts = [x.decode() for x in group[3]]
        require(len(set(parts)) == len(parts) and name not in groups, "Duplicate group entry")
        total = sum(targets[p][0] for p in parts)
        require(total <= capacity, f"Over capacity in {name}")
        groups[name] = {
            "limit": capacity, "used": total, "remaining": capacity - total,
            "members": parts, "estimated_cow": sum(cows[p] for p in parts),
        }
    return targets, groups


@dataclass
class Ota:
    identity: dict
    targets: dict
    groups: dict
    locations: dict


def inspect_ota(path, expected, csig=None, digest=None):
    """Check the ZIP, metadata.pb, signed payload header and every advertised region."""
    with zipfile.ZipFile(path) as z, path.open("rb") as stream:
        names = z.namelist()
        require(len(names) == len(set(names)), "Duplicate ZIP entry")
        meta = properties(z.read(METADATA).decode())
        identity, files = device_info(z.read(METADATA + ".pb"), expected)
        expected_fields = {
            "ota-type": "AB", "pre-device": identity["device"],
            "post-build": identity["fingerprint"], "post-build-incremental": expected,
            "post-timestamp": str(identity["timestamp"]),
            "post-security-patch-level": identity["patch"],
            "ota-property-files": files,
        }
        require(all(meta.get(k) == v for k, v in expected_fields.items()),
                "Android text and protobuf metadata disagree")
        locations = mapped_files(files)
        require(set(locations) == {"payload_metadata.bin", PAYLOAD, PROPERTIES, "apex_info.pb",
                                   "care_map.pb", "metadata", "metadata.pb"},
                "Unexpected OTA property files")
        for name, loc in locations.items():
            if name == "payload_metadata.bin":
                continue
            entry = "META-INF/com/android/" + name if name.startswith("metadata") else name
            require(loc == zip_location(stream, z.getinfo(entry)), f"Wrong ZIP position: {name}")
        offset, size = locations[PAYLOAD]
        stream.seek(offset)
        magic, version, length, sig = struct.unpack(">4sQQI", stream.read(24))
        require(magic == b"CrAU" and version == 2 and 0 < length < 16 * 1024 ** 2,
                "Unknown payload header")
        require(0 < sig < 65536 and 24 + length + sig < size, "Invalid payload signature size")
        require(locations["payload_metadata.bin"] == (offset, 24 + length + sig),
                "Wrong signed payload header range")
        targets, groups = payload_info(stream.read(length), identity)
        props = properties(z.read(PROPERTIES).decode())
        for label, count in (("FILE", size), ("METADATA", 24 + length)):
            require(int(props[label + "_SIZE"]) == count, "Wrong payload properties size")
            value = base64.b64decode(props[label + "_HASH"], validate=True)
            require(value == byte_range(stream, offset, count), "Invalid payload properties hash")
        if csig is not None:
            verify_csig(stream, csig, locations, digest)
    return Ota(identity, targets, groups, locations)


def compare_targets(left, right, allowed):
    require(left.identity == right.identity, "OTA identity changed")
    require(left.targets.keys() == right.targets.keys(), "Partition list changed")
    require(left.groups.keys() == right.groups.keys(), "Dynamic groups changed")
    for name, group in left.groups.items():
        for key in ("members", "limit"):
            require(group[key] == right.groups[name][key], f"Dynamic group changed: {name}/{key}")
    changes = {p for p, record in left.targets.items() if record != right.targets[p]}
    require(changes == set(allowed),
            f"Unexpected partition delta: {sorted(changes ^ set(allowed))}")
    return sorted(changes)


def custota_offer(current, candidate, current_digest, new_digest):
    """Model v6.13's full-package decision after signature and metadata validation."""
    require(current["device"] == candidate["device"], "Wrong device")
    require(candidate["timestamp"] >= current["timestamp"], "Older build timestamp")
    require(candidate["patch"] >= current["patch"], "Older security patch level")
    require(all(re.fullmatch(DIGEST, d) for d in (current_digest, new_digest)), "Invalid digest")
    return current["fingerprint"] != candidate["fingerprint"] or current_digest != new_digest
