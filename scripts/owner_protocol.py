# SPDX-License-Identifier: GPL-2.0-only
"""Public request format for one reviewed OTA. Private keys never enter this protocol."""

import base64
import hashlib
import json
import re
import struct

from common import CI_REPO, COMMIT, DIGEST, profile, require
from delivery import validate_recipient
from ota_inputs import settings
from sukisu_source import VARIANTS, pins

PUBLIC_FILES = ("avb.pem", "avb.pkmd", "ota.pem", "ota.crt")
ALGORITHMS = {"avb": "MLDSA65", "ota": "SHA256_RSA4096"}
SIGNATURE_BYTES = {"avb": 3309, "ota": 512}


def encoded(data):
    return base64.b64encode(data).decode("ascii")


def decoded(value, maximum=65536):
    require(isinstance(value, str) and len(value) <= maximum * 2, "Oversize encoded data")
    result = base64.b64decode(value, validate=True)
    require(len(result) <= maximum, "Oversize decoded data")
    return result


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def public_trust(data):
    require(set(data) == set(PUBLIC_FILES), "Unexpected public signing files")
    result = {name: decoded(value, 16384) for name, value in data.items()}
    for name in ("avb.pem", "ota.pem"):
        require(result[name] and result[name].splitlines()[0] == b"-----BEGIN PUBLIC KEY-----"
                and b"PRIVATE" not in result[name], "Expected only a public key")
    certificate = result["ota.crt"]
    require(certificate and certificate.splitlines()[0] == b"-----BEGIN CERTIFICATE-----"
            and b"PRIVATE" not in result["ota.crt"], "Expected an OTA certificate")
    require(len(result["avb.pkmd"]) == 1956, "Expected an ML-DSA-65 AVB public key")
    return result


def context(commit, run_id, attempt, nonce, mode, trust, build_id, bundle_sha, variant="original",
            *, recipient):
    require(variant in VARIANTS, "Unknown signing variant")
    require(re.fullmatch(COMMIT, commit) and re.fullmatch(r"[0-9a-f]{32}", nonce),
            "Invalid signing session")
    require(run_id.isdigit() and attempt == "1" and build_id.isdigit(),
            "Use a new dispatched run, not a rerun")
    require(mode in ("test", "owner") and re.fullmatch(DIGEST, bundle_sha), "Invalid context")
    public_trust(trust)
    return {
        "schema": 3, "repository": CI_REPO, "commit": commit, "run_id": run_id,
        "delivery_sha256": digest(validate_recipient(recipient).encode()),
        "variant": variant,
        "attempt": attempt, "nonce": nonce, "mode": mode, "device": profile()["device"],
        "release": profile()["os_release"], "build_id": build_id, "bundle_sha256": bundle_sha,
        "trust_sha256": digest(canonical(trust)),
    }


def signature_request(ctx, role, data, trust):
    require(role in ALGORITHMS, "Unknown signing role")
    item = {
        "context": ctx, "kind": "signature", "role": role,
        "algorithm": ALGORITHMS[role], "data": encoded(data),
        "public_key_sha256": digest(public_trust(trust)[role + ".pem"]),
    }
    item["id"] = digest(canonical(item))
    return item


def check_request(item, expected, trust):
    fields = {"context", "kind", "role", "algorithm", "data", "public_key_sha256", "id"}
    require(set(item) == fields and item["context"] == expected
            and item["kind"] == "signature", "Request belongs to a different session")
    unsigned = {k: v for k, v in item.items() if k != "id"}
    require(item["id"] == digest(canonical(unsigned)), "Request checksum mismatch")
    role = item["role"]
    require(role in ALGORITHMS and item["algorithm"] == ALGORITHMS[role], "Wrong algorithm")
    pub = public_trust(trust)
    require(item["public_key_sha256"] == digest(pub[role + ".pem"]), "Wrong public key")
    data = decoded(item["data"])
    if role == "ota":
        # This is the standard SHA-256 DigestInfo used by avbroot's documented helper API.
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        padding = b"\x00\x01" + b"\xff" * (512 - 3 - len(prefix) - 32) + b"\x00" + prefix
        require(len(data) == 512 and data[:-32] == padding, "Unexpected OTA signing format")
        return data[-32:]
    require(len(data) >= 256 and data[:4] == b"AVB0", "Expected AVB header data")
    aux = struct.unpack_from(">Q", data, 20)[0]
    require(len(data) == 256 + aux and struct.unpack_from(">I", data, 28)[0] == 7,
            "Unexpected AVB layout or algorithm")
    require(struct.unpack_from(">Q", data, 112)[0] == settings()["rollback_index"]
            and struct.unpack_from(">II", data, 120) == (0, 0),
            "AVB rollback or verification policy changed")
    offset, size = struct.unpack_from(">QQ", data, 64)
    require(size == len(pub["avb.pkmd"]) and offset + size <= aux
            and data[256 + offset:256 + offset + size] == pub["avb.pkmd"],
            "AVB header uses a different public key")
    return data


def check_response(reply, request):
    require(set(reply) == {"request_id", "context", "kind", "signature"}
            and reply["request_id"] == request["id"]
            and reply["context"] == request["context"] and reply["kind"] == "signature",
            "Response does not match the signing request")
    signature = decoded(reply["signature"], 4096)
    require(len(signature) == SIGNATURE_BYTES[request["role"]], "Invalid signature size")
    return signature


def ota_name(ctx):
    ending = "mldsa65" if ctx["mode"] == "owner" else "test-only"
    if ctx["variant"] == "release":
        ending = f"release-{ctx['build_id']}-{ctx['run_id']}-{ending}"
    elif ctx["variant"] != "original":
        ending = f"{ctx['variant']}-{ctx['build_id']}-{ending}"
    return f"kodiak-{ctx['release']}-sukisu-nova-{pins()['version_code']}-{ending}.zip"


def metadata_request(ctx, ota_sha, ota_size, metadata):
    require(re.fullmatch(DIGEST, ota_sha) and type(ota_size) is int
            and 0 < ota_size < 4 * 1024 ** 3, "Bad OTA identity")
    item = {"context": ctx, "kind": "custota", "ota_sha256": ota_sha, "ota_size": ota_size,
            "metadata": encoded(metadata)}
    item["id"] = digest(canonical(item))
    return item


def check_metadata_request(item, expected):
    require(set(item) == {"context", "kind", "id", "ota_sha256", "ota_size", "metadata"}
            and item["context"] == expected and item["kind"] == "custota",
            "Wrong Custota request context")
    raw = decoded(item["metadata"], 16384)
    require(item == metadata_request(expected, item["ota_sha256"], item["ota_size"], raw),
            "Custota request checksum mismatch")
    data = json.loads(raw)
    require(json.dumps(data, separators=(",", ":")).encode() == raw,
            "Expected compact, unambiguous Custota JSON")
    require(set(data) == {"version", "files", "vbmeta_digest"} and data["version"] == 2
            and re.fullmatch(DIGEST, data["vbmeta_digest"]), "Unexpected Custota metadata")
    names = {"payload_metadata.bin", "payload.bin", "payload_properties.txt", "apex_info.pb",
             "care_map.pb", "metadata", "metadata.pb"}
    require(len(data["files"]) == 7 and {r["name"] for r in data["files"]} == names,
            "Unexpected Custota property files")
    for row in data["files"]:
        require(set(row) == {"name", "offset", "size", "digest"}
                and type(row["offset"]) is int and type(row["size"]) is int
                and row["offset"] >= 0 and row["size"] > 0
                and row["offset"] + row["size"] <= item["ota_size"]
                and re.fullmatch(DIGEST, row["digest"]), "Invalid Custota range")
    return raw
