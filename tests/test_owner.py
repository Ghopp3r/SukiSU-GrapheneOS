# SPDX-License-Identifier: GPL-2.0-only
"""Reject unrelated requests before any local key is used."""

import copy
import json
import os
import struct
import sys
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from ota_inputs import settings
from owner_io import range_payload
from owner_protocol import (
    check_metadata_request,
    check_request,
    check_response,
    context,
    encoded,
    metadata_request,
    ota_name,
    public_trust,
    signature_request,
)
from owner_release import base

sample_context = partial(context, recipient="age1pq1" + "q" * 1952)


class OwnerProtocolTests(unittest.TestCase):
    def setUp(self):
        self.pkmd = b"p" * 1956
        self.trust = {
            "avb.pem": encoded(b"-----BEGIN PUBLIC KEY-----\nfixture\n"),
            "ota.pem": encoded(b"-----BEGIN PUBLIC KEY-----\nfixture-rsa\n"),
            "ota.crt": encoded(b"-----BEGIN CERTIFICATE-----\nfixture\n"),
            "avb.pkmd": encoded(self.pkmd),
        }
        self.ctx = sample_context("a" * 40, "123", "1", "b" * 32, "test", self.trust,
                                  "456", "c" * 64)
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        self.digest = b"d" * 32
        self.rsa = b"\x00\x01" + b"\xff" * (512 - 3 - len(prefix) - 32)
        self.rsa += b"\x00" + prefix + self.digest
        header = bytearray(256)
        header[:4] = b"AVB0"
        struct.pack_into(">Q", header, 20, 2048)
        struct.pack_into(">I", header, 28, 7)
        struct.pack_into(">QQ", header, 64, 0, 1956)
        struct.pack_into(">Q", header, 112, settings()["rollback_index"])
        self.avb = bytes(header) + self.pkmd + b"\0" * (2048 - 1956)

    def test_profile_bound_signing(self):
        diag = sample_context("a" * 40, "123", "1", "b" * 32, "test", self.trust, "456", "c" * 64,
                              "diagnostic")
        self.assertIn("diagnostic-456", ota_name(diag))
        self.assertNotIn("diagnostic", ota_name(self.ctx))
        argv = sample_context("a" * 40, "123", "1", "b" * 32, "test", self.trust, "456", "c" * 64,
                              "argv")
        self.assertIn("argv-456", ota_name(argv))
        release = sample_context("a" * 40, "123", "1", "b" * 32, "test", self.trust, "456",
                                 "c" * 64, "release")
        self.assertIn("release-456", ota_name(release))
        with self.assertRaises(ValueError):
            check_request(signature_request(argv, "avb", self.avb, self.trust),
                          release, self.trust)
        with self.assertRaises(ValueError):
            check_request(signature_request(diag, "avb", self.avb, self.trust), argv, self.trust)
        with self.assertRaises(ValueError):
            check_request(signature_request(self.ctx, "avb", self.avb, self.trust),
                          diag, self.trust)
        with self.assertRaises(ValueError):
            sample_context("a" * 40, "123", "1", "b" * 32, "test", self.trust, "456", "c" * 64,
                           "unknown")

    def test_expected_formats(self):
        for role, data, result in (("ota", self.rsa, self.digest), ("avb", self.avb, self.avb)):
            request = signature_request(self.ctx, role, data, self.trust)
            self.assertEqual(check_request(request, self.ctx, self.trust), result)

    def test_run_commit_and_key_binding(self):
        original = signature_request(self.ctx, "ota", self.rsa, self.trust)
        for key, value in (("run_id", "999"), ("commit", "d" * 40), ("mode", "owner")):
            request = copy.deepcopy(original)
            request["context"][key] = value
            with self.assertRaises(ValueError):
                check_request(request, self.ctx, self.trust)
        other = {**self.trust, "ota.pem": encoded(b"-----BEGIN PUBLIC KEY-----\nother\n")}
        with self.assertRaises(ValueError):
            check_request(original, self.ctx, other)

    def test_no_other_data_or_avb_policy(self):
        for role, data in (("ota", b"unrelated"), ("ota", self.rsa[:-1]),
                           ("ota", self.rsa.replace(b"\xff", b"x", 1)),
                           ("avb", b"wrong" + self.avb[5:])):
            with self.assertRaises(ValueError):
                check_request(signature_request(self.ctx, role, data, self.trust),
                              self.ctx, self.trust)
        for offset in (28, 112, 120, 124, 256):
            altered = bytearray(self.avb)
            altered[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                check_request(signature_request(self.ctx, "avb", altered, self.trust),
                              self.ctx, self.trust)

    def test_private_material_is_not_a_public_input(self):
        private = b"-----BEGIN " + b"ENCRYPTED PRIVATE KEY-----\nfixture\n"
        with self.assertRaises(ValueError):
            public_trust({**self.trust, "avb.pem": encoded(private)})
        with self.assertRaises(ValueError):
            public_trust({**self.trust, "extra": encoded(b"anything")})

    def test_response_and_custota_identity(self):
        request = signature_request(self.ctx, "ota", self.rsa, self.trust)
        reply = {"request_id": request["id"], "context": self.ctx,
                 "kind": "signature", "signature": encoded(b"s" * 512)}
        self.assertEqual(len(check_response(reply, request)), 512)
        with self.assertRaises(ValueError):
            check_response({**reply, "request_id": "0" * 64}, request)
        names = ["payload_metadata.bin", "payload.bin", "payload_properties.txt", "apex_info.pb",
                 "care_map.pb", "metadata", "metadata.pb"]
        data = {"version": 2, "vbmeta_digest": "a" * 64,
                "files": [{"name": n, "offset": 0, "size": 1, "digest": "b" * 64} for n in names]}
        raw = json.dumps(data, separators=(",", ":")).encode()
        metadata = metadata_request(self.ctx, "e" * 64, 1234, raw)
        check_metadata_request(metadata, self.ctx)
        with self.assertRaises(ValueError):
            check_metadata_request({**metadata, "ota_size": 1235}, self.ctx)
        data["files"][0]["size"] = 1235
        with self.assertRaises(ValueError):
            check_metadata_request(metadata_request(self.ctx, "e" * 64, 1234,
                                                   json.dumps(data).encode()), self.ctx)

    def test_local_packaging_and_reruns_refused(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ValueError):
            base()
        with self.assertRaises(ValueError):
            sample_context("a" * 40, "123", "2", "b" * 32, "test", self.trust, "456", "c" * 64)

    def test_exact_artifact_ranges(self):
        data = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-5/10\r\n\r\nabc"
        self.assertEqual(range_payload(data, 3, 5, 10), b"abc")
        for wrong in (data.replace(b"206", b"200"), data.replace(b"3-5/10", b"2-4/10"),
                      data.replace(b"3-5/10", b"3-5/11"), data[:-1]):
            with self.subTest(data=wrong), self.assertRaises(ValueError):
                range_payload(wrong, 3, 5, 10)
