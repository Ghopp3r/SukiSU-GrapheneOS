# SPDX-License-Identifier: GPL-2.0-only
"""Test folder publication with a fake phone. Never invoke ADB in the tests."""

import io
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from common import sha
from custota_folder import Phone


class FakePhone(Phone):
    def __init__(self):
        self.events = []
        self.props = {
            "ro.product.device": "kodiak", "ro.boot.flash.locked": "1",
            "ro.boot.vbmeta.device_state": "locked", "ro.boot.verifiedbootstate": "yellow",
            "ro.boot.veritymode": "enforcing", "ro.boot.vbmeta.public_key_digest": "a" * 64,
            "sys.boot_completed": "1", "ro.build.version.incremental": "2026121600",
            "ro.build.date.utc": "10", "ro.build.version.security_patch": "2026-12-05",
            "ro.build.fingerprint": "google/kodiak/kodiak:17/build",
            "ro.boot.vbmeta.digest": "b" * 64,
        }
        self.certificate = b"fixture"
        self.bad_copy = False
        self.existing = False

    def prop(self, key):
        return self.props[key]

    def read(self, *args):
        self.events.append(args)
        if args[:2] == ("exec-out", "cat"):
            raw = io.BytesIO()
            with zipfile.ZipFile(raw, "w") as archive:
                archive.writestr("certificate", self.certificate)
            return raw.getvalue()
        if args[:2] == ("exec-out", "sha256sum"):
            digest = "d" * 64 if self.bad_copy else "c" * 64
            return f"{digest}  {args[2]}\n".encode()
        if args[0] == "shell" and args[1].startswith("if "):
            return b"yes" if self.existing else b""
        if args[0] == "push" or args[:2] in (("shell", "mkdir"), ("shell", "mv")):
            return b""
        raise AssertionError("Unexpected device operation")


class FolderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.phone = FakePhone()
        cert = self.root / "certificate"
        cert.write_bytes(self.phone.certificate)
        self.public = {"ota_certificate": str(cert), "expected_ota_certificate_sha256": sha(cert),
                       "expected_avb_public_sha256": "a" * 64}
        self.pkg = {"release": "2026121600", "patch": "2026-12-05", "timestamp": 10,
                    "device": "kodiak", "fingerprint": self.phone.props["ro.build.fingerprint"]}
        self.files = {name: "c" * 64 for name in ("update.zip", "update.zip.csig", "kodiak.json")}

    def test_check_only_reads(self):
        self.assertEqual(self.phone.check(self.public, self.pkg, "c" * 64), "b" * 64)
        self.assertTrue(all(call[0] == "exec-out" for call in self.phone.events))
        with self.assertRaises(ValueError):
            self.phone.check(self.public, self.pkg, "b" * 64)

    def test_wrong_device_or_identity(self):
        for key in ("ro.product.device", "ro.boot.flash.locked", "ro.boot.vbmeta.device_state",
                    "ro.boot.vbmeta.public_key_digest", "ro.boot.veritymode"):
            with (
                self.subTest(key=key),
                patch.dict(self.phone.props, {key: "wrong"}),
                self.assertRaises(ValueError),
            ):
                self.phone.check(self.public, self.pkg, "c" * 64)
        self.phone.certificate = b"different certificate"
        with self.assertRaises(ValueError):
            self.phone.check(self.public, self.pkg, "c" * 64)

    def test_manifest_last(self):
        self.phone.copy(self.root, self.files, "b" * 64)
        moves = [args[-1].split("/")[-1] for args in self.phone.events if args[1] == "mv"]
        self.assertEqual(moves, list(self.files))

    def test_changed_files_stop_before_manifest(self):
        for exists in (False, True):
            self.phone = FakePhone()
            self.phone.bad_copy = True
            self.phone.existing = exists
            with self.assertRaises(ValueError):
                self.phone.copy(self.root, self.files, "b" * 64)
            self.assertFalse(any(args[1] == "mv" for args in self.phone.events))

    def test_refuse_ci_and_missing_selector(self):
        with patch.dict(os.environ, GITHUB_ACTIONS="true"), self.assertRaises(ValueError):
            Phone("adb", "localfixture")
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ValueError):
            Phone("adb", "")
