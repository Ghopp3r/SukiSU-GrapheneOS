# SPDX-License-Identifier: GPL-2.0-only
"""Test the export boundary with synthetic data. No keys or device inputs."""

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from audit import policy
from common import sha
from delivery import (
    create_identity,
    decrypt,
    local_recipient,
    program,
    result_names,
    seal,
    subjects,
    validate_recipient,
)
from owner_io import download_large, small_member
from receive_ota import receive, stage


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.top = Path(temp.name)
        self.src = self.top / "input"
        self.src.mkdir()
        self.recipient = "age1pq1" + "q" * 1952
        self.ctx = {"run_id": "123", "delivery_sha256": hashlib.sha256(
            self.recipient.encode()).hexdigest(), "mode": "owner"}
        self.name = "kodiak-fixture.zip"
        for name in result_names(self.name):
            (self.src / name).write_bytes(b"private fixture " + name.encode())
        self.inputs = {}

    def send(self, name, directory, files):
        self.inputs[name] = {f: (directory / f).read_bytes() for f in files}

    def simulate(self):
        def fake_age(tool, flag, option, recipient, out, target, source, timeout):
            self.assertEqual((tool, flag, option, recipient, out),
                             ("fixture", "-e", "-r", self.recipient, "-o"))
            body = source.read_bytes()
            target.write_bytes(b"simulated:" + hashlib.sha256(body).digest() + bytes(len(body)))

        with (
            patch("delivery.runner_root"),
            patch("delivery.program", return_value="fixture"),
            patch("delivery.run", side_effect=fake_age),
        ):
            seal(self.top, self.src, self.name, self.recipient, self.ctx, self.send)

    def test_owner_exports_only_encrypted_members_and_digests(self):
        self.simulate()
        self.assertEqual(set(self.inputs), {"owner-result-123", "owner-subjects-123"})
        encrypted = self.inputs["owner-result-123"]
        self.assertEqual(sorted(encrypted), sorted(n + ".age" for n in result_names(self.name)))
        raw = self.inputs["owner-subjects-123"]["subjects.txt"]
        self.assertEqual(len(raw.splitlines()), 10)
        self.assertNotIn(b"private fixture", raw)
        self.assertFalse(any(b"private fixture" in data for data in encrypted.values()))

    def test_pilot_never_exports_an_update(self):
        self.ctx["mode"] = "test"
        self.simulate()
        self.assertEqual(set(self.inputs), {"owner-proof-123", "owner-result-123"})
        self.assertEqual(list(self.inputs["owner-proof-123"]), ["verification.json.age"])
        self.assertEqual(list(self.inputs["owner-result-123"]), ["verification.json"])

    def test_recipient_binding(self):
        for bad in (None, "", "not-an-address", "age1pq1" + "x" * 2000, self.recipient + "\n"):
            with self.assertRaises(ValueError):
                validate_recipient(bad)
        self.ctx["delivery_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.simulate()
        self.assertEqual(self.inputs, {})

    def test_only_local_key_operations(self):
        with patch.dict(os.environ, GITHUB_ACTIONS="true"):
            with self.assertRaises(ValueError):
                create_identity(self.top / "key")
            with self.assertRaises(ValueError):
                local_recipient({})
            with self.assertRaises(ValueError):
                decrypt({}, self.src / "unused", self.top / "out")
        with self.assertRaises(ValueError):
            program(self.top, "age")

    def test_unverified_or_duplicate_message_fails(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("verification.json.age", b"proof")
            archive.writestr("unexpected", b"extra")
        raw = buf.getvalue()
        meta = {"id": 123, "size_in_bytes": len(raw), "expired": False,
                "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}
        with (
            patch("owner_io.command", return_value=["fixture"]),
            patch("owner_io.subprocess.check_output", return_value=raw),
            self.assertRaises(ValueError),
        ):
            small_member(meta, "verification.json.age")

    def test_receipt_requires_encrypted_and_plain_attestations(self):
        names = result_names(self.name)
        (self.src / "SHA256SUMS").write_text(subjects(self.src, names[:-1]), newline="\n")
        self.simulate()
        raw = self.inputs["owner-result-123"]
        checks = self.inputs["owner-subjects-123"]["subjects.txt"]
        archive = self.top / "transfer.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for name, body in raw.items():
                z.writestr(name, body)
        files = [{"name": "owner-result-123", "digest": "sha256:" + sha(archive)},
                 {"name": "owner-subjects-123"}]
        observed = []

        def verify(path, commit):
            self.assertEqual(commit, "a" * 40)
            observed.append(path.name)

        def copy(config, source, dest):
            self.assertIn(source.name, observed)
            dest.write_bytes((self.src / dest.name).read_bytes())

        with (
            patch("receive_ota.artifacts", return_value=files),
            patch("receive_ota.small_member", return_value=checks),
            patch("receive_ota.ota_name", return_value=self.name),
            patch("receive_ota.attest", side_effect=verify),
            patch("receive_ota.decrypt", side_effect=copy),
        ):
            candidate = receive({}, {**self.ctx, "commit": "a" * 40}, self.top)
        self.assertEqual(observed, [n + ".age" for n in names] + names)
        self.assertEqual(sorted(x.name for x in candidate.iterdir()), sorted(names))
        self.assertFalse((self.top / "Custota").exists())

    def test_manifest_staged_last_and_no_overwrite(self):
        (self.src / "kodiak.json").write_text(json.dumps({"version": 2}))
        dest = stage(self.src, self.top, self.name)
        self.assertEqual(sorted(p.name for p in dest.iterdir()),
                         sorted(result_names(self.name)[:3]))
        with self.assertRaises(ValueError):
            stage(self.src, self.top, self.name)
        for bad in ("not-a-package", "kodiak-../file.zip", "kodiak-folder/file.zip"):
            with self.assertRaises(ValueError):
                result_names(bad)

    def test_interrupted_transfer_resumes_only_the_same_artifact(self):
        body = b"fixture transfer data"
        digest = hashlib.sha256(body).hexdigest()
        meta = {"digest": "sha256:" + digest, "expired": False, "size_in_bytes": len(body)}
        final = self.top / "result.zip"
        part = self.top / f".result.zip.{digest}.partial"
        part.write_bytes(body[:7])
        with (
            patch("owner_io.fetch_range", return_value=body[7:]) as transfer,
            patch("builtins.print"),
        ):
            download_large(meta, final)
        transfer.assert_called_once_with(meta, 7, len(body) - 1)
        self.assertEqual(final.read_bytes(), body)
        self.assertFalse(part.exists())
        with self.assertRaises(ValueError):
            download_large(meta, final)

    def test_changed_prefix_cannot_pass_after_resume(self):
        body = b"expected bytes"
        digest = hashlib.sha256(body).hexdigest()
        meta = {"digest": "sha256:" + digest, "expired": False, "size_in_bytes": len(body)}
        final = self.top / "result.zip"
        (self.top / f".result.zip.{digest}.partial").write_bytes(b"wrong")
        with (
            patch("owner_io.fetch_range", return_value=body[5:]),
            patch("builtins.print"),
            self.assertRaises(ValueError),
        ):
            download_large(meta, final)
        self.assertFalse(final.exists())

    def test_sensitive_data_cannot_be_staged_in_git(self):
        for data in (b"AGE-SECRET-" + b"KEY-" + b"Q" * 70,
                     b"\"avb_private\":" + b" \"/private/test.key\"",
                     b"\"boot_id\": " + b"\"11111111-2222-3333-4444\""):
            with self.assertRaises(ValueError):
                policy("docs/check.md", data + b"\n")
