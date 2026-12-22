# SPDX-License-Identifier: GPL-2.0-only
"""Keep the release isolated from diagnostic sources and require explicit review."""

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

import sukisu_ci as ci
from common import write_json
from diagnose_nova import verify_markers
from review_sukisu import check_patch
from sukisu_source import (
    READER,
    RELEASE_LOCK,
    RELEASE_PATCH,
    diagnostic,
    patch_identity,
    patch_inputs,
    patched_files,
    pins,
    release_lock,
)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        env = {
            "GITHUB_SHA": "a" * 40, "GITHUB_ACTOR": "Ghopp3r", "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1", "NOVA_VARIANT": "release", "NOVA_MODE": "stage",
            "NOVA_CHECK_ID": "",
        }
        active = patch.dict(os.environ, env)
        active.start()
        self.addCleanup(active.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.top = Path(temp.name)
        self.record = {
            **ci.receipt(), "inspection_only": False, "staged": True, "run_id": "123",
            "source_sha256": pins()["source_sha256"],
            "manager_sha256": pins()["manager"]["sha256"],
        }

    def test_release_source_scope(self):
        self.assertFalse(diagnostic())
        self.assertEqual(patch_inputs("release"), [RELEASE_PATCH, RELEASE_LOCK])
        self.assertEqual(set(patched_files("release")), {READER})
        body = RELEASE_PATCH.read_text()
        self.assertEqual(body.count("--- a/"), 1)
        self.assertEqual(body.count("+++ b/"), 1)
        self.assertIn("+++ b/" + READER, body)
        self.assertNotIn("nova_diag", body)
        self.assertNotIn("NVD_", body)
        self.assertIn("strncpy_from_user(buf, p, buf_len)", body)
        self.assertIn("strncpy_from_user(path, filename_user, sizeof(path))", body)
        self.assertIn("pagefault_disabled()", body)
        self.assertIsNone(self.record["patch_sha256"])
        self.assertIsNone(self.record["argv_patch_sha256"])
        self.assertIsNone(self.record["overlay_lock"])
        self.assertTrue(self.record["release_patch_sha256"])

    def test_release_rejects_diagnostic_residue(self):
        verify_markers(b"Linux version", "release")
        for marker in (b"NOVA_DIAG1 sample=", b"NOVA_DIAG2 sample=", b"nova_diag_counts",
                       b"NOVA_DIAG3", b"nova_diag_emit"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                verify_markers(marker, "release")
        files = {f.name: f.read_bytes() for f in patch_inputs("release")}
        info = {**self.record, "instrumented": False}
        src = {"source": {READER: {"sha256": release_lock()["original_sha256"]}},
               "release_files": patched_files("release"), "diagnostic_files": {}}
        selected = check_patch(files, info, src, "release")
        self.assertEqual(selected[READER]["sha256"], patched_files("release")[READER])
        for bad in ({"instrumented": True}, {"release_patch_sha256": None},
                    patch_identity("argv"), {"variant": "original"}):
            with self.assertRaises(ValueError):
                check_patch(files, {**info, **bad}, src, "release")
        for bad in ({"release_files": {}}, {"diagnostic_files": patched_files("diagnostic")}):
            with self.assertRaises(ValueError):
                check_patch(files, info, {**src, **bad}, "release")

    def test_receipt_identity(self):
        ci.check_receipt(self.record, "123", True)
        for key in ("commit", "source_sha256", "kernel_lock", "release_patch_sha256",
                    "variant", "manager_sha256", "nova_lock", "run_id"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.check_receipt({**self.record, key: "wrong"}, "123", True)
        with self.assertRaises(ValueError):
            ci.check_receipt(self.record, "123", False)

    def test_reject_invalid_dispatch(self):
        for env in ({"NOVA_MODE": "approve"}, {"NOVA_MODE": "other"}, {"NOVA_CHECK_ID": "123"},
                    {"NOVA_MODE": "standard", "NOVA_CHECK_ID": "../1"},
                    {"GITHUB_RUN_ATTEMPT": "2"}, {"GITHUB_ACTOR": "different"}):
            with patch.dict(os.environ, env), self.assertRaises(ValueError):
                ci.operation()
        with patch.dict(os.environ, NOVA_MODE="standard"), self.assertRaises(ValueError):
            ci.build_gate(self.top)

    def test_review_reads_the_staged_artifact(self):
        config = b"CONFIG_KSU=y\n"
        integration = b"{}"
        state = {**self.record, "config_sha256": hashlib.sha256(config).hexdigest(),
                 "integration_sha256": hashlib.sha256(integration).hexdigest()}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("nova-preflight.json", json.dumps(state))
            archive.writestr("nova-generated.config", config)
            archive.writestr("sukisu-integration.json", integration)
        raw = buf.getvalue()
        meta = {"name": "nova-preflight-123-1", "id": 789, "expired": False,
                "size_in_bytes": len(raw), "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}
        job = {"status": "in_progress", "display_title": "Stage Nova (release)", "run_attempt": 1}
        with (
            patch.dict(os.environ, NOVA_MODE="approve", NOVA_CHECK_ID="123", GITHUB_RUN_ID="456"),
            patch.object(ci, "artifacts", return_value=[meta]),
            patch.object(ci, "run_record", return_value=job),
            patch.object(ci, "command", return_value=["mock"]),
            patch.object(ci, "run", return_value=raw),
            patch.object(ci, "summary"),
        ):
            ci.authorize()
            meta["digest"] = "sha256:" + "0" * 64
            with self.assertRaises(ValueError):
                ci.authorize()
            job["status"] = "completed"
            with self.assertRaises(ValueError):
                ci.authorize()

    def test_approval_is_bound_to_the_prepared_tree(self):
        write_json(self.top / "nova-preflight.json", self.record)
        job = {"id": 456, "status": "completed", "display_title": "Approve Nova (release) / 123"}
        with (
            patch.object(ci, "api", return_value={"workflow_runs": [job]}),
            patch.object(ci, "run_record", return_value=job) as verify,
            patch.object(ci, "prepared", return_value=self.record),
            patch.object(ci, "summary"),
        ):
            with self.assertRaises(FileNotFoundError):
                ci.build_gate(self.top)
            ci.wait_for_approval(self.top)
            verify.assert_called_once_with("456", "a" * 40, "sukisu.yml", completed=True)
            self.assertEqual(ci.build_gate(self.top),
                             {"inspection_id": "123", "approval_id": "456"})
            write_json(self.top / "nova-preflight.json", {**self.record, "run_id": "other"})
            with self.assertRaises(ValueError):
                ci.build_gate(self.top)

    def test_duplicate_approval_is_rejected(self):
        job = {"display_title": "Approve Nova (release) / 123"}
        with (
            patch.object(ci, "api", return_value={"workflow_runs": [job, job]}),
            patch.object(ci, "summary"),
            self.assertRaises(ValueError),
        ):
            ci.wait_for_approval(self.top)
