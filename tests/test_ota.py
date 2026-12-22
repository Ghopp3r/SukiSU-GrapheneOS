# SPDX-License-Identifier: GPL-2.0-only
"""Offline negative tests for metadata, layout and the test-only workflow."""

import hashlib
import io
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from common import CI_REPO
from ota_check import check_inspection
from ota_inputs import settings, tool_name
from ota_layout import check_avb, check_placement
from ota_metadata import (
    Ota,
    compare_targets,
    custota_offer,
    mapped_files,
    message,
    number,
    one,
    properties,
    verify_csig,
)
from ota_trial import hosted
from verify_existing import local_only


class MetadataTests(unittest.TestCase):
    def test_valid_fields(self):
        fields = message(b"\x08\x01\x12\x03abc\x12\x01d")
        self.assertEqual(one(fields, 1), 1)
        self.assertEqual(fields[2], [b"abc", b"d"])
        with self.assertRaises(ValueError):
            one(fields, 2)

    def test_truncated_wire_data(self):
        for raw in (b"\x08\xff", b"\x12\x08test", b"\x00\x00", b"\x0b", b"\x19"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                message(raw)
        with self.assertRaises(ValueError):
            number(io.BytesIO(b"\xff" * 10 + b"\x00"))

    def test_duplicate_names(self):
        with self.assertRaises(ValueError):
            mapped_files("a:0:1,a:1:2")
        with self.assertRaises(ValueError):
            properties("abc=one\nabc=two")

    def test_boundaries_and_digest(self):
        test = b"abc123"
        digest = "0" * 64
        row = {"name": "payload.bin", "offset": 3, "size": 3,
               "digest": hashlib.sha256(test[3:]).hexdigest()}
        csig = {"version": 2, "vbmeta_digest": digest, "files": [row]}
        files = {"payload.bin": (3, 3)}
        verify_csig(io.BytesIO(test), csig, files, digest)
        for stale in (b"abc122", b"abc1"):
            with self.subTest(stale=stale), self.assertRaises(ValueError):
                verify_csig(io.BytesIO(stale), csig, files, digest)
        for wrong in ({"files": []}, {"files": [row, row]}, {"vbmeta_digest": "a" * 64},
                      {"files": [{**row, "offset": 2}]}, {"version": 1}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                verify_csig(io.BytesIO(test), {**csig, **wrong}, files, digest)

    def test_offer_under_same_fingerprint(self):
        state = {"device": "kodiak", "fingerprint": "same", "patch": "2026-12-05",
                 "timestamp": 1797388172}
        a = "a" * 64
        b = "b" * 64
        self.assertFalse(custota_offer(state, state, a, a))
        self.assertTrue(custota_offer(state, state, a, b))
        for value in ({"timestamp": 1}, {"patch": "2026-12-01"}, {"device": "other"}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                custota_offer(state, {**state, **value}, a, b)

    def test_exact_delta(self):
        reference = Ota({}, {"boot": (64, "a"), "init_boot": (8, "b")}, {}, {})
        candidate = Ota({}, {"boot": (64, "c"), "init_boot": (8, "b")}, {}, {})
        self.assertEqual(compare_targets(reference, candidate, {"boot"}), ["boot"])
        for expected in (set(), {"init_boot"}, {"boot", "init_boot"}):
            with self.assertRaises(ValueError):
                compare_targets(reference, candidate, expected)
        candidate.targets["extra"] = (3, "f")
        with self.assertRaises(ValueError):
            compare_targets(reference, candidate, {"boot"})


class LayoutTests(unittest.TestCase):
    def test_driver_overlap(self):
        paths = {
            "vendor_kernel_boot": {"zsmalloc.ko"} | {f"v{x}.ko" for x in range(196)},
            "system_dlkm": {"zsmalloc.ko"} | {f"s{x}.ko" for x in range(68)},
            "vendor_dlkm": {f"d{x}.ko" for x in range(120)},
        }
        self.assertEqual(len(check_placement(paths)), 385)
        paths["vendor_dlkm"].remove("d1.ko")
        paths["vendor_dlkm"].add("s1.ko")
        with self.assertRaises(ValueError):
            check_placement(paths)

    def test_rollback_and_descriptor_guard(self):
        a = {"location": 0, "rollback": 123, "digest": "x", "descriptors": {"boot": "1"}}
        b = {**a, "digest": "y", "descriptors": {"boot": "2"}}
        check_avb(a, b, {"boot", "vbmeta"})
        for diff in ({"rollback": 122}, {"location": 1}, {"descriptors": {}}, {"digest": "x"}):
            with self.subTest(diff=diff), self.assertRaises(ValueError):
                check_avb(a, {**b, **diff}, {"boot", "vbmeta"})

    def test_tool_inventory(self):
        lock = settings()
        names = {tool_name(p) for p in lock["packages"]}
        self.assertEqual(len(names), 5)
        self.assertEqual(len(set(lock["unused_modules"])), 18)
        with self.assertRaises(ValueError):
            tool_name({**lock["packages"][0], "version": "../unstable"})


class TrialTests(unittest.TestCase):
    def test_personal_inputs_refused_on_actions(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), self.assertRaises(ValueError):
            local_only()

    def test_local_execution_refused(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ValueError):
            hosted()

    def test_no_credentials_in_trial(self):
        with patch("ota_trial.runner_root"), patch.dict(os.environ, {
            "GITHUB_WORKFLOW": "OTA compatibility", "GH_TOKEN": "fixture", "CHECK_ID": "1",
        }), self.assertRaises(ValueError):
            hosted()

    def test_old_or_unrelated_preflight(self):
        info = {
            "workflow_id": 42, "path": ".github/workflows/ota.yml", "event": "workflow_dispatch",
            "head_branch": "main", "head_sha": "current", "status": "completed",
            "conclusion": "success", "head_repository": {"full_name": CI_REPO},
            "repository": {"full_name": CI_REPO},
        }
        check_inspection(info, 42, "current")
        for bad in ({"head_sha": "previous"}, {"workflow_id": 43}, {"conclusion": "failure"},
                    {"head_repository": {"full_name": "other/repo"}}, {"event": "push"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check_inspection({**info, **bad}, 42, "current")
