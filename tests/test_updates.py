# SPDX-License-Identifier: GPL-2.0-only
"""Enforce unchanged trust roots, rollback floors and conservative kernel reuse."""

import hashlib
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from adopt_update import NAMES, apply_proposal, read_proposal
from common import ROOT, profile, same_kernel_inputs, sha
from ota_inputs import settings
from ota_layout import require_release
from review_sukisu import compatible_kernel
from sukisu_source import pins
from updates import forward


def encoded(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def proposal(kernel, ota, nova, extra=False, override=None):
    data = {"kodiak.json": encoded(kernel), "ota.json": encoded(ota), "sukisu.json": encoded(nova)}
    report = {
        "commit": "a" * 40, "run_id": "123", "release": ota["release"],
        "security_patch": ota["security_patch"],
        "before": {n: sha(ROOT / "config" / n) for n in NAMES},
        "after": {n: hashlib.sha256(data[n]).hexdigest() for n in NAMES},
        **(override or {}),
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, body in data.items():
            archive.writestr(name, body)
        archive.writestr("update-review.json", encoded(report))
        if extra:
            archive.writestr("extra", b"unexpected")
    return out.getvalue()


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.kernel = profile()
        self.ota = settings()
        self.release = str(int(self.ota["release"]) + 1)
        self.new = {**self.ota, "release": self.release, "timestamp": self.ota["timestamp"] + 1}
        self.next = {**self.kernel, "os_release": self.release, "platform_commit": "a" * 40}

    def test_patch_and_rollback_cannot_decrease(self):
        forward(self.ota, self.ota)
        forward(self.ota, self.new)
        for change in ({"rollback_index": self.ota["rollback_index"] - 1},
                       {"timestamp": self.ota["timestamp"] - 1}, {"security_patch": "2000-01-01"},
                       {"device": "another"}, {"partition_count": 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                forward(self.ota, {**self.new, **change})
        with self.assertRaises(ValueError):
            forward(self.ota, {**self.ota, "ota_sha256": "0" * 64})

    def test_signed_metadata_matches_every_pin(self):
        identity = {"timestamp": self.ota["timestamp"], "patch": self.ota["security_patch"],
                    "device": self.ota["device"], "release": self.ota["release"]}
        package = SimpleNamespace(identity=identity, targets=range(self.ota["partition_count"]))
        meta = {"location": 0, "rollback": self.ota["rollback_index"]}
        require_release(self.ota, package, meta)
        for change in ({"location": 1}, {"rollback": 0}):
            with self.assertRaises(ValueError):
                require_release(self.ota, package, {**meta, **change})
        for key in identity:
            with self.subTest(key=key), self.assertRaises(ValueError):
                other = SimpleNamespace(identity={**identity, key: "wrong"},
                                        targets=package.targets)
                require_release(self.ota, other, meta)

    def test_reuse_only_identical_kernel_inputs(self):
        self.assertTrue(same_kernel_inputs(self.kernel, self.next))
        raw = encoded(self.kernel)
        self.assertEqual(compatible_kernel(raw, self.next, "release", True), self.kernel)
        for name in ("diagnostic", "original", "argv"):
            with self.assertRaises(ValueError):
                compatible_kernel(raw, self.next, name, True)
        with self.assertRaises(ValueError):
            compatible_kernel(raw, self.next, "release", False)
        with self.assertRaises(ValueError):
            compatible_kernel(encoded(self.next), self.kernel, "release", True)
        for key in ("pixel_commit", "prebuilt_commit", "image_sha256", "manifest_sha256"):
            changed = {**self.next, key: "f" * len(self.next[key])}
            self.assertFalse(same_kernel_inputs(self.kernel, changed))
            with self.subTest(key=key), self.assertRaises(ValueError):
                compatible_kernel(raw, changed, "release", True)

    def test_no_change_round_trip(self):
        raw = proposal(self.kernel, self.ota, pins())
        verified = read_proposal(raw, "123", "a" * 40)
        self.assertEqual(verified, {n: (ROOT / "config" / n).read_bytes() for n in NAMES})

    def test_review_is_bound_to_commit_and_locked_trust(self):
        raw = proposal(self.next, self.new, pins())
        self.assertIn("ota.json", read_proposal(raw, "123", "a" * 40))
        for bad in (proposal(self.next, self.new, pins(), extra=True),
                    proposal(self.next, self.new, pins(), override={"commit": "f" * 40}),
                    proposal(self.next, self.new, {**pins(), "commit": "b" * 40}),
                    proposal(self.next, {**self.new, "upstream_avb_sha256": "0" * 64}, pins()),
                    proposal(self.next, {**self.new, "unsigned": True}, pins()),
                    proposal(self.kernel, self.new, pins())):
            with self.assertRaises(ValueError):
                read_proposal(bad, "123", "a" * 40)

    def test_local_replacement_rolls_back_on_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "config"
            directory.mkdir()
            old = {name: b"old" for name in NAMES}
            for name, data in old.items():
                (directory / name).write_bytes(data)
            changed = {name: b"updated" for name in NAMES}
            with (
                patch("adopt_update.ROOT", Path(tmp)),
                patch("adopt_update.settings", side_effect=ValueError),
                self.assertRaises(ValueError),
            ):
                apply_proposal(changed, old)
            self.assertEqual({name: (directory / name).read_bytes() for name in NAMES}, old)
