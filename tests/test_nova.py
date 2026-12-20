# SPDX-License-Identifier: GPL-2.0-only

import hashlib
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from nova import SKIP, inspect_one, kconfig_value


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "Kconfig": b"config KSU\n\tdefault y\nconfig KPM\n\tdefault n\nendmenu\n",
            "Kbuild": b"example\n",
        }
        self.pin = {
            "label": "fixture",
            "commit": "b" * 40,
            "files": {p: hashlib.sha256(d).hexdigest() for p, d in self.data.items()},
        }

    def test_optional_switch(self):
        report = inspect_one(self.pin, lambda _, name: self.data[name])
        self.assertEqual(report["kpm_default"], "off")
        self.assertEqual(report["susfs_default"], SKIP)
        self.assertTrue(report["requires_review"])

    def test_no_default(self):
        self.assertEqual(kconfig_value("config KSU\n\tbool\n", "KSU"), "review")

    def test_moving_reference_not_fetched(self):
        source = Mock()
        with self.assertRaises(ValueError):
            inspect_one({**self.pin, "commit": "main"}, source)
        source.assert_not_called()

    def test_different_file_not_fetched(self):
        source = Mock()
        with self.assertRaises(ValueError):
            inspect_one({**self.pin, "files": {"setup.sh": "a" * 64}}, source)
        source.assert_not_called()

    def test_corrupt_text_rejected(self):
        with self.assertRaises(ValueError):
            inspect_one(self.pin, lambda *_: b"something else")
