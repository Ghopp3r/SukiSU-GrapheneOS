# SPDX-License-Identifier: GPL-2.0-only
"""Test diagnostic isolation and handling of partial or concurrently updated reports."""

import io
import json
import os
import sys
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from diagnose_nova import labels, latest, report
from sukisu_ci import receipt


def sample(index):
    values = [key + ("=1/1" if key == "START" else "=0/0") for key in labels()]
    prefix = f"<5>[  30.0] KernelSU: NOVA_DIAG1 sample={index} "
    rows = [prefix + f"group={i // 6} seq=1 " + " ".join(values[i:i + 6])
            for i in range(0, len(values), 6)]
    return rows + [prefix + "end=1"]


class DiagnosticTests(unittest.TestCase):
    def test_no_cross_profile_receipt(self):
        with patch.dict(os.environ, GITHUB_SHA="a" * 40, NOVA_VARIANT="original"):
            original = receipt()
            os.environ["NOVA_VARIANT"] = "diagnostic"
            self.assertNotEqual(receipt(), original)
            os.environ["NOVA_VARIANT"] = "unknown"
            with self.assertRaises(ValueError):
                receipt()

    def test_no_partial_or_torn_report(self):
        one, two = sample(1), sample(2)
        for broken in (two[:-1], two[1:], two + two[:1], two[:-1] + ["NOVA_DIAG1 sample=2 end=2"],
                       [row.replace("START=1/1", "START=0/0") for row in two]):
            self.assertEqual(latest(one + broken)["sample"], 1)
            with self.assertRaises(ValueError):
                latest(broken)

    def test_ignore_non_kernel_content(self):
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as archive:
            text = ["private", *sample(3), "------ KERNEL LOG (dmesg) ------", *sample(1),
                    "------ SYSTEM LOG ------", *sample(4)]
            archive.writestr("bugreport-fixture.txt", "\n".join(text))
        result = report(blob)
        self.assertEqual(result["sample"], 1)
        self.assertNotIn("private", json.dumps(result))
