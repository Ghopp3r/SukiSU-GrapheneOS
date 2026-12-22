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

from diagnose_nova import labels, latest, report, timeline, verify_markers
from sukisu_ci import receipt
from sukisu_source import patched_files


def sample(index, version=1):
    values = [key + ("=1/1" if key == "START" else "=0/0") for key in labels(version)]
    prefix = f"<5>[  30.0] KernelSU: NOVA_DIAG{version} sample={index} "
    rows = [prefix + f"group={i // 6} seq=1 " + " ".join(values[i:i + 6])
            for i in range(0, len(values), 6)]
    return rows + [prefix + "end=1"]


class DiagnosticTests(unittest.TestCase):
    def test_no_cross_profile_receipt(self):
        with patch.dict(os.environ, GITHUB_SHA="a" * 40, NOVA_VARIANT="original"):
            original = receipt()
            os.environ["NOVA_VARIANT"] = "diagnostic"
            first = receipt()
            self.assertNotEqual(first, original)
            os.environ["NOVA_VARIANT"] = "argv"
            self.assertNotEqual(first, receipt())
            self.assertTrue(receipt()["argv_patch_sha256"])
            os.environ["NOVA_VARIANT"] = "unknown"
            with self.assertRaises(ValueError):
                receipt()

    def test_separate_reader_format(self):
        rows = sample(1, version=2)
        self.assertEqual(latest(rows)["format"], 2)
        self.assertEqual(latest(rows)["counts"]["APP_MATCH_PAGED"], 0)
        with self.assertRaises(ValueError):
            latest(sample(2) + rows)
        with self.assertRaises(ValueError):
            latest(rows[:-3] + rows[-1:])
        with self.assertRaises(ValueError):
            verify_markers(b"NOVA_DIAG1 sample=1", "argv")
        with self.assertRaises(ValueError):
            verify_markers(b"NOVA_DIAG2 sample=1", "diagnostic")
        with self.assertRaises(ValueError):
            verify_markers(b"NOVA_DIAG2 sample=1", "argv")

    def test_only_reader_and_counters_changed(self):
        base = patched_files("diagnostic")
        result = patched_files("argv")
        self.assertEqual(base.keys(), result.keys())
        self.assertEqual({p for p in base if base[p] != result[p]},
                         {"kernel/core/init.c", "kernel/include/nova_diag.h",
                          "kernel/runtime/ksud_integration.c"})

    def test_no_partial_or_torn_report(self):
        one, two = sample(1), sample(2)
        for broken in (two[:-1], two[1:], two + two[:1], two[:-1] + ["NOVA_DIAG1 sample=2 end=2"],
                       [row.replace("START=1/1", "START=0/0") for row in two]):
            self.assertEqual(latest(one + broken)["sample"], 1)
            with self.assertRaises(ValueError):
                latest(broken)

    def test_history_in_sample_order(self):
        for version in (1, 2):
            one = sample(1, version)
            partial = sample(2, version)[:-1]
            three = [line.replace("seq=1", "seq=2").replace("end=1", "end=2")
                     .replace("INFO_SENT=0/0", "INFO_SENT=1/2") for line in sample(3, version)]
            four = [line.replace("sample=3 ", "sample=4 ") for line in three]
            rows = four + three + partial + one
            result = timeline(iter(rows))
            self.assertEqual([s["sample"] for s in result], [1, 3, 4])
            self.assertEqual([s["counts"]["INFO_SENT"] for s in result], [0, 1, 1])
            self.assertEqual(result[-1], latest(rows))
            with self.assertRaises(ValueError):
                timeline(one + partial)
            with self.assertRaises(ValueError):
                timeline(one + three + three)

    def test_history_rejects_mixed_formats_and_counter_resets(self):
        two = [line.replace("seq=1", "seq=2").replace("end=1", "end=2")
               .replace("INFO_SENT=0/0", "INFO_SENT=1/2") for line in sample(2)]
        for rows in (sample(1) + sample(2, 2), two + sample(3),
                     sample(1) + [row.replace("INFO_SENT=1/2", "INFO_SENT=1/1") for row in two],
                     sample(1) + [row.replace("START=1/1", "START=1/2") for row in two]):
            with self.assertRaises(ValueError):
                timeline(rows)

    def test_ignore_non_kernel_content(self):
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as archive:
            text = ["private", *sample(3), "------ KERNEL LOG (dmesg) ------", *sample(1),
                    "private inside", *sample(2), "------ SYSTEM LOG ------", *sample(4)]
            archive.writestr("bugreport-fixture.txt", "\n".join(text))
        result = report(blob)
        history = report(blob, history=True)
        self.assertEqual(result["sample"], 2)
        self.assertEqual([s["sample"] for s in history], [1, 2])
        self.assertEqual(result, history[-1])
        self.assertNotIn("private", json.dumps(history))
