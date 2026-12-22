# SPDX-License-Identifier: GPL-2.0-only
"""Keep Nova archive identity and OTA inspection boundaries explicit."""

import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from common import CI_REPO, sha
from ota_check import check_inspection
from review_sukisu import content, verify_original
from sukisu_ota import download


class NovaOtaTests(unittest.TestCase):
    def test_cannot_select_clean_or_incomplete_build(self):
        record = {
            "path": ".github/workflows/sukisu.yml", "status": "completed",
            "conclusion": "success", "head_branch": "main", "event": "workflow_dispatch",
            "repository": {"full_name": CI_REPO}, "head_repository": {"full_name": CI_REPO},
        }
        for wrong in ({"path": ".github/workflows/baseline.yml"}, {"status": "in_progress"},
                      {"conclusion": "failure"}, {"head_repository": {"full_name": "a/b"}}):
            with (
                self.subTest(wrong=wrong),
                patch("sukisu_ota.compare.api", return_value={**record, **wrong}),
                self.assertRaises(ValueError),
            ):
                download(Path("unused"), "123")

    def test_inspection_does_not_cross_workflows(self):
        record = {
            "path": ".github/workflows/ota.yml", "workflow_id": 12,
            "head_sha": "current", "status": "completed", "conclusion": "success",
            "head_branch": "main", "event": "workflow_dispatch",
            "repository": {"full_name": CI_REPO}, "head_repository": {"full_name": CI_REPO},
        }
        with self.assertRaises(ValueError):
            check_inspection(record, 12, "current", ".github/workflows/sukisu_ota.yml")

    def test_unexpected_archive_paths_and_links(self):
        for name, kind in (("../outside", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
                           ("source/kernel/extra", tarfile.SYMTYPE),
                           ("modules/driver.ko", tarfile.LNKTYPE)):
            with self.subTest(name=name), io.BytesIO() as stream:
                with tarfile.open(fileobj=stream, mode="w") as tar:
                    entry = tarfile.TarInfo(name)
                    entry.type = kind
                    entry.linkname = "unexpected"
                    tar.addfile(entry)
                stream.seek(0)
                with (
                    tarfile.open(fileobj=stream, mode="r") as reader,
                    patch("review_sukisu.tarfile.open", return_value=reader),
                    self.assertRaises(ValueError),
                ):
                    content(Path("unused"))

    def test_inventory_must_match_original_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "original.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("SukiSU-Nova-fixture/kernel/file.c", b"original")
            source = {"kernel/file.c": {"sha256": hashlib.sha256(b"original").hexdigest()}}
            pin = {"commit": "fixture", "source_sha256": sha(archive)}
            with patch("review_sukisu.pins", return_value=pin):
                files = {"source-integrity.json": json.dumps({"source": source}).encode()}
                self.assertEqual(verify_original(files, archive), 1)
                source["kernel/file.c"]["sha256"] = "0" * 64
                files["source-integrity.json"] = json.dumps({"source": source}).encode()
                with self.assertRaises(ValueError):
                    verify_original(files, archive)
