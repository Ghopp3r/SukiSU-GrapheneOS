# SPDX-License-Identifier: GPL-2.0-only
"""In-memory data fixtures only. No kernel source checkout or build."""

import hashlib
import io
import json
import sys
import tarfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from common import profile
from package import DEVICE_FILES, bundle_readme
from review import read_files
from sukisu_source import VARIANTS


def fixture(error=""):
    p = profile()
    p["module_counts"] = {"pixel": 1, "common": 1}
    files = {path: b"test" for path in [*DEVICE_FILES, "modules/a.ko", "modules/b.ko",
                                       "kernel.config", "LICENSE", "README.md",
                                       "module-signer.x509", "sources.xml"]}
    if error == "extra":
        files["extra.bin"] = b"unexpected"
    files["kodiak.json"] = json.dumps(p).encode()
    files["build.json"] = json.dumps({
        "os_release": p["os_release"], "linux_release": p["linux_release"],
        "module_signatures_verified": 2, "profile": "baseline", "flashable": False,
        "tested_on_device": False, "reference_image_sha256": p["image_sha256"],
        "module_certificate_sha256": hashlib.sha256(files["module-signer.x509"]).hexdigest(),
        "built_image_sha256": hashlib.sha256(files["Image.lz4"]).hexdigest(),
    }).encode()
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items()
    ).encode()
    if error == "corrupt":
        files["Image.lz4"] = b"changed"
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        for name, content in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            tar.addfile(entry, io.BytesIO(content))
        if error == "link":
            link = tarfile.TarInfo("alias")
            link.type = tarfile.SYMTYPE
            link.linkname = "Image.lz4"
            tar.addfile(link)
    stream.seek(0)
    return stream


class ReviewTests(unittest.TestCase):
    def test_bundle_instructions_cover_each_profile(self):
        root = Path(__file__).resolve().parents[1]
        commit = "a" * 40
        for name in ("baseline", *VARIANTS):
            with self.subTest(name=name):
                body = bundle_readme(name, profile(), commit)
                self.assertIn(name, body.splitlines()[0])
                self.assertIn(profile()["os_release"], body)
                self.assertIn("Do not flash", body)
                self.assertNotIn("](../", body)
                for doc in ("release.md", "updates.md"):
                    self.assertTrue((root / "docs" / doc).is_file())
                    self.assertIn(f"/blob/{commit}/docs/{doc}", body)
        with self.assertRaises(ValueError):
            bundle_readme("release", profile(), "main")

    def check_fixture(self, error):
        # Exercise the streaming reader on older Python versions without stdlib Zstandard.
        with (
            tarfile.open(fileobj=fixture(error), mode="r|") as archive,
            patch("review.tarfile.open", return_value=archive),
        ):
            return read_files(Path("fixture"))

    def test_valid(self):
        self.assertEqual(self.check_fixture("")["module_signatures_verified"], 2)

    def test_tampering(self):
        for error in ("corrupt", "extra", "link"):
            with self.subTest(error=error), self.assertRaises(ValueError):
                self.check_fixture(error)
