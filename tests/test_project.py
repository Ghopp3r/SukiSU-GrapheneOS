# SPDX-License-Identifier: GPL-2.0-only

import copy
import os
import struct
import sys
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from audit import policy
from ci import check_run
from common import CI_REPO, TRUST, profile, runner_root, validate
from kernel import SIGNATURE_END, check_settings, inspect_config, split_module
from package import expected_counts, same_set
from reference import verify_platform
from sources import read_projects, safe_path


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.p = profile()

    def test_pins(self):
        self.assertEqual(len(expected_counts(self.p)), 2)
        for key in ("pixel_commit", "common_commit", "prebuilt_commit", "manifest_sha256"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate({**self.p, key: "main"})

    def test_wrong_device(self):
        for key, value in (("device", "yogi"), ("target", "muzel"),
                           ("common_commit", "f" * 40), ("os_release", "latest")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate({**self.p, key: value})

    def test_extra_field(self):
        with self.assertRaises(ValueError):
            validate({**self.p, "upstream_override": True})

    def test_trust_link(self):
        tag = self.p["prebuilt_commit"]
        xml = ('<manifest><project name="device_google_spacecraft-kernels_6.18" '
               f'path="device/google/spacecraft-kernels/6.18" revision="{tag}"/></manifest>')
        verify_platform(xml, tag)
        with self.assertRaises(ValueError):
            verify_platform(xml, "0" * 40)

    def test_paths(self):
        for name in ("/tmp", "a/../b", ".git", "a//b", "c:\\x", "", "-C", "foo/.git"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                safe_path(name)
        self.assertEqual(safe_path("kernel_common-6.18"), "kernel_common-6.18")

    def test_manifest(self):
        for name in ("unexpected", "https://example.net"):
            xml = f'<manifest><remote name="aosp" fetch="{name}"/></manifest>'
            with self.subTest(name=name), self.assertRaises(ValueError):
                read_projects(xml, self.p)


class KernelTests(unittest.TestCase):
    def setUp(self):
        self.cfg = "".join(f"CONFIG_{x}=y\n" for x in TRUST["required_settings"])

    def test_ikconfig(self):
        release = profile()["linux_release"]
        image = b"Linux version " + release.encode() + b" sample\0IKCFG_ST"
        image += zlib.compress(self.cfg.encode(), wbits=31)
        self.assertEqual(inspect_config(image), (release, self.cfg))

    def test_required_flags(self):
        for name in ("MODULE_SIG_FORCE", "RANDSTRUCT_FULL", "CFI", "ARM64_MTE"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_settings(self.cfg.replace(f"CONFIG_{name}=y", ""))

    def test_extra_code(self):
        for name in ("KSU", "KPM", "SUSFS", "KSU_SUSFS"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_settings(self.cfg + f"CONFIG_{name}=m\n")

    def test_signature_boundary(self):
        desc = struct.pack(">5B3xI", 0, 0, 2, 0, 0, 4)
        blob = b"payload" + b"ABCD" + desc + SIGNATURE_END
        self.assertEqual(split_module(blob), (b"payload", b"ABCD"))
        for bad in (blob[:-1], SIGNATURE_END, blob[-(len(SIGNATURE_END) + 15):]):
            with self.assertRaises(ValueError):
                split_module(bad)

    def test_inventory(self):
        same_set({"a.ko"}, {"a.ko"})
        with self.assertRaises(ValueError):
            same_set({"a.ko"}, {"b.ko"})


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.rev = "e" * 40
        self.record = {
            "name": "Preflight", "path": ".github/workflows/preflight.yml",
            "status": "completed", "conclusion": "success", "head_sha": self.rev,
            "event": "workflow_dispatch", "head_branch": "main",
            "repository": {"full_name": CI_REPO}, "head_repository": {"full_name": CI_REPO},
        }

    def test_receipt(self):
        check_run(self.record, self.rev)
        for key, value in (("head_sha", "b" * 40), ("status", "running"),
                           ("event", "pull_request"), ("path", "other.yml"),
                           ("conclusion", "failure"), ("head_branch", "feature")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_run({**self.record, key: value}, self.rev)

    def test_other_repo(self):
        record = copy.deepcopy(self.record)
        record["head_repository"]["full_name"] = "other/repo"
        with self.assertRaises(ValueError):
            check_run(record, self.rev)

    def test_no_local_runner(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ValueError):
            runner_root()

    def test_reject_binary_and_unknown_paths(self):
        for path, data in [("README.md", b"\x00\n"), ("work/file.img", b"no\n"),
                           ("keys/ota.key", b"key\n"), ("docs/bad.md", b"bad\r\n")]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                policy(path, data)

    def test_reject_floating_action(self):
        with self.assertRaises(ValueError):
            policy(".github/workflows/x.yml", b"on: workflow_dispatch\n- uses: actions/x@v1\n")
