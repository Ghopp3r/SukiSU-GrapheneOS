# SPDX-License-Identifier: GPL-2.0-only

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from common import TRUST
from sukisu_source import integration_text, pins, unpack_source, verify_source
from sukisu_verify import check_config, compare_config, values


class IntegrationTests(unittest.TestCase):
    def test_no_extra_integration(self):
        with self.assertRaises(ValueError):
            integration_text("drivers/Makefile", "obj-y += kernelsu/\n", pins())
        with self.assertRaises(ValueError):
            integration_text("drivers/Kconfig", "\nendmenu\nendmenu", pins())

    def test_preserves_other_targets(self):
        start = 'common_kernel(\n    name = "kernel_aarch64",\n'
        rule = start + "    make_goals = _GKI_AARCH64_MAKE_GOALS,\n)\n"
        other = 'common_kernel(\n    name = "other",\n    unrelated = True,\n)\n'
        changed = integration_text("BUILD.bazel", rule + other, pins())
        self.assertTrue(changed.endswith(other))
        self.assertIn("KSU_VERSION_FULL=v3.0.0-1439545f@main", changed)
        self.assertIn('pre_defconfig_fragments = ["sukisu_defconfig"]', changed)

    def test_protection_stays_on(self):
        cfg = "".join(f"CONFIG_{n}=y\n" for n in TRUST["required_settings"])
        cfg += "CONFIG_KSU=y\nCONFIG_KSU_MANUAL_SU=y\n"
        check_config(cfg)
        for bad in (cfg.replace("CONFIG_MODULE_SIG_FORCE=y", ""),
                    cfg + "CONFIG_KPM=y\n", cfg + "CONFIG_KSU_SUSFS=y\n",
                    cfg + "CONFIG_KSU_DISABLE_MANAGER=y\n"):
            with self.assertRaises(ValueError):
                check_config(bad)

    def test_duplicate_options(self):
        with self.assertRaises(ValueError):
            values("CONFIG_KSU=y\n# CONFIG_KSU is not set\n")

    def test_no_unrequested_changes(self):
        original = "".join(f"CONFIG_{n}=y\n" for n in TRUST["required_settings"])
        configured = original + "CONFIG_KSU=y\nCONFIG_KSU_MANUAL_SU=y\n"
        self.assertEqual(compare_config(original, configured)["KSU"], "y")
        with self.assertRaises(ValueError):
            compare_config(original, configured + "CONFIG_DEBUG_KERNEL=y\n")

    def test_github_zip_without_posix_type(self):
        pin = pins()
        prefix = f"SukiSU-Nova-{pin['commit']}/"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "source.zip"
            with zipfile.ZipFile(archive, "w") as z:
                for i in range(188):
                    entry = zipfile.ZipInfo(prefix + f"kernel/file{i}.h")
                    entry.create_system = 0
                    entry.external_attr = 0
                    z.writestr(entry, b"original\n")
            output = root / "source"
            original = unpack_source(archive, output, pin)
            verify_source(output, original)
            self.assertTrue((output / "kernel/file0.h").stat().st_mode & 0o444)
