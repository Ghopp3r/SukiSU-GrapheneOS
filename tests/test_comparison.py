# SPDX-License-Identifier: GPL-2.0-only

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from compare import check_kernel, signed_content
from kernel import SIGNATURE_END


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        note = struct.pack("<III", 4, 20, 3) + b"GNU\0"
        self.cert = b"\x30\x82\x01\x00" + b"c" * 256
        vdso = b"\x7fELF" + note + b"v" * 20
        self.original = vdso.ljust(4096, b"\x00") * 2 + note + b"a" * 20 + b"gap" + self.cert

    def test_build_id(self):
        new = self.original.replace(b"a" * 20, b"d" * 20)
        result = check_kernel(self.original, new, self.cert)
        self.assertTrue(result["gnu_build_id_changed"])
        self.assertFalse(result["module_certificate_changed"])

    def test_changed_certificate(self):
        cert = self.cert[:4] + b"b" * 256
        result = check_kernel(self.original, self.original.replace(self.cert, cert), cert)
        self.assertTrue(result["module_certificate_changed"])

    def test_changed_code_or_embedded_note(self):
        for where in (24, 2047, 4122, 8192):
            bad = bytearray(self.original)
            bad[where] ^= 1
            with self.subTest(offset=where), self.assertRaises(ValueError):
                check_kernel(self.original, bytes(bad), self.cert)

    def test_nested_signatures(self):
        trailer = b"ABCD" + struct.pack(">5B3xI", 0, 0, 2, 0, 0, 4) + SIGNATURE_END
        self.assertEqual(signed_content(b"example" + trailer * 3), b"example")
        with self.assertRaises(ValueError):
            signed_content(b"example")
