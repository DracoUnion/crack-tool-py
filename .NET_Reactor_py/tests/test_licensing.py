"""Tests for the licensing module."""

import unittest
import sys
import os
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.licensing import (
    License,
    LicenseGenerator,
    LicenseStatus,
    LicenseError,
    get_hardware_id,
    check_confirmation_code,
)


class TestLicenseGenerateAndCheck(unittest.TestCase):
    def test_generate_check_roundtrip(self):
        gen = LicenseGenerator("myproject.nrcfg")
        gen.hardware_lock_enabled = True
        gen.hardware_id = "ABCD-1234-5678-9ABC-DEF0"
        gen.evaluation_lock_enabled = True
        gen.evaluation_time = 30
        gen.expiration_date = "2030-01-01"
        gen.expiration_date_lock_enable = True
        gen.additional_info["Name"] = "John Doe"
        gen.additional_info["Company"] = "Acme"

        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out.license")
            gen.create_license_file(out)
            self.assertTrue(os.path.exists(out))

            st = LicenseStatus.from_file(out, "myproject.nrcfg")
            self.assertTrue(st.Licensed)
            self.assertEqual(st.HardwareID, "ABCD-1234-5678-9ABC-DEF0")
            self.assertEqual(st.Evaluation_Time, 30)
            self.assertEqual(st.Expiration_Date, "2030-01-01")
            self.assertEqual(st.KeyValueList["Name"], "John Doe")
            self.assertTrue(st.check_hardware("ABCD-1234-5678-9ABC-DEF0"))
            self.assertFalse(st.check_hardware("wrong"))

    def test_hardware_id_deterministic(self):
        h1 = get_hardware_id()
        h2 = get_hardware_id()
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1.split("-")), 5)

    def test_confirmation_code(self):
        code = check_confirmation_code("HWID", "HWID", "proj")
        # just check it returns a bool
        self.assertIsInstance(code, bool)

    def test_corrupt_license_rejected(self):
        gen = LicenseGenerator("")
        lic = gen.build_license()
        blob = gen.serialize(lic)
        # flip a byte in the MAC region
        blob = bytearray(blob)
        blob[-1] ^= 0xFF
        # Loading with a mismatched key should raise
        with self.assertRaises(LicenseError):
            LicenseStatus.from_bytes(bytes(blob))

    def test_license_summary(self):
        gen = LicenseGenerator("p")
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "l.license")
            gen.create_license_file(out)
            st = LicenseStatus.from_file(out, "p")
            text = st.summary()
            self.assertIn("Licensed", text)
            self.assertIn("Hardware lock", text)


if __name__ == "__main__":
    unittest.main()
