# ==========================================
# Automated Detection & QA Test Suite
# Project: Python Antivirus Guard (v2.0 Engine)
# ==========================================
import json
import os
import random
import tempfile
import unittest

from engine_v2 import (
    EnterpriseScannerEngine,
    MANIFEST_FILE,
    QUARANTINE_DIR,
    xor_bytes,
)


class TestEnterpriseScannerEngine(unittest.TestCase):
    def setUp(self):
        self.engine = EnterpriseScannerEngine()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.created_vault_files = []

    def tearDown(self):
        # Clean up any test vault entries created during unit tests
        if self.created_vault_files and os.path.exists(MANIFEST_FILE):
            with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
                manifest = json.load(f)
            for v_name in self.created_vault_files:
                manifest.pop(v_name, None)
                v_path = os.path.join(QUARANTINE_DIR, v_name)
                if os.path.exists(v_path):
                    os.remove(v_path)
            with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=4)
        self.temp_dir.cleanup()

    def _create_sample(self, filename: str, content: bytes) -> str:
        path = os.path.join(self.temp_dir.name, filename)
        with open(path, "wb") as f:
            f.write(content)
        return path

    def _track_vault_from_alert(self, alert_msg: str):
        if alert_msg and "-> " in alert_msg:
            vault_name = alert_msg.split("-> ")[-1].strip()
            self.created_vault_files.append(vault_name)
            return vault_name
        return None

    def test_01_clean_file_passes(self):
        sample = self._create_sample(
            "quarterly_report.txt",
            b"Q4 Security Operations Summary: All endpoints nominal.",
        )
        result = self.engine.scan_single_file(sample)
        self.assertIsNone(result)
        self.assertTrue(os.path.exists(sample))

    def test_02_double_extension_masquerade_blocked(self):
        sample = self._create_sample("urgent_invoice.pdf.exe", b"MZ_FAKE_HEADER")
        result = self.engine.scan_single_file(sample)
        self.assertIsNotNone(result)
        self.assertIn("ALERT - MASQUERADE", result)
        self._track_vault_from_alert(result)
        self.assertFalse(os.path.exists(sample))

    def test_03_eicar_signature_blocked(self):
        eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        sample = self._create_sample("eicar_sample.com", eicar)
        result = self.engine.scan_single_file(sample)
        self.assertIsNotNone(result)
        self._track_vault_from_alert(result)
        self.assertFalse(os.path.exists(sample))

    def test_04_heuristic_powershell_and_ransomware_blocked(self):
        ps_sample = self._create_sample(
            "stage1.ps1", b"powershell.exe -nop -w hidden -enc SQBFAFgA"
        )
        res1 = self.engine.scan_single_file(ps_sample)
        self.assertIsNotNone(res1)
        self._track_vault_from_alert(res1)

        shadow_sample = self._create_sample(
            "wipe.bat", b"@echo off\nvssadmin delete shadows /all /quiet"
        )
        res2 = self.engine.scan_single_file(shadow_sample)
        self.assertIsNotNone(res2)
        self._track_vault_from_alert(res2)

    def test_05_high_entropy_packed_payload_blocked(self):
        # Generate 64 KB of pseudo-random high-entropy bytes (~7.99/8.0)
        rng = random.Random(42)
        packed_bytes = bytes(rng.getrandbits(8) for _ in range(65536))
        sample = self._create_sample("unknown_dropper.exe", packed_bytes)
        result = self.engine.scan_single_file(sample)
        self.assertIsNotNone(result)
        self.assertIn("ALERT - ENTROPY", result)
        self._track_vault_from_alert(result)

    def test_06_xor_quarantine_neutralization_and_restore(self):
        original_payload = b"vssadmin delete shadows /all /quiet"
        sample = self._create_sample("lock_test.bat", original_payload)
        result = self.engine.scan_single_file(sample)
        vault_name = self._track_vault_from_alert(result)
        self.assertIsNotNone(vault_name)

        vault_path = os.path.join(QUARANTINE_DIR, vault_name)
        with open(vault_path, "rb") as f:
            stored_bytes = f.read()

        # Verify raw threat string is neutralized (not plaintext on disk)
        self.assertNotEqual(stored_bytes, original_payload)
        self.assertNotIn(b"vssadmin", stored_bytes)

        # Verify XOR decoding recovers exact original bytes
        self.assertEqual(xor_bytes(stored_bytes), original_payload)


if __name__ == "__main__":
    unittest.main(verbosity=2)
