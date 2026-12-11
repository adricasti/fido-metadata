import importlib.util
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "aaguid-certificate-info.py"
SPEC = importlib.util.spec_from_file_location("aaguid_certificate_info", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AaguidCertificateInfoTests(unittest.TestCase):
    def test_normalizes_hyphenated_and_unhyphenated_identifiers(self):
        hyphenated = "2a55aee6-27cb-42c0-bc6e-04efe999e88a"
        plain = "2a55aee627cb42c0bc6e04efe999e88a"
        self.assertEqual(MODULE.normalize_identifier(hyphenated), plain)
        self.assertEqual(MODULE.normalize_identifier(plain), plain)

    def test_finds_by_aaguid_with_either_format(self):
        metadata = {
            "entries": [
                {
                    "aaguid": "2a55aee6-27cb-42c0-bc6e-04efe999e88a",
                    "metadataStatement": {},
                }
            ]
        }
        entry = MODULE.find_entry(metadata, "2a55aee627cb42c0bc6e04efe999e88a")
        self.assertIs(entry, metadata["entries"][0])

    def test_finds_by_attestation_certificate_key_identifier(self):
        metadata = {
            "entries": [
                {
                    "attestationCertificateKeyIdentifiers": [
                        "b6edf0243b62b22680b1ab6e1b485b302a5ca3cb"
                    ],
                    "metadataStatement": {},
                }
            ]
        }
        entry = MODULE.find_entry(
            metadata, "b6edf024-3b62-b226-80b1-ab6e1b485b302a5ca3cb"
        )
        self.assertIs(entry, metadata["entries"][0])

    def test_authenticator_name_prefers_english_friendly_name(self):
        entry = {
            "metadataStatement": {
                "friendlyNames": {"en-US": "Example Authenticator"},
                "description": "Fallback",
            }
        }
        self.assertEqual(MODULE.authenticator_name(entry), "Example Authenticator")


if __name__ == "__main__":
    unittest.main()
