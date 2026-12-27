"""Unit tests for pure helper functions in scripts/verify-mail.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import struct
import unittest

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "verify-mail.py"
SPEC = importlib.util.spec_from_file_location("verify_mail", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
verify_mail = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_mail)

SYNTHETIC_ONION = ("a" * 56) + ".onion"


class VerifyMailHelpersTest(unittest.TestCase):
    def test_validate_onion_accepts_valid_v3(self) -> None:
        self.assertEqual(verify_mail.validate_onion(SYNTHETIC_ONION), SYNTHETIC_ONION)
        self.assertEqual(verify_mail.validate_onion(f"  {SYNTHETIC_ONION}\n"), SYNTHETIC_ONION)

    def test_validate_onion_rejects_invalid_values(self) -> None:
        for bad in (
            "",
            "example.onion",
            ("a" * 55) + ".onion",
            ("a" * 57) + ".onion",
            ("1" * 56) + ".onion",  # '1' is not valid RFC 4648 base32
            ("A" * 56) + ".onion",
            ("a" * 56) + ".com",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                verify_mail.validate_onion(bad)

    def test_validate_tag_and_build_subject(self) -> None:
        self.assertEqual(verify_mail.build_subject(), verify_mail.DEFAULT_SUBJECT_PREFIX)
        self.assertEqual(
            verify_mail.build_subject("smoke-2026"),
            f"{verify_mail.DEFAULT_SUBJECT_PREFIX} smoke-2026",
        )
        for bad_tag in ("", "has space", "bad;cmd", "utf8-á", "a/b", "smoke\n", "smoke\r\n"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_tag!r}"):
                verify_mail.validate_tag(bad_tag)

    def test_validate_account(self) -> None:
        for good in ("user-a", "alice.bob", "u_1", "a"):
            self.assertEqual(verify_mail.validate_account(good), good)
        for bad in ("", "../secret", "user\n", "user\r\n", "Upper", ".hidden", "a" * 33, "a/b", "user@host"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                verify_mail.validate_account(bad)

    def test_validate_onion_rejects_embedded_newline(self) -> None:
        with self.assertRaises(ValueError):
            verify_mail.validate_onion(f"{SYNTHETIC_ONION}\n{SYNTHETIC_ONION}")

    def test_build_socks5_connect_request(self) -> None:
        req = verify_mail.build_socks5_connect_request(SYNTHETIC_ONION, 587)
        host_bytes = SYNTHETIC_ONION.encode("ascii")
        expected = bytes.fromhex("05010003") + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", 587)
        self.assertEqual(req, expected)

    def test_build_socks5_connect_request_rejects_bad_inputs(self) -> None:
        with self.assertRaises(ValueError):
            verify_mail.build_socks5_connect_request(SYNTHETIC_ONION, 0)
        with self.assertRaises(ValueError):
            verify_mail.build_socks5_connect_request(SYNTHETIC_ONION, 65536)
        with self.assertRaises(ValueError):
            verify_mail.build_socks5_connect_request("", 143)
        with self.assertRaises(ValueError):
            verify_mail.build_socks5_connect_request("a" * 256, 143)


if __name__ == "__main__":
    unittest.main()
