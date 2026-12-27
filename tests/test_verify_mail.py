"""Unit tests for pure helper functions in scripts/verify-mail.py."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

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
        self.assertEqual(verify_mail.validate_tag("a" * 40), "a" * 40)
        for bad_tag in ("", "a" * 41, "has space", "bad;cmd", "utf8-á", "a/b", "smoke\n", "smoke\r\n"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_tag!r}"):
                verify_mail.validate_tag(bad_tag)

    def test_validate_account(self) -> None:
        for good in ("user-a", "alice.bob", "u_1", "a"):
            self.assertEqual(verify_mail.validate_account(good), good)
        for bad in (
            "",
            "../secret",
            "user\n",
            "user\r\n",
            "Upper",
            ".hidden",
            "a" * 33,
            "a/b",
            "user@host",
            "active-onion",
            "backup-passphrase",
        ):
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

    def test_extract_subject_header_unfolds_and_matches_exact(self) -> None:
        folded = b"Subject: Tormail SMTP/IMAP\r\n verification smoke-1\r\n\r\n"
        self.assertEqual(
            verify_mail.extract_subject_header(folded),
            "Tormail SMTP/IMAP verification smoke-1",
        )
        self.assertIsNone(verify_mail.extract_subject_header(b"From: a@b.onion\r\n\r\n"))

    def test_extract_fetched_subject_guards_shape(self) -> None:
        valid = [(b"1 (BODY[HEADER.FIELDS (SUBJECT)] {42}", b"Subject: Hello World\r\n\r\n"), b")"]
        self.assertEqual(verify_mail.extract_fetched_subject(valid), "Hello World")
        for bad_shape in ([], [None], [(b"1",)], [(b"1", "not-bytes")], b"raw"):
            with self.assertRaises(AssertionError, msg=f"Should reject {bad_shape!r}"):
                verify_mail.extract_fetched_subject(bad_shape)

    def test_format_smtp_detail_preserves_after_first_colon(self) -> None:
        resp = b"5.7.1 <a@b.onion>: Client host rejected: Access denied"
        self.assertEqual(
            verify_mail.format_smtp_detail(resp),
            "Client host rejected: Access denied",
        )
        self.assertEqual(verify_mail.format_smtp_detail(b"Access denied"), "Access denied")

    def test_load_password_rejects_cr_multiline_and_whitespace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "pw"
            p.write_text("0123456789abcdef\n", encoding="utf-8")
            self.assertEqual(verify_mail.load_password(p), "0123456789abcdef")

            for bad_content in (
                "",
                "\n",
                "abc\r\n",
                "abc\ndef\n",
                "abc\n\n",
                "abc def\n",
                " abc\n",
                "abc\x00def\n",
                "abc\u2028def\n",
                "abc\u2029def\n",
                "abc\x85def\n",
                "abc\x0bdef\n",
                "abc\x0cdef\n",
                "abc\x01def\n",
                "abc\x07def\n",
                "abc\x08def\n",
                "abc\x1bdef\n",
                "abc\x1fdef\n",
                "abc\x7fdef\n",
                "pässwörd\n",
                "héllo\n",
            ):
                p.write_bytes(bad_content.encode("utf-8"))
                with self.assertRaises(ValueError, msg=f"Should reject {bad_content!r}"):
                    verify_mail.load_password(p)

            p.write_text("!~Az09-_.\n", encoding="utf-8")
            self.assertEqual(verify_mail.load_password(p), "!~Az09-_.")

    def test_load_password_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_pw = Path(tmp) / "real-pw"
            real_pw.write_text("0123456789abcdef\n", encoding="utf-8")
            link_pw = Path(tmp) / "link-pw"
            link_pw.symlink_to(real_pw)
            with self.assertRaises(ValueError, msg="Should reject symlink password file"):
                verify_mail.load_password(link_pw)

    def test_open_imap_calls_shutdown_when_logout_fails(self) -> None:
        args = verify_mail.parse_args(["read", "--mode", "direct"])
        fake_imap = mock.MagicMock()
        fake_imap.logout.side_effect = OSError("broken pipe")
        with mock.patch.object(verify_mail.imaplib, "IMAP4", return_value=fake_imap):
            with verify_mail.open_imap(args, SYNTHETIC_ONION) as client:
                self.assertIs(client, fake_imap)
        fake_imap.logout.assert_called_once()
        fake_imap.shutdown.assert_called_once()

    def test_parse_args_empty_env_vars_use_defaults(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "TORMAIL_TOR_DIR": "",
                "TORMAIL_SECRETS_DIR": "",
                "TORMAIL_ACCOUNT_A": "",
                "TORMAIL_ACCOUNT_B": "",
            },
            clear=False,
        ):
            args = verify_mail.parse_args(["read"])
        self.assertEqual(args.onion_file, "/var/lib/tor/tormail/hostname")
        self.assertEqual(args.secrets_dir, "/var/lib/tormail-secrets")
        self.assertEqual(args.account_a, "user-a")
        self.assertEqual(args.account_b, "user-b")

    def test_run_verification_rejects_identical_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            args = verify_mail.parse_args(
                [
                    "read",
                    "--onion-domain",
                    SYNTHETIC_ONION,
                    "--secrets-dir",
                    tmp,
                    "--account-a",
                    "same-user",
                    "--account-b",
                    "same-user",
                ]
            )
            with self.assertRaises(ValueError):
                verify_mail.run_verification(args)

    def test_run_verification_read_does_not_require_account_a_password(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "user-b").write_text("secret-b-value\n", encoding="utf-8")
            args = verify_mail.parse_args(
                [
                    "read",
                    "--onion-domain",
                    SYNTHETIC_ONION,
                    "--secrets-dir",
                    tmp,
                    "--account-a",
                    "user-a",
                    "--account-b",
                    "user-b",
                    "--tag",
                    "r3-read-test",
                ]
            )
            subject = verify_mail.build_subject("r3-read-test")
            fake_imap = mock.MagicMock()
            fake_imap.login.return_value = ("OK", [b"Logged in"])
            fake_imap.select.return_value = ("OK", [b"1"])
            fake_imap.search.return_value = ("OK", [b"1"])
            fake_imap.fetch.return_value = (
                "OK",
                [(b"1 (BODY[HEADER.FIELDS (SUBJECT)] {42}", f"Subject: {subject}\r\n\r\n".encode("ascii")), b")"],
            )
            fake_cm = mock.MagicMock()
            fake_cm.__enter__.return_value = fake_imap
            fake_cm.__exit__.return_value = False
            with mock.patch.object(verify_mail, "open_imap", return_value=fake_cm):
                verify_mail.run_verification(args)
            fake_imap.login.assert_called_once_with(f"user-b@{SYNTHETIC_ONION}", "secret-b-value")

    def test_shell_scripts_reject_invalid_paths_and_booleans(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        cases = [
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_VMAIL_DIR": "/"},
                "Invalid absolute path",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_VMAIL_DIR": "/var/vmail%u"},
                "Invalid absolute path",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_VMAIL_DIR": "/var/vmail#bad"},
                "Invalid absolute path",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_VMAIL_DIR": "/var/vmail with space"},
                "Invalid absolute path",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_SECRETS_DIR": "/var/lib/tor/secrets"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_TOR_DIR": "/var/lib"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_ENABLE_TOR": "yes"},
                "Invalid boolean",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_ENABLE_TOR": "true", "TORMAIL_ONION_DOMAIN": SYNTHETIC_ONION},
                "must not be set",
            ),
            (
                repo_root / "docker" / "healthcheck.sh",
                {"TORMAIL_ENABLE_TOR": "maybe"},
                "Invalid boolean",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_REQUIRE_BACKUP_MOUNT": "yes"},
                "Invalid boolean",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_DIR": "/var/vmail/nested", "TORMAIL_VMAIL_DIR": "/var/vmail"},
                "must not equal or be inside",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_DIR": "/var/lib", "TORMAIL_VMAIL_DIR": "/var/lib/vmail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_DIR": "/srv/tormail", "TORMAIL_VMAIL_DIR": "/srv/tormail/vmail"},
                "must not equal or be inside or contain",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_TOR_DIR": "/opt/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_VMAIL_DIR": "/var/spool/postfix"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_SECRETS_DIR": "/run/tor/sub"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/var/lib/tormail-secrets/active-onion"},
                "must not point to",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/var/vmail/backup-passphrase"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/backup/backup-passphrase"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/var/lib/tor/tormail/pass"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/etc/postfix/pass"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/etc/dovecot/pass"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/etc/tor/pass"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_SECRETS_DIR": "/var/vmail/secrets"},
                "must not equal or be inside or contain",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_SECRETS_DIR": "/backup/secrets"},
                "must not equal or be inside or contain",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_SECRETS_DIR": "/var/vmail/secrets"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/var/vmail/backups"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_TOR_DIR": "/var/lib/tor"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_TOR_DIR": "/run/tor"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_TOR_DIR": "/run/tor/sub"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_TOR_DIR": "/etc/tor"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_TOR_DIR": "/usr/local/tor"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/home"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/proc/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/sys/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/dev/shm/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/boot/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/sbin/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/lib/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/lib64/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_SECRETS_DIR": "/var/vmail/secrets"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_TOR_DIR": "/var/lib/tor"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_TOR_DIR": "/opt/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_VMAIL_DIR": "/var/spool/postfix"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_SECRETS_DIR": "/run/tor/secrets"},
                "Directory overlap rejected",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_ACCOUNT_A": "active-onion"},
                "Reserved account name rejected",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_ACCOUNT_B": "backup-passphrase"},
                "Reserved account name rejected",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_TOR_DIR": "/opt/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_VMAIL_DIR": "/var/spool/postfix"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_TOR_DIR": "/run/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_VMAIL_DIR": "/run/dovecot"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_BACKUP_DIR": "/var/lib/postfix"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "docker" / "entrypoint.sh",
                {"TORMAIL_SECRETS_DIR": "/var/lib/dovecot"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_TOR_DIR": "/run/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_VMAIL_DIR": "/run/dovecot"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_TOR_DIR": "/var/lib/postfix/sub"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_SECRETS_DIR": "/var/lib/dovecot/sub"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_TOR_DIR": "/run/tormail"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_VMAIL_DIR": "/run/dovecot"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_DIR": "/var/lib/postfix"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_SECRETS_DIR": "/var/lib/dovecot"},
                "Refusing unsafe system directory",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/var/lib/tor/pass"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/run/tor/pass"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/run/tormail/pass"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {"TORMAIL_BACKUP_PASSPHRASE_FILE": "/run/dovecot/pass"},
                "must not overlap",
            ),
            (
                repo_root / "scripts" / "backup-encrypted.sh",
                {
                    "TORMAIL_ACCOUNT_A": "custom-a",
                    "TORMAIL_BACKUP_PASSPHRASE_FILE": "/var/lib/tormail-secrets/custom-a",
                },
                "must not point to active account secret",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {
                    "TORMAIL_ACCOUNT_A": "custom-pass",
                    "TORMAIL_BACKUP_PASSPHRASE_FILE": "/var/lib/tormail-secrets/custom-pass",
                },
                "Account name collides with TORMAIL_BACKUP_PASSPHRASE_FILE",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_HOSTNAME": "-bad.internal"},
                "Invalid TORMAIL_HOSTNAME",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_HOSTNAME": "bad-.internal"},
                "Invalid TORMAIL_HOSTNAME",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_HOSTNAME": "a..b.internal"},
                "Invalid TORMAIL_HOSTNAME",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_HOSTNAME": ".leading.internal"},
                "Invalid TORMAIL_HOSTNAME",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_HOSTNAME": "trailing.internal."},
                "Invalid TORMAIL_HOSTNAME",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_HOSTNAME": ("a" * 64) + ".internal"},
                "Invalid TORMAIL_HOSTNAME",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_HOSTNAME": ".".join(["a" * 63] * 4) + ".x"},
                "Invalid TORMAIL_HOSTNAME",
            ),
            (
                repo_root / "scripts" / "configure-mail.sh",
                {"TORMAIL_HOSTNAME": "good.internal\nbad"},
                "Invalid TORMAIL_HOSTNAME",
            ),
        ]
        for script, env_override, expected_stderr in cases:
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                **env_override,
            }
            proc = subprocess.run(
                ["bash", str(script)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"{script.name} should fail for {env_override}")
            self.assertIn(
                expected_stderr,
                proc.stderr,
                f"{script.name} stderr mismatch for {env_override}: {proc.stderr!r}",
            )

    def test_backup_rejects_symlinked_dirs_and_parents(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        script = repo_root / "scripts" / "backup-encrypted.sh"
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link"
            link_dir.symlink_to(real_dir)
            for var_name in ("TORMAIL_TOR_DIR", "TORMAIL_VMAIL_DIR", "TORMAIL_SECRETS_DIR", "TORMAIL_BACKUP_DIR"):
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "TORMAIL_BACKUP_DIR": f"{tmp}/backup",
                    "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                    "TORMAIL_TOR_DIR": f"{tmp}/tor",
                    "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                    var_name: str(link_dir),
                }
                proc = subprocess.run(
                    ["bash", str(script)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{var_name} symlink should fail")
                self.assertIn("must not be a symlink", proc.stderr)
            for var_name in ("TORMAIL_TOR_DIR", "TORMAIL_VMAIL_DIR", "TORMAIL_SECRETS_DIR", "TORMAIL_BACKUP_DIR"):
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "TORMAIL_BACKUP_DIR": f"{tmp}/backup",
                    "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                    "TORMAIL_TOR_DIR": f"{tmp}/tor",
                    "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                    var_name: str(link_dir / "nested"),
                }
                proc = subprocess.run(
                    ["bash", str(script)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{var_name} symlink parent should fail")
                self.assertIn("must not be a symlink or traverse symlinked parents", proc.stderr)

    def test_verify_restore_rejects_active_onion_as_passphrase_file(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        script = repo_root / "scripts" / "verify-restore.sh"
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                "TORMAIL_BACKUP_PASSPHRASE_FILE": f"{tmp}/secrets/active-onion",
            }
            proc = subprocess.run(
                ["bash", str(script), str(archive)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("must not point to", proc.stderr)

    def test_verify_restore_rejects_forbidden_passphrase_and_symlinks(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        script = repo_root / "scripts" / "verify-restore.sh"
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link"
            link_dir.symlink_to(real_dir)
            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                "TORMAIL_TOR_DIR": f"{tmp}/tor",
                "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
            }
            forbidden_paths = (
                "/backup/pass",
                f"{tmp}/vmail/pass",
                f"{tmp}/tor/pass",
                "/var/lib/tor/pass",
                "/run/tor/pass",
                "/run/tormail/pass",
                "/run/dovecot/pass",
                "/etc/postfix/pass",
                "/etc/dovecot/pass",
                "/etc/tor/pass",
            )
            for pass_path in forbidden_paths:
                proc = subprocess.run(
                    ["bash", str(script), str(archive)],
                    env={**base_env, "TORMAIL_BACKUP_PASSPHRASE_FILE": pass_path},
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"Should reject {pass_path}")
                self.assertIn("must not overlap", proc.stderr)
            proc = subprocess.run(
                ["bash", str(script), str(archive)],
                env={
                    **base_env,
                    "TORMAIL_ACCOUNT_A": "alice",
                    "TORMAIL_BACKUP_PASSPHRASE_FILE": f"{tmp}/secrets/alice",
                },
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("must not point to active account secret", proc.stderr)
            for var_name in ("TORMAIL_TOR_DIR", "TORMAIL_VMAIL_DIR"):
                proc = subprocess.run(
                    ["bash", str(script), str(archive)],
                    env={**base_env, var_name: str(link_dir / "nested")},
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{var_name} symlink parent should fail")
                self.assertIn("must not be a symlink or traverse symlinked parents", proc.stderr)

    def test_entrypoint_read_numeric_pid_and_is_pid_alive(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        text = (repo_root / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        start = text.index("read_numeric_pid() {")
        end = text.index("\ntor_pid=", start)
        funcs = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "test.pid"
            for bad in ("0\n", "000\n", "-1\n", "abc\n", "12abc\n", ""):
                pid_file.write_text(bad, encoding="utf-8")
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{funcs}\nread_numeric_pid "$1"', "_", str(pid_file)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                )
                self.assertEqual(proc.stdout, "", f"Should reject PID {bad!r}")
            pid_file.write_text("42\n", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{funcs}\nread_numeric_pid "$1"', "_", str(pid_file)],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            self.assertEqual(proc.stdout, "42")
            for bad_pid in ("0", "999999999"):
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{funcs}\nis_pid_alive "$1"', "_", bad_pid],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"is_pid_alive should reject {bad_pid}")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{funcs}\nis_pid_alive "$$"'],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, "is_pid_alive should accept live shell PID")

    def test_configure_mail_validate_secret_file_rejects_oversized(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        text = (repo_root / "scripts" / "configure-mail.sh").read_text(encoding="utf-8")
        start = text.index("validate_secret_file() {")
        end = text.index("\nactive_tmp=", start)
        func = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            chown_log = Path(tmp) / "fchown.log"
            fake_python = bin_dir / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                f'export TEST_CHOWN_LOG="{chown_log}"\n'
                f'exec "{subprocess.sys.executable}" -c \'\n'
                "import os, sys\n"
                "real_fstat = os.fstat\n"
                "def fake_fstat(fd):\n"
                "    st = real_fstat(fd)\n"
                "    vals = list(st)\n"
                "    vals[4] = int(os.environ.get(\"TEST_UID\", \"0\"))\n"
                "    return os.stat_result(vals)\n"
                "os.fstat = fake_fstat\n"
                "def fake_fchown(fd, uid, gid):\n"
                "    with open(os.environ[\"TEST_CHOWN_LOG\"], \"a\", encoding=\"utf-8\") as log:\n"
                "        log.write(f\"{uid}:{gid}\\n\")\n"
                "os.fchown = fake_fchown\n"
                "code = sys.stdin.read()\n"
                "sys.argv = [\"-\", *sys.argv[1:]]\n"
                "exec(compile(code, \"<stdin>\", \"exec\"), {\"__name__\": \"__main__\"})\n"
                "' \"${@:2}\"\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}

            sec = Path(tmp) / "pw"
            for content, label in (
                (b"a" * 256, "256-byte secret without LF"),
                ((b"a" * 256) + b"\n", "256-byte secret with LF"),
                (b"!~Az09-_.\n", "printable ASCII boundary secret"),
            ):
                chown_log.write_text("", encoding="utf-8")
                sec.write_bytes(content)
                sec.chmod(0o644)
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{label} should pass: {proc.stderr!r}")
                self.assertEqual(chown_log.read_text(encoding="utf-8").strip(), "0:0")
                self.assertEqual(sec.stat().st_mode & 0o777, 0o600)

            # --hash mode pipes the validated fd directly to openssl and does not leak plaintext
            sec.write_bytes(b"Secret!~Pass123\n")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1" --hash', "_", str(sec)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"--hash mode should succeed: {proc.stderr!r}")
            self.assertTrue(proc.stdout.startswith("$6$"), f"Expected SHA512-CRYPT hash, got {proc.stdout!r}")
            self.assertNotIn("Secret!~Pass123", proc.stdout)
            self.assertNotIn("Secret!~Pass123", proc.stderr)

            for content, label, expected in (
                (b"a" * 257, "257-byte secret without LF", "must not exceed 256 bytes"),
                ((b"a" * 257) + b"\n", "257-byte secret with LF", "must not exceed 256 bytes"),
                (b"\xff\xfe\n", "invalid UTF-8 secret", "must be valid UTF-8"),
                ("pässwörd\n".encode("utf-8"), "non-ASCII UTF-8 secret", "printable ASCII"),
                (b"abc\x01def\n", "ASCII SOH control secret", "printable ASCII"),
                (b"abc\x07def\n", "ASCII BEL control secret", "printable ASCII"),
                (b"abc\x08def\n", "ASCII BS control secret", "printable ASCII"),
                (b"abc\x1bdef\n", "ASCII ESC control secret", "printable ASCII"),
                (b"abc\x1fdef\n", "ASCII US control secret", "must not contain whitespace"),
                (b"abc\x7fdef\n", "ASCII DEL control secret", "printable ASCII"),
            ):
                sec.write_bytes(content)
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{label} should fail")
                self.assertIn(expected, proc.stderr)

            sec.write_bytes(b"Secret!~Pass123\n")
            sec.chmod(0o400)
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"0400 secret should pass: {proc.stderr!r}")
            self.assertEqual(sec.stat().st_mode & 0o777, 0o400, "0400 secret must not be broadened to 0600")

            # Non-root owner rejected
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                env={**env, "TEST_UID": "1000"},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, "non-root secret should fail")
            self.assertIn("must be owned by root (uid 0)", proc.stderr)

            # Hardlink (st_nlink != 1) rejected
            hardlink_sec = Path(tmp) / "hardlink-pw"
            os.link(sec, hardlink_sec)
            try:
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(hardlink_sec)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, "hardlinked secret should fail")
                self.assertIn("multiple hard links", proc.stderr)
            finally:
                hardlink_sec.unlink(missing_ok=True)
            sec.chmod(0o600)

            link_sec = Path(tmp) / "link-pw"
            link_sec.symlink_to(sec)
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(link_sec)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, "symlink secret should fail")
            self.assertIn("Invalid or missing secret file", proc.stderr)

    def test_run_verification_skips_sleep_after_final_poll(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "user-b").write_text("secret-b-value\n", encoding="utf-8")
            args = verify_mail.parse_args(
                [
                    "read",
                    "--onion-domain",
                    SYNTHETIC_ONION,
                    "--secrets-dir",
                    tmp,
                    "--tag",
                    "poll-test",
                ]
            )
            fake_imap = mock.MagicMock()
            fake_imap.login.return_value = ("OK", [b"Logged in"])
            fake_imap.select.return_value = ("OK", [b"0"])
            fake_imap.search.return_value = ("OK", [b""])
            fake_cm = mock.MagicMock()
            fake_cm.__enter__.return_value = fake_imap
            fake_cm.__exit__.return_value = False
            with (
                mock.patch.object(verify_mail, "open_imap", return_value=fake_cm),
                mock.patch.object(verify_mail.time, "sleep") as sleep_mock,
            ):
                with self.assertRaises(RuntimeError):
                    verify_mail.run_verification(args)
            self.assertEqual(sleep_mock.call_count, 14)

    def test_locale_c_enforced_rejects_accented_inputs(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            tor_dir = Path(tmp) / "tor"
            secrets_dir = Path(tmp) / "secrets"
            vmail_dir = Path(tmp) / "vmail"
            backup_dir = Path(tmp) / "backup"
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            cases = [
                (
                    repo_root / "scripts" / "configure-mail.sh",
                    [],
                    {"TORMAIL_HOSTNAME": "cáfe.internal"},
                    "Invalid TORMAIL_HOSTNAME",
                ),
                (
                    repo_root / "scripts" / "configure-mail.sh",
                    [],
                    {"TORMAIL_ACCOUNT_A": "josé"},
                    "Invalid account name",
                ),
                (
                    repo_root / "scripts" / "configure-mail.sh",
                    [],
                    {"TORMAIL_VMAIL_DIR": "/var/vmaíl"},
                    "Invalid absolute path",
                ),
                (
                    repo_root / "scripts" / "configure-mail.sh",
                    [],
                    {
                        "TORMAIL_TOR_DIR": str(tor_dir),
                        "TORMAIL_SECRETS_DIR": str(secrets_dir),
                        "TORMAIL_VMAIL_DIR": str(vmail_dir),
                        "TORMAIL_ONION_DOMAIN": ("a" * 55) + "á.onion",
                    },
                    "Invalid v3 onion hostname",
                ),
                (
                    repo_root / "scripts" / "backup-encrypted.sh",
                    [],
                    {"TORMAIL_ACCOUNT_A": "josé"},
                    "Invalid account name",
                ),
                (
                    repo_root / "scripts" / "backup-encrypted.sh",
                    [],
                    {"TORMAIL_BACKUP_DIR": str(backup_dir), "TORMAIL_VMAIL_DIR": "/var/vmaíl"},
                    "Invalid absolute path",
                ),
                (
                    repo_root / "scripts" / "verify-restore.sh",
                    [str(archive)],
                    {"TORMAIL_ACCOUNT_B": "niño"},
                    "Invalid account name",
                ),
                (
                    repo_root / "docker" / "entrypoint.sh",
                    [],
                    {"TORMAIL_VMAIL_DIR": "/var/vmaíl"},
                    "Invalid absolute path",
                ),
            ]
            for script, cli_args, env_override, expected_stderr in cases:
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "LANG": "es_ES.UTF-8",
                    "LC_ALL": "es_ES.UTF-8",
                    **env_override,
                }
                proc = subprocess.run(
                    ["bash", str(script), *cli_args],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script.name} should fail for {env_override}")
                self.assertIn(
                    expected_stderr,
                    proc.stderr,
                    f"{script.name} stderr mismatch for {env_override}: {proc.stderr!r}",
                )

    def test_default_account_passphrase_collision_rejected(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            for script, cli_args in (
                (repo_root / "scripts" / "backup-encrypted.sh", []),
                (repo_root / "scripts" / "verify-restore.sh", [str(archive)]),
            ):
                for default_acc, acc_var in (("user-a", "TORMAIL_ACCOUNT_A"), ("user-b", "TORMAIL_ACCOUNT_B")):
                    env = {
                        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                        "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                        "TORMAIL_TOR_DIR": f"{tmp}/tor",
                        "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                        "TORMAIL_BACKUP_DIR": f"{tmp}/backup",
                        "TORMAIL_BACKUP_PASSPHRASE_FILE": f"{tmp}/secrets/{default_acc}",
                    }
                    proc = subprocess.run(
                        ["bash", str(script), *cli_args],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{script.name} should reject default {default_acc}")
                    self.assertIn(f"must not point to active account secret ({acc_var})", proc.stderr)

    def test_cross_script_drift_checks(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link"
            link_dir.symlink_to(real_dir)
            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                "TORMAIL_TOR_DIR": f"{tmp}/tor",
                "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                "TORMAIL_BACKUP_DIR": f"{tmp}/backup",
            }
            # verify-restore.sh rejects TORMAIL_BACKUP_DIR overlap
            proc = subprocess.run(
                ["bash", str(repo_root / "scripts" / "verify-restore.sh"), str(archive)],
                env={**base_env, "TORMAIL_BACKUP_PASSPHRASE_FILE": f"{tmp}/backup/pass"},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("must not overlap TORMAIL_BACKUP_DIR", proc.stderr)

            # verify-restore.sh rejects SECRETS_DIR symlink parent
            proc = subprocess.run(
                ["bash", str(repo_root / "scripts" / "verify-restore.sh"), str(archive)],
                env={**base_env, "TORMAIL_SECRETS_DIR": str(link_dir / "secrets")},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("TORMAIL_SECRETS_DIR must not be a symlink or traverse symlinked parents", proc.stderr)

            # backup-encrypted.sh & verify-restore.sh reject PASSPHRASE_FILE symlink parent
            for script, cli_args in (
                (repo_root / "scripts" / "backup-encrypted.sh", []),
                (repo_root / "scripts" / "verify-restore.sh", [str(archive)]),
            ):
                proc = subprocess.run(
                    ["bash", str(script), *cli_args],
                    env={**base_env, "TORMAIL_BACKUP_PASSPHRASE_FILE": str(link_dir / "pass")},
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script.name} should reject symlinked passphrase parent")
                self.assertIn(
                    "TORMAIL_BACKUP_PASSPHRASE_FILE must not be a symlink or traverse symlinked parents",
                    proc.stderr,
                )

            # configure-mail.sh rejects active-onion as passphrase file
            proc = subprocess.run(
                ["bash", str(repo_root / "scripts" / "configure-mail.sh")],
                env={**base_env, "TORMAIL_BACKUP_PASSPHRASE_FILE": f"{tmp}/secrets/active-onion"},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("must not point to", proc.stderr)
            self.assertIn("active-onion", proc.stderr)

    def test_validate_passphrase_file_rejects_oversized(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            fake_stat = bin_dir / "stat"
            fake_stat.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "${2:-}" == "%u" ]]; then echo 0; exit 0; fi\n'
                'if [[ "${2:-}" == "%a" ]]; then echo 600; exit 0; fi\n'
                'exec /usr/bin/stat "$@"\n',
                encoding="utf-8",
            )
            fake_stat.chmod(0o755)
            fake_python = bin_dir / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                f'exec "{subprocess.sys.executable}" -c \'\n'
                "import os, stat, sys\n"
                "real_fstat = os.fstat\n"
                "def fake_fstat(fd):\n"
                "    st = real_fstat(fd)\n"
                "    vals = list(st)\n"
                "    vals[0] = stat.S_IFMT(st.st_mode) | 0o600\n"
                "    vals[4] = 0\n"
                "    return os.stat_result(vals)\n"
                "os.fstat = fake_fstat\n"
                "code = sys.stdin.read()\n"
                "sys.argv = [\"-\", *sys.argv[1:]]\n"
                "exec(compile(code, \"<stdin>\", \"exec\"), {\"__name__\": \"__main__\"})\n"
                "' \"${@:2}\"\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            pw = Path(tmp) / "pass"
            env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}

            for script_rel, end_marker in (
                ("scripts/backup-encrypted.sh", "\nvalidate_abs_path"),
                ("scripts/verify-restore.sh", "\nvalidate_abs_path"),
            ):
                text = (repo_root / script_rel).read_text(encoding="utf-8")
                start = text.index("validate_passphrase_file() {")
                end = text.index(end_marker, start)
                func = text[start:end]

                pw.write_bytes((b"a" * 1023) + b"\n")
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_passphrase_file "$1"', "_", str(pw)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{script_rel}: 1024B should pass: {proc.stderr!r}")

                pw.write_bytes((b"a" * 1024) + b"\n")
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_passphrase_file "$1"', "_", str(pw)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script_rel}: 1025B should fail")
                self.assertIn("must not exceed 1024 bytes", proc.stderr)

    def test_validate_passphrase_file_fstat_checks_uid_and_mode(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / "pass"
            pw.write_bytes(b"valid-passphrase\n")
            pw.chmod(0o644)
            for script_rel, end_marker in (
                ("scripts/backup-encrypted.sh", "\nvalidate_abs_path"),
                ("scripts/verify-restore.sh", "\nvalidate_abs_path"),
            ):
                text = (repo_root / script_rel).read_text(encoding="utf-8")
                py_start = text.index("python3 - \"$file\" <<'PY'", text.index("validate_passphrase_file() {"))
                py_body_start = text.index("\n", py_start) + 1
                py_body_end = text.index("\nPY\n", py_body_start)
                py_code = text[py_body_start:py_body_end]

                proc = subprocess.run(
                    ["python3", "-", str(pw)],
                    input=py_code,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script_rel} fstat should reject uid!=0 or mode 0644")
                if os.geteuid() != 0:
                    self.assertIn("must be owned by root (uid 0)", proc.stderr)
                else:
                    self.assertIn("Insecure permissions on passphrase file (0644)", proc.stderr)

    def test_load_password_rejects_oversized_invalid_utf8_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / "pw"
            pw.write_bytes(b"a" * 256)
            self.assertEqual(verify_mail.load_password(pw), "a" * 256)

            pw.write_bytes((b"a" * 256) + b"\n")
            self.assertEqual(verify_mail.load_password(pw), "a" * 256)

            pw.write_bytes(b"a" * 257)
            with self.assertRaises(ValueError, msg="257-byte password without LF should fail"):
                verify_mail.load_password(pw)

            pw.write_bytes((b"a" * 257) + b"\n")
            with self.assertRaises(ValueError, msg="257-byte password with LF should fail"):
                verify_mail.load_password(pw)

            pw.write_bytes(b"\xff\xfe\n")
            with self.assertRaises(ValueError, msg="invalid UTF-8 password should raise ValueError"):
                verify_mail.load_password(pw)

            pw_dir = Path(tmp) / "pw-dir"
            pw_dir.mkdir()
            with self.assertRaises(ValueError, msg="directory password path should raise ValueError"):
                verify_mail.load_password(pw_dir)

    def test_backup_and_restore_reject_reserved_and_identical_accounts(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                "TORMAIL_TOR_DIR": f"{tmp}/tor",
                "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                "TORMAIL_BACKUP_DIR": f"{tmp}/backup",
                "TORMAIL_BACKUP_PASSPHRASE_FILE": f"{tmp}/pass/backup-passphrase",
            }
            cases = (
                ({"TORMAIL_ACCOUNT_A": "active-onion"}, "Reserved account name rejected"),
                ({"TORMAIL_ACCOUNT_B": "backup-passphrase"}, "Reserved account name rejected"),
                ({"TORMAIL_ACCOUNT_A": "same", "TORMAIL_ACCOUNT_B": "same"}, "must be different"),
            )
            for script, cli_args in (
                (repo_root / "scripts" / "backup-encrypted.sh", []),
                (repo_root / "scripts" / "verify-restore.sh", [str(archive)]),
            ):
                for override, expected in cases:
                    proc = subprocess.run(
                        ["bash", str(script), *cli_args],
                        env={**base_env, **override},
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{script.name} should reject {override}")
                    self.assertIn(expected, proc.stderr, f"{script.name} stderr mismatch for {override}: {proc.stderr!r}")

    def test_load_onion_symlink_oversized_and_whitespace(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        conf_text = (repo_root / "scripts" / "configure-mail.sh").read_text(encoding="utf-8")
        start = conf_text.index("read_onion_file() {")
        end = conf_text.index('\nif [[ -n "${TORMAIL_ONION_DOMAIN:-}" ]]; then', start)
        read_onion_func = conf_text[start:end]

        with tempfile.TemporaryDirectory() as tmp:
            hf = Path(tmp) / "hostname"
            link_hf = Path(tmp) / "hostname-link"
            hf.write_text(f"{SYNTHETIC_ONION}\n", encoding="utf-8")
            link_hf.symlink_to(hf)

            self.assertEqual(verify_mail.load_onion(hf, None), SYNTHETIC_ONION)
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{read_onion_func}\nread_onion_file "$1"', "_", str(hf)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), SYNTHETIC_ONION)

            # Symlink rejected
            with self.assertRaises(ValueError):
                verify_mail.load_onion(link_hf, None)
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{read_onion_func}\nread_onion_file "$1"', "_", str(link_hf)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)

            bad_cases = (
                b"a" * 257,
                f" {SYNTHETIC_ONION}\n".encode("utf-8"),
                f"{SYNTHETIC_ONION} extra\n".encode("utf-8"),
                f"{SYNTHETIC_ONION}\r\n".encode("utf-8"),
                f"{SYNTHETIC_ONION}\x00\n".encode("utf-8"),
                f"{SYNTHETIC_ONION}\n{SYNTHETIC_ONION}\n".encode("utf-8"),
                b"\xff\xfe\n",
            )
            for bad in bad_cases:
                hf.write_bytes(bad)
                with self.assertRaises(ValueError, msg=f"verify-mail.load_onion should reject {bad!r}"):
                    verify_mail.load_onion(hf, None)
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{read_onion_func}\nread_onion_file "$1"', "_", str(hf)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"configure-mail.read_onion_file should reject {bad!r}")

    def test_backup_tar_uses_double_dash_and_gpg_agent_cleanup(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        backup_text = (repo_root / "scripts" / "backup-encrypted.sh").read_text(encoding="utf-8")
        restore_text = (repo_root / "scripts" / "verify-restore.sh").read_text(encoding="utf-8")
        self.assertIn('["tar", "-C", "/", "-czf", "-", "--", *items]', backup_text)
        self.assertIn('gpgconf --homedir "$gpg_home" --kill gpg-agent', backup_text)
        self.assertIn('gpgconf --homedir "$gpg_home" --remove-socketdir', backup_text)
        self.assertIn("pass_fds=(fd,)", backup_text)
        self.assertIn('gpgconf --homedir "$gpg_home" --kill gpg-agent', restore_text)
        self.assertIn('gpgconf --homedir "$gpg_home" --remove-socketdir', restore_text)
        self.assertIn("pass_fds=(fd,)", restore_text)

    def test_load_onion_rejects_env_whitespace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hf = Path(tmp) / "hostname"
            hf.write_text(f"{SYNTHETIC_ONION}\n", encoding="utf-8")
            self.assertEqual(verify_mail.load_onion(hf, SYNTHETIC_ONION), SYNTHETIC_ONION)
            for bad_env in (
                f" {SYNTHETIC_ONION}",
                f"{SYNTHETIC_ONION}\n",
                f"{SYNTHETIC_ONION}\t",
                f"{SYNTHETIC_ONION}\x00",
            ):
                with self.assertRaises(ValueError, msg=f"Should reject env onion {bad_env!r}"):
                    verify_mail.load_onion(hf, bad_env)

    def test_validate_passphrase_file_rejects_control_chars(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            fake_stat = bin_dir / "stat"
            fake_stat.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "${2:-}" == "%u" ]]; then echo 0; exit 0; fi\n'
                'if [[ "${2:-}" == "%a" ]]; then echo 600; exit 0; fi\n'
                'exec /usr/bin/stat "$@"\n',
                encoding="utf-8",
            )
            fake_stat.chmod(0o755)
            fake_python = bin_dir / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                f'exec "{subprocess.sys.executable}" -c \'\n'
                "import os, stat, sys\n"
                "real_fstat = os.fstat\n"
                "def fake_fstat(fd):\n"
                "    st = real_fstat(fd)\n"
                "    vals = list(st)\n"
                "    vals[0] = stat.S_IFMT(st.st_mode) | 0o600\n"
                "    vals[4] = 0\n"
                "    return os.stat_result(vals)\n"
                "os.fstat = fake_fstat\n"
                "code = sys.stdin.read()\n"
                "sys.argv = [\"-\", *sys.argv[1:]]\n"
                "exec(compile(code, \"<stdin>\", \"exec\"), {\"__name__\": \"__main__\"})\n"
                "' \"${@:2}\"\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            pw = Path(tmp) / "pass"
            env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}

            for script_rel in ("scripts/backup-encrypted.sh", "scripts/verify-restore.sh"):
                text = (repo_root / script_rel).read_text(encoding="utf-8")
                start = text.index("validate_passphrase_file() {")
                end = text.index("\nvalidate_abs_path", start)
                func = text[start:end]

                pw.write_bytes("valid passphrÄse!\n".encode("utf-8"))
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_passphrase_file "$1"', "_", str(pw)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{script_rel}: printable UTF-8 + space should pass: {proc.stderr!r}")

                for bad_byte in (b"\x01", b"\x07", b"\x08", b"\x09", b"\x0b", b"\x0c", b"\x1b", b"\x1f", b"\x7f"):
                    pw.write_bytes(b"pass" + bad_byte + b"word\n")
                    proc = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_passphrase_file "$1"', "_", str(pw)],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{script_rel} should reject {bad_byte!r}")
                    self.assertIn("control characters", proc.stderr)

                for bad_c1 in ("\u0080", "\u0085", "\u009b", "\u009f"):
                    pw.write_bytes(f"pass{bad_c1}word\n".encode("utf-8"))
                    proc = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_passphrase_file "$1"', "_", str(pw)],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{script_rel} should reject C1 {bad_c1!r}")
                    self.assertIn("control characters", proc.stderr)

                pw.write_bytes(b"\xff\xfe\n")
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_passphrase_file "$1"', "_", str(pw)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script_rel} should reject invalid UTF-8")
                self.assertIn("valid UTF-8", proc.stderr)

    def test_verify_restore_rejects_relative_tmpdir(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            fake_stat = bin_dir / "stat"
            fake_stat.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "${2:-}" == "%u" ]]; then echo 0; exit 0; fi\n'
                'if [[ "${2:-}" == "%a" ]]; then echo 600; exit 0; fi\n'
                'exec /usr/bin/stat "$@"\n',
                encoding="utf-8",
            )
            fake_stat.chmod(0o755)
            fake_df = bin_dir / "df"
            fake_df.write_text(
                "#!/usr/bin/env bash\n"
                'echo "Avail"\n'
                'echo "0"\n',
                encoding="utf-8",
            )
            fake_df.chmod(0o755)
            fake_python = bin_dir / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                f'exec "{subprocess.sys.executable}" -c \'\n'
                "import os, stat, sys\n"
                "real_fstat = os.fstat\n"
                "def fake_fstat(fd):\n"
                "    st = real_fstat(fd)\n"
                "    vals = list(st)\n"
                "    vals[0] = stat.S_IFMT(st.st_mode) | 0o600\n"
                "    vals[4] = 0\n"
                "    return os.stat_result(vals)\n"
                "os.fstat = fake_fstat\n"
                "code = sys.stdin.read()\n"
                "sys.argv = [\"-\", *sys.argv[1:]]\n"
                "exec(compile(code, \"<stdin>\", \"exec\"), {\"__name__\": \"__main__\"})\n"
                "' \"${@:2}\"\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            pw = Path(tmp) / "backup-passphrase"
            pw.write_bytes(b"valid-passphrase\n")
            pw.chmod(0o600)
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                "TORMAIL_TOR_DIR": f"{tmp}/tor",
                "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                "TORMAIL_BACKUP_PASSPHRASE_FILE": str(pw),
                "TMPDIR": "relative/tmp",
            }
            proc = subprocess.run(
                ["bash", str(repo_root / "scripts" / "verify-restore.sh"), str(archive)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Invalid absolute path for TMPDIR", proc.stderr)

    def test_tar_double_dash_leading_dash_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dash_dir = Path(tmp) / "-dashdir"
            dash_dir.mkdir()
            (dash_dir / "sample.txt").write_text("hello", encoding="utf-8")
            proc = subprocess.run(
                ["tar", "-C", tmp, "-czf", "-", "--", "-dashdir"],
                capture_output=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            listing = subprocess.run(
                ["tar", "-tzf", "-"],
                input=proc.stdout,
                capture_output=True,
                timeout=5,
                check=True,
            )
            self.assertIn("-dashdir/sample.txt", listing.stdout.decode("utf-8"))

    def test_run_gpg_with_passphrase_fd_and_sigterm_forwarding(self) -> None:
        import signal
        import time

        repo_root = Path(__file__).resolve().parent.parent
        restore_text = (repo_root / "scripts" / "verify-restore.sh").read_text(encoding="utf-8")
        func_start = restore_text.index("run_gpg_with_passphrase() {")
        func_end = restore_text.index("\nprintf 'Archive:", func_start)
        run_func = restore_text[func_start:func_end]

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            fd_out = Path(tmp) / "fd-content.txt"
            term_marker = Path(tmp) / "term-received"
            ready_marker = Path(tmp) / "gpg-ready"
            fake_gpg = bin_dir / "gpg"
            fake_gpg.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "pfd=''\n"
                "mode='read'\n"
                'while [[ $# -gt 0 ]]; do\n'
                '  if [[ "$1" == "--passphrase-fd" ]]; then pfd="$2"; shift 2; continue; fi\n'
                '  if [[ "$1" == "SLEEP_TEST" ]]; then mode="sleep"; fi\n'
                '  shift\n'
                'done\n'
                'if [[ "$mode" == "sleep" ]]; then\n'
                '  spid=""\n'
                f'  trap "if [[ -n \\$spid ]]; then kill \\$spid 2>/dev/null || true; wait \\$spid 2>/dev/null || true; fi; echo terminated > {term_marker}; exit 143" TERM\n'
                f'  echo ready > {ready_marker}\n'
                '  sleep 30 &\n'
                '  spid=$!\n'
                '  wait "$spid"\n'
                '  exit 0\n'
                'fi\n'
                f'cat <&"$pfd" > {fd_out}\n',
                encoding="utf-8",
            )
            fake_gpg.chmod(0o755)

            fake_python = bin_dir / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                f'exec "{subprocess.sys.executable}" -c \'\n'
                "import os, stat, sys\n"
                "real_fstat = os.fstat\n"
                "def fake_fstat(fd):\n"
                "    st = real_fstat(fd)\n"
                "    vals = list(st)\n"
                "    vals[0] = stat.S_IFMT(st.st_mode) | 0o600\n"
                "    vals[4] = 0\n"
                "    return os.stat_result(vals)\n"
                "os.fstat = fake_fstat\n"
                "code = sys.stdin.read()\n"
                "sys.argv = [\"-\", *sys.argv[1:]]\n"
                "exec(compile(code, \"<stdin>\", \"exec\"), {\"__name__\": \"__main__\"})\n"
                "' \"${@:2}\"\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)

            pw = Path(tmp) / "pass"
            pw.write_bytes(b"exact-fd-passphrase\n")
            pw.chmod(0o600)
            gpg_home = Path(tmp) / "ghome"
            gpg_home.mkdir(mode=0o700)
            tar_tmp = Path(tmp) / "out.tar.gz"
            archive = Path(tmp) / "in.gpg"
            archive.write_bytes(b"data")
            env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}

            # 1. Exact validated fd content reaches gpg via --passphrase-fd
            proc = subprocess.run(
                [
                    "bash",
                    "-euo",
                    "pipefail",
                    "-c",
                    f'{run_func}\nrun_gpg_with_passphrase "$1" "$2" "$3" "$4"',
                    "_",
                    str(pw),
                    str(gpg_home),
                    str(tar_tmp),
                    str(archive),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(fd_out.read_bytes(), b"exact-fd-passphrase\n")

            # 2. SIGTERM forwarded cleanly through bash trap -> python -> gpg child
            trap_script = (
                "set -euo pipefail\n"
                "active_pid=''\n"
                f"cleanup() {{ echo cleaned >> {term_marker}; }}\n"
                "on_signal() {\n"
                "  local code=\"$1\"\n"
                "  trap - EXIT\n"
                "  trap '' TERM INT HUP\n"
                '  if [[ -n "$active_pid" ]]; then kill -TERM "$active_pid" 2>/dev/null || true; wait "$active_pid" 2>/dev/null || true; active_pid=""; fi\n'
                "  cleanup\n"
                '  exit "$code"\n'
                "}\n"
                "trap cleanup EXIT\n"
                "trap 'on_signal 143' TERM\n"
                f"{run_func}\n"
                'run_gpg_with_passphrase "$1" "$2" "$3" "SLEEP_TEST" &\n'
                "active_pid=$!\n"
                'wait "$active_pid"\n'
            )
            child = subprocess.Popen(
                ["bash", "-c", trap_script, "_", str(pw), str(gpg_home), str(tar_tmp)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 5.0
                while not ready_marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(ready_marker.exists(), "fake gpg never became ready")
                child.send_signal(signal.SIGTERM)
                _, stderr = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 143, f"Expected exit 143, got {child.returncode} ({stderr!r})")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=5)
            marker_text = term_marker.read_text(encoding="utf-8")
            self.assertIn("terminated", marker_text)
            self.assertIn("cleaned", marker_text)

    def test_entrypoint_read_numeric_pid_rejects_internal_whitespace_and_symlink(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        text = (repo_root / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        start = text.index("read_numeric_pid() {")
        end = text.index("\ntor_pid=", start)
        funcs = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "test.pid"
            for bad in ("12 34\n", "12\n34\n", "12\t34\n"):
                pid_file.write_text(bad, encoding="utf-8")
                proc = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", f'{funcs}\nread_numeric_pid "$1"', "_", str(pid_file)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                )
                self.assertEqual(proc.stdout, "", f"Should reject PID {bad!r}")

            real_pid = Path(tmp) / "real.pid"
            real_pid.write_text("42\n", encoding="utf-8")
            link_pid = Path(tmp) / "link.pid"
            link_pid.symlink_to(real_pid)
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{funcs}\nread_numeric_pid "$1"', "_", str(link_pid)],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            self.assertEqual(proc.stdout, "", "Should reject symlinked PID file")

            pid_file.write_text("  42 \n", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{funcs}\nread_numeric_pid "$1"', "_", str(pid_file)],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            self.assertEqual(proc.stdout, "42")

    def test_double_sigterm_ignored_during_on_signal(self) -> None:
        import signal
        import time

        repo_root = Path(__file__).resolve().parent.parent
        for script_rel in (
            "scripts/backup-encrypted.sh",
            "scripts/verify-restore.sh",
            "scripts/configure-mail.sh",
        ):
            text = (repo_root / script_rel).read_text(encoding="utf-8")
            if script_rel == "scripts/configure-mail.sh":
                fn_start = text.index("is_pid_alive() {")
                fn_end = text.index("\ncleanup() {", fn_start)
                helper = text[fn_start:fn_end]
            else:
                fn_start = text.index("is_pid_alive() {")
                fn_end = text.index("\ncleanup() {", fn_start)
                helper = text[fn_start:fn_end]
            on_sig_start = text.index("on_signal() {")
            on_sig_end = text.index("\ntrap cleanup EXIT", on_sig_start)
            on_sig = text[on_sig_start:on_sig_end]
            self.assertIn("trap - EXIT\n  trap '' TERM INT HUP", on_sig, f"{script_rel} missing second-signal ignore")

            with tempfile.TemporaryDirectory() as tmp:
                started = Path(tmp) / "started"
                finished = Path(tmp) / "finished"
                driver = (
                    "set -euo pipefail\n"
                    "active_pid=''\n"
                    f"cleanup() {{ echo start > {started}; sleep 0.4; echo done > {finished}; }}\n"
                    f"{helper}\n"
                    f"{on_sig}\n"
                    "trap cleanup EXIT\n"
                    "trap 'on_signal 143' TERM\n"
                    "trap 'on_signal 130' INT\n"
                    "trap 'on_signal 129' HUP\n"
                    "sleep 30 &\n"
                    "active_pid=$!\n"
                    'wait "$active_pid"\n'
                )
                child = subprocess.Popen(
                    ["bash", "-c", driver],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    time.sleep(0.15)
                    child.send_signal(signal.SIGTERM)
                    deadline = time.monotonic() + 5.0
                    while not started.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertTrue(started.exists(), f"{script_rel}: cleanup did not start")
                    # Second SIGTERM during cleanup must be ignored
                    child.send_signal(signal.SIGTERM)
                    _, stderr = child.communicate(timeout=5)
                    self.assertEqual(child.returncode, 143, f"{script_rel}: got {child.returncode} ({stderr!r})")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.communicate(timeout=5)
                self.assertTrue(finished.exists(), f"{script_rel}: second SIGTERM aborted cleanup")

    def test_relative_tmpdir_and_backup_symlink_rejected(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link"
            link_dir.symlink_to(real_dir)
            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                "TORMAIL_TOR_DIR": f"{tmp}/tor",
                "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                "TORMAIL_BACKUP_DIR": f"{tmp}/backup",
            }
            for script_rel, cli_args in (
                ("scripts/backup-encrypted.sh", []),
                ("scripts/configure-mail.sh", []),
                ("scripts/verify-restore.sh", [str(archive)]),
            ):
                for bad_tmpdir in ("relative/tmp", "/tmp/"):
                    proc = subprocess.run(
                        ["bash", str(repo_root / script_rel), *cli_args],
                        env={**base_env, "TMPDIR": bad_tmpdir},
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{script_rel} should reject TMPDIR={bad_tmpdir!r}")
                    self.assertIn("Invalid absolute path for TMPDIR", proc.stderr)
                proc = subprocess.run(
                    ["bash", str(repo_root / script_rel), *cli_args],
                    env={**base_env, "TMPDIR": str(link_dir)},
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script_rel} should reject symlink TMPDIR")
                self.assertIn("TMPDIR must not be a symlink or traverse symlinked parents", proc.stderr)

            proc = subprocess.run(
                ["bash", str(repo_root / "scripts" / "verify-restore.sh"), str(archive)],
                env={**base_env, "TORMAIL_BACKUP_DIR": str(link_dir)},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, "verify-restore.sh should reject symlink TORMAIL_BACKUP_DIR")
            self.assertIn("TORMAIL_BACKUP_DIR must not be a symlink or traverse symlinked parents", proc.stderr)

    def test_passphrase_hardlink_utf8_and_c1_rejected_in_open_helper(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / "pass"
            pw_link = Path(tmp) / "pass-hardlink"
            pw.write_bytes(b"valid-passphrase\n")
            pw.chmod(0o600)
            os.link(pw, pw_link)
            wrapper = (
                "import os, stat, sys\n"
                "real_fstat = os.fstat\n"
                "def fake_fstat(fd):\n"
                "    st = real_fstat(fd)\n"
                "    vals = list(st)\n"
                "    vals[0] = stat.S_IFMT(st.st_mode) | 0o600\n"
                "    vals[4] = 0\n"
                "    return os.stat_result(vals)\n"
                "os.fstat = fake_fstat\n"
            )
            for script_rel in ("scripts/backup-encrypted.sh", "scripts/verify-restore.sh"):
                text = (repo_root / script_rel).read_text(encoding="utf-8")
                py_start = text.index("def open_and_validate_passphrase(")
                py_end = text.index("\ndef main() -> int:", py_start)
                helper_code = text[py_start:py_end]
                harness = (
                    "import errno, os, stat, sys\n"
                    f"{wrapper}\n"
                    f"{helper_code}\n"
                    "fd = open_and_validate_passphrase(sys.argv[1])\n"
                    "os.close(fd)\n"
                )
                proc = subprocess.run(
                    [subprocess.sys.executable, "-c", harness, str(pw_link)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script_rel} open helper should reject hardlink")
                self.assertIn("multiple hard links", proc.stderr)

                pw_single = Path(tmp) / "pass-single"
                for payload, expected in (
                    (b"\xff\xfe\n", "valid UTF-8"),
                    ("bad\u0085pass\n".encode("utf-8"), "control characters"),
                    ("bad\u009bpass\n".encode("utf-8"), "control characters"),
                ):
                    pw_single.write_bytes(payload)
                    pw_single.chmod(0o600)
                    proc = subprocess.run(
                        [subprocess.sys.executable, "-c", harness, str(pw_single)],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{script_rel} open helper should reject {payload!r}")
                    self.assertIn(expected, proc.stderr)

    def test_configure_mail_on_signal_escalates_sigkill(self) -> None:
        import signal
        import time

        repo_root = Path(__file__).resolve().parent.parent
        text = (repo_root / "scripts" / "configure-mail.sh").read_text(encoding="utf-8")
        fn_start = text.index("is_pid_alive() {")
        fn_end = text.index("\ntrap cleanup EXIT", fn_start)
        funcs = text[fn_start:fn_end]
        with tempfile.TemporaryDirectory() as tmp:
            ready = Path(tmp) / "ready"
            cleaned = Path(tmp) / "cleaned"
            driver = (
                "set -euo pipefail\n"
                "active_tmp=''\n"
                "probe_dir=''\n"
                "active_pid=''\n"
                f"{funcs}\n"
                f"cleanup() {{ echo ok > {cleaned}; }}\n"
                "trap cleanup EXIT\n"
                "trap 'on_signal 143' TERM\n"
                f"(trap '' TERM; echo ready > {ready}; exec sleep 30) &\n"
                "active_pid=$!\n"
                'wait "$active_pid"\n'
            )
            child = subprocess.Popen(
                ["bash", "-c", driver],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 5.0
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), "stub child did not start")
                t0 = time.monotonic()
                child.send_signal(signal.SIGTERM)
                _, stderr = child.communicate(timeout=8)
                elapsed = time.monotonic() - t0
                self.assertEqual(child.returncode, 143, f"Expected 143, got {child.returncode} ({stderr!r})")
                self.assertGreaterEqual(elapsed, 2.5, "Expected bounded wait before SIGKILL escalation")
                self.assertLess(elapsed, 7.0, "Expected SIGKILL escalation to terminate promptly")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=5)
            self.assertTrue(cleaned.exists(), "cleanup did not run after SIGKILL escalation")

    def test_load_onion_domain_flag_error_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "user-b").write_text("secret-b-value\n", encoding="utf-8")
            args = verify_mail.parse_args(
                [
                    "read",
                    "--onion-domain",
                    f" {SYNTHETIC_ONION}",
                    "--secrets-dir",
                    tmp,
                ]
            )
            with self.assertRaises(ValueError) as ctx:
                verify_mail.run_verification(args)
            self.assertIn("--onion-domain", str(ctx.exception))
            self.assertNotIn("TORMAIL_ONION_DOMAIN", str(ctx.exception))

    def test_explicit_empty_onion_domain_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "user-b").write_text("secret-b-value\n", encoding="utf-8")
            onion_file = Path(tmp) / "hostname"
            onion_file.write_text(f"{SYNTHETIC_ONION}\n", encoding="utf-8")
            args = verify_mail.parse_args(
                [
                    "read",
                    "--onion-domain",
                    "",
                    "--onion-file",
                    str(onion_file),
                    "--secrets-dir",
                    tmp,
                ]
            )
            with mock.patch.dict(os.environ, {"TORMAIL_ONION_DOMAIN": SYNTHETIC_ONION}):
                with self.assertRaises(ValueError) as ctx:
                    verify_mail.run_verification(args)
            self.assertIn("--onion-domain", str(ctx.exception))
            self.assertIn("empty", str(ctx.exception))

    def test_backup_and_restore_on_signal_escalates_sigkill(self) -> None:
        import signal
        import time

        repo_root = Path(__file__).resolve().parent.parent
        for script_rel in ("scripts/backup-encrypted.sh", "scripts/verify-restore.sh"):
            text = (repo_root / script_rel).read_text(encoding="utf-8")
            fn_start = text.index("is_pid_alive() {")
            fn_end = text.index("\ntrap cleanup EXIT", fn_start)
            funcs = text[fn_start:fn_end]
            with tempfile.TemporaryDirectory() as tmp:
                ready = Path(tmp) / "ready"
                cleaned = Path(tmp) / "cleaned"
                driver = (
                    "set -euo pipefail\n"
                    "tmp=''\n"
                    "tmpdir=''\n"
                    "gpg_home=''\n"
                    "active_pid=''\n"
                    f"{funcs}\n"
                    f"cleanup() {{ echo ok > {cleaned}; }}\n"
                    "trap cleanup EXIT\n"
                    "trap 'on_signal 143' TERM\n"
                    f"(trap '' TERM; echo ready > {ready}; exec sleep 30) &\n"
                    "active_pid=$!\n"
                    'wait "$active_pid"\n'
                )
                child = subprocess.Popen(
                    ["bash", "-c", driver],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    deadline = time.monotonic() + 5.0
                    while not ready.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertTrue(ready.exists(), f"{script_rel}: stub child did not start")
                    t0 = time.monotonic()
                    child.send_signal(signal.SIGTERM)
                    _, stderr = child.communicate(timeout=9)
                    elapsed = time.monotonic() - t0
                    self.assertEqual(child.returncode, 143, f"{script_rel}: got {child.returncode} ({stderr!r})")
                    self.assertGreaterEqual(elapsed, 3.5, f"{script_rel}: expected bounded wait before SIGKILL")
                    self.assertLess(elapsed, 8.5, f"{script_rel}: SIGKILL escalation took too long ({elapsed:.2f}s)")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.communicate(timeout=5)
                self.assertTrue(cleaned.exists(), f"{script_rel}: cleanup did not run after SIGKILL escalation")

    def test_tmpdir_overlap_rejected(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            for d in ("tor", "vmail", "secrets", "backup", "other-tmp"):
                (Path(tmp) / d).mkdir()
            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TORMAIL_TOR_DIR": f"{tmp}/tor",
                "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                "TORMAIL_BACKUP_DIR": f"{tmp}/backup",
            }
            bad_tmpdirs = (
                f"{tmp}/tor",
                f"{tmp}/tor/sub",
                f"{tmp}/vmail",
                f"{tmp}/secrets",
                f"{tmp}/backup",
                tmp,  # parent contains TORMAIL_* dirs
                "/var/lib/tor",
                "/run/tor",
                "/run/tormail",
                "/run/dovecot",
                "/var/lib/postfix",
                "/var/lib/dovecot",
                "/var/spool",
                "/var/spool/postfix",
                "/etc/postfix",
                "/etc/dovecot",
                "/etc/tor",
            )
            for script_rel, cli_args in (
                ("scripts/backup-encrypted.sh", []),
                ("scripts/verify-restore.sh", [str(archive)]),
                ("scripts/configure-mail.sh", []),
            ):
                for bad_tmpdir in bad_tmpdirs:
                    proc = subprocess.run(
                        ["bash", str(repo_root / script_rel), *cli_args],
                        env={**base_env, "TMPDIR": bad_tmpdir},
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{script_rel} should reject TMPDIR={bad_tmpdir!r}")
                    self.assertIn("must not overlap", proc.stderr, f"{script_rel} TMPDIR={bad_tmpdir!r}: {proc.stderr!r}")

    def test_validate_secret_file_warns_loose_mode_and_hash_is_readonly(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        text = (repo_root / "scripts" / "configure-mail.sh").read_text(encoding="utf-8")
        start = text.index("validate_secret_file() {")
        end = text.index("\nactive_tmp=", start)
        func = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            mut_log = Path(tmp) / "mut.log"
            fake_python = bin_dir / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                f'export TEST_MUT_LOG="{mut_log}"\n'
                f'exec "{subprocess.sys.executable}" -c \'\n'
                "import os, sys\n"
                "real_fstat = os.fstat\n"
                "def fake_fstat(fd):\n"
                "    st = real_fstat(fd)\n"
                "    vals = list(st)\n"
                "    vals[4] = 0\n"
                "    if \"TEST_GID\" in os.environ:\n"
                "        vals[5] = int(os.environ[\"TEST_GID\"])\n"
                "    return os.stat_result(vals)\n"
                "os.fstat = fake_fstat\n"
                "def fake_fchown(fd, uid, gid):\n"
                "    with open(os.environ[\"TEST_MUT_LOG\"], \"a\", encoding=\"utf-8\") as log:\n"
                "        log.write(f\"fchown:{uid}:{gid}\\n\")\n"
                "os.fchown = fake_fchown\n"
                "real_fchmod = os.fchmod\n"
                "def fake_fchmod(fd, mode):\n"
                "    with open(os.environ[\"TEST_MUT_LOG\"], \"a\", encoding=\"utf-8\") as log:\n"
                "        log.write(f\"fchmod:{mode:04o}\\n\")\n"
                "    return real_fchmod(fd, mode)\n"
                "os.fchmod = fake_fchmod\n"
                "code = sys.stdin.read()\n"
                "sys.argv = [\"-\", *sys.argv[1:]]\n"
                "exec(compile(code, \"<stdin>\", \"exec\"), {\"__name__\": \"__main__\"})\n"
                "' \"${@:2}\"\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}

            sec = Path(tmp) / "pw"
            sec.write_bytes(b"Secret!~Pass123\n")
            sec.chmod(0o644)
            mut_log.write_text("", encoding="utf-8")

            # validate mode warns on 0444 and hardens to 0400 (not 0600)
            sec.chmod(0o444)
            mut_log.write_text("", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Warning:", proc.stderr)
            self.assertIn("0444", proc.stderr)
            self.assertIn("0400", proc.stderr)
            self.assertEqual(sec.stat().st_mode & 0o777, 0o400)
            self.assertEqual(mut_log.read_text(encoding="utf-8").splitlines(), ["fchown:0:0", "fchmod:0400"])

            # validate mode warns on 0440 and hardens to 0400 (not 0600)
            sec.chmod(0o440)
            mut_log.write_text("", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Warning:", proc.stderr)
            self.assertIn("0440", proc.stderr)
            self.assertIn("0400", proc.stderr)
            self.assertEqual(sec.stat().st_mode & 0o777, 0o400)
            self.assertEqual(mut_log.read_text(encoding="utf-8").splitlines(), ["fchown:0:0", "fchmod:0400"])

            # Already-compliant 0400 (gid 0) must NOT call fchown/fchmod or mutate ctime
            ctime_compliant = sec.stat().st_ctime_ns
            mut_log.write_text("", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                env={**env, "TEST_GID": "0"},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertEqual(mut_log.read_text(encoding="utf-8"), "")
            self.assertEqual(sec.stat().st_ctime_ns, ctime_compliant)

            # validate mode warns on 0644 and hardens to 0600 (0:0)
            sec.chmod(0o644)
            mut_log.write_text("", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Warning:", proc.stderr)
            self.assertIn("0644", proc.stderr)
            self.assertEqual(sec.stat().st_mode & 0o777, 0o600)
            self.assertEqual(mut_log.read_text(encoding="utf-8").splitlines(), ["fchown:0:0", "fchmod:0600"])

            # Already-compliant 0600 (gid 0) must NOT call fchown/fchmod or mutate ctime
            ctime_compliant = sec.stat().st_ctime_ns
            mut_log.write_text("", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                env={**env, "TEST_GID": "0"},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertEqual(mut_log.read_text(encoding="utf-8"), "")
            self.assertEqual(sec.stat().st_ctime_ns, ctime_compliant)

            # validate mode warns on non-root gid even when mode is 0600
            mut_log.write_text("", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                env={**env, "TEST_GID": "1000"},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Warning:", proc.stderr)
            self.assertIn("1000", proc.stderr)
            self.assertEqual(mut_log.read_text(encoding="utf-8").splitlines(), ["fchown:0:0", "fchmod:0600"])

            # --hash mode must NOT call fchown/fchmod or alter mode/ctime
            sec.chmod(0o644)
            ctime_before = sec.stat().st_ctime_ns
            mut_log.write_text("", encoding="utf-8")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1" --hash', "_", str(sec)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(proc.stdout.startswith("$6$"))
            self.assertEqual(mut_log.read_text(encoding="utf-8"), "")
            self.assertEqual(sec.stat().st_mode & 0o777, 0o644)
            self.assertEqual(sec.stat().st_ctime_ns, ctime_before)

    def test_is_pid_alive_proc_missing_fallback_and_minor_guards(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        for script_rel in (
            "scripts/backup-encrypted.sh",
            "scripts/verify-restore.sh",
            "scripts/configure-mail.sh",
            "docker/entrypoint.sh",
        ):
            text = (repo_root / script_rel).read_text(encoding="utf-8")
            self.assertIn('if [[ ! -e "/proc/self" ]]; then\n    return 0\n  fi', text, script_rel)

        compose = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("stop_grace_period: 20s", compose)

        entrypoint = (repo_root / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("cfg_pid=$!", entrypoint)
        self.assertIn('stop_pids+=("$dovecot_pid")', entrypoint)
        self.assertIn('stop_pids+=("$tor_pid")', entrypoint)

        conf = (repo_root / "scripts" / "configure-mail.sh").read_text(encoding="utf-8")
        self.assertIn('begin_atomic_file "$dist"', conf)
        self.assertIn('cp -a -- "$cfg" "$active_tmp"', conf)
        self.assertIn('mv -nT -- "$active_tmp" "$dist"', conf)
        self.assertIn('rm -f -- "$active_tmp"', conf)

        self.assertIn('if [[ -S /var/spool/postfix/private/auth && -n "$dovecot_pid" ]] && is_pid_alive "$dovecot_pid"; then', entrypoint)
        self.assertIn('rm -f -- /var/spool/postfix/private/auth', entrypoint)

        backup = (repo_root / "scripts" / "backup-encrypted.sh").read_text(encoding="utf-8")
        self.assertIn("kill_deadline = time.monotonic() + 1.0", backup)
        self.assertIn("for (( i=0; i<50; i++ )); do", backup)

        restore = (repo_root / "scripts" / "verify-restore.sh").read_text(encoding="utf-8")
        self.assertIn('if [[ -L "$path" || ! -f "$path" ]]; then', restore)
        self.assertIn('if [[ ! -L "$relative" && -f "$relative" ]]; then', restore)
        self.assertIn('[[ ! -L "$candidate" && -f "$candidate" ]] || continue', restore)

    def test_backup_stop_children_shared_kill_deadline(self) -> None:
        import time

        repo_root = Path(__file__).resolve().parent.parent
        text = (repo_root / "scripts" / "backup-encrypted.sh").read_text(encoding="utf-8")
        start = text.index("    def stop_children() -> None:")
        end = text.index("\n    def handle_signal(", start)
        snippet = "\n".join(line[4:] for line in text[start:end].splitlines())

        calls: list[tuple[str, str]] = []

        class FakeProc:
            def __init__(self, name: str) -> None:
                self.name = name
                self.killed = False

            def poll(self) -> int | None:
                return None

            def terminate(self) -> None:
                calls.append((self.name, "term"))

            def kill(self) -> None:
                self.killed = True
                calls.append((self.name, "kill"))

            def wait(self, timeout: float = 0.0) -> int:
                calls.append((self.name, f"wait:{self.killed}"))
                raise subprocess.TimeoutExpired(cmd=self.name, timeout=timeout)

        fake_now = [100.0]

        class FakeTime:
            @staticmethod
            def monotonic() -> float:
                fake_now[0] += 0.6
                return fake_now[0]

        ns = {
            "procs": [FakeProc("tar"), FakeProc("gpg")],
            "subprocess": subprocess,
            "time": FakeTime,
        }
        exec(compile(snippet, "<stop_children>", "exec"), ns)
        t0 = time.monotonic()
        ns["stop_children"]()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0)
        kill_indices = [i for i, (_, op) in enumerate(calls) if op == "kill"]
        wait_killed_indices = [i for i, (_, op) in enumerate(calls) if op == "wait:True"]
        self.assertEqual(len(kill_indices), 2)
        self.assertEqual(len(wait_killed_indices), 2)
        self.assertLess(max(kill_indices), min(wait_killed_indices))

    def test_verify_restore_default_backup_dir_rejects_passphrase_overlap(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        script = repo_root / "scripts" / "verify-restore.sh"
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fake.tar.gz.gpg"
            archive.write_bytes(b"placeholder")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TORMAIL_SECRETS_DIR": f"{tmp}/secrets",
                "TORMAIL_TOR_DIR": f"{tmp}/tor",
                "TORMAIL_VMAIL_DIR": f"{tmp}/vmail",
                "TORMAIL_BACKUP_PASSPHRASE_FILE": "/backup/secret-pass",
            }
            proc = subprocess.run(
                ["bash", str(script), str(archive)],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("must not overlap TORMAIL_BACKUP_DIR", proc.stderr)


if __name__ == "__main__":
    unittest.main()
