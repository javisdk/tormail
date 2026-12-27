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
            ):
                p.write_bytes(bad_content.encode("utf-8"))
                with self.assertRaises(ValueError, msg=f"Should reject {bad_content!r}"):
                    verify_mail.load_password(p)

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
            sec = Path(tmp) / "pw"
            sec.write_bytes((b"a" * 1023) + b"\n")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"1024-byte secret should pass: {proc.stderr!r}")
            sec.write_bytes((b"a" * 1024) + b"\n")
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'{func}\nvalidate_secret_file "$1"', "_", str(sec)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, "1025-byte secret should fail")
            self.assertIn("must not exceed 1024 bytes", proc.stderr)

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

    def test_load_password_rejects_oversized_invalid_utf8_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / "pw"
            pw.write_bytes((b"a" * 1023) + b"\n")
            self.assertEqual(verify_mail.load_password(pw), "a" * 1023)

            pw.write_bytes((b"a" * 1024) + b"\n")
            with self.assertRaises(ValueError, msg="1025-byte password should fail"):
                verify_mail.load_password(pw)

            pw.write_bytes(b"\xff\xfe\n")
            with self.assertRaises(ValueError, msg="invalid UTF-8 password should raise ValueError"):
                verify_mail.load_password(pw)

            pw_dir = Path(tmp) / "pw-dir"
            pw_dir.mkdir()
            with self.assertRaises(ValueError, msg="directory password path should raise ValueError"):
                verify_mail.load_password(pw_dir)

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


if __name__ == "__main__":
    unittest.main()
