#!/usr/bin/env python3
"""Verify Tormail SMTP submission (587) and IMAP (143) policy and delivery.

Uses only the Python standard library. Run as root (or a user with read access
to the configured secrets directory and onion hostname file).

Modes:
  direct  Connect to 127.0.0.1:587 and 127.0.0.1:143 (offline/CI verification)
  tor     Connect to <onion>:587 and <onion>:143 via a local Tor SOCKS5 proxy
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from email import policy as email_policy
from email.message import EmailMessage
from email.parser import BytesHeaderParser
import errno
import imaplib
import os
from pathlib import Path
import re
import smtplib
import socket
import stat
import struct
import time

ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion\Z")
TAG_RE = re.compile(r"^[A-Za-z0-9-]{1,40}\Z")
ACCOUNT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}\Z")
RESERVED_ACCOUNTS = frozenset({"active-onion", "backup-passphrase"})
DEFAULT_SUBJECT_PREFIX = "Tormail SMTP/IMAP verification"


def validate_onion(onion: str) -> str:
    cleaned = onion.strip()
    if not ONION_RE.match(cleaned):
        raise ValueError("Invalid v3 onion domain (expected 56 base32 characters + '.onion')")
    return cleaned


def validate_tag(tag: str) -> str:
    if not tag or not TAG_RE.match(tag):
        raise ValueError("Tag must be 1-40 ASCII letters, digits, or hyphens")
    return tag


def validate_account(account: str) -> str:
    if not account or not ACCOUNT_RE.match(account):
        raise ValueError("Invalid account name (expected lowercase ASCII, digits, '.', '_', or '-')")
    if account in RESERVED_ACCOUNTS:
        raise ValueError(f"Reserved account name rejected: {account}")
    return account


def load_password(path: Path) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Password file must not be a symlink: {path.name}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Password file must be a regular file: {path.name}")
        if st.st_size > 257:
            raise ValueError(f"Password file must not exceed 256 bytes: {path.name}")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        raw_bytes = fh.read(258)
    if len(raw_bytes) > 257:
        raise ValueError(f"Password file must not exceed 256 bytes: {path.name}")
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Password file must be valid UTF-8: {path.name}") from exc
    if "\x00" in raw:
        raise ValueError(f"Password file must not contain NUL bytes: {path.name}")
    if "\r" in raw:
        raise ValueError(f"Password file must not contain CR characters: {path.name}")
    body = raw[:-1] if raw.endswith("\n") else raw
    if len(body.encode("utf-8")) > 256:
        raise ValueError(f"Password file must not exceed 256 bytes: {path.name}")
    if "\n" in body or not body:
        raise ValueError(f"Password file must contain a single non-empty line: {path.name}")
    if any(ch.isspace() for ch in body):
        raise ValueError(f"Password file must not contain whitespace: {path.name}")
    if any(not (0x21 <= ord(ch) <= 0x7E) for ch in body):
        raise ValueError(f"Password file must contain only printable ASCII characters (0x21-0x7E): {path.name}")
    return body


def extract_subject_header(raw_header: bytes) -> str | None:
    parsed = BytesHeaderParser(policy=email_policy.default).parsebytes(raw_header)
    subject = parsed.get("Subject")
    if subject is None:
        return None
    return str(subject)


def format_smtp_detail(response: bytes) -> str:
    text = response.decode(errors="replace").strip()
    if ":" in text:
        return text.split(":", 1)[1].strip()
    return text


def build_subject(tag: str | None = None) -> str:
    if tag is None:
        return DEFAULT_SUBJECT_PREFIX
    return f"{DEFAULT_SUBJECT_PREFIX} {validate_tag(tag)}"


def build_socks5_connect_request(host: str, port: int) -> bytes:
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range: {port}")
    encoded = host.encode("ascii")
    if not (1 <= len(encoded) <= 255):
        raise ValueError("SOCKS5 hostname length must be between 1 and 255 bytes")
    return bytes.fromhex("05010003") + bytes([len(encoded)]) + encoded + struct.pack("!H", port)


def recv_exact(sock: socket.socket, size: int) -> bytes:
    parts = bytearray()
    while len(parts) < size:
        chunk = sock.recv(size - len(parts))
        if not chunk:
            raise ConnectionError("SOCKS5 proxy closed the connection unexpectedly")
        parts.extend(chunk)
    return bytes(parts)


def connect_socks5(
    target_host: str,
    target_port: int,
    socks_host: str = "127.0.0.1",
    socks_port: int = 9050,
    timeout: int = 55,
) -> socket.socket:
    sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
    try:
        # Greeting: SOCKS5, 1 auth method, no auth (0x00)
        sock.sendall(bytes.fromhex("050100"))
        if recv_exact(sock, 2) != bytes.fromhex("0500"):
            raise ConnectionError("SOCKS5 proxy rejected unauthenticated method")
        sock.sendall(build_socks5_connect_request(target_host, target_port))
        version, reply_code, _, atyp = recv_exact(sock, 4)
        if version != 5 or reply_code != 0:
            raise ConnectionError(f"Tor SOCKS5 error {reply_code} connecting to port {target_port}")
        if atyp == 3:
            addr_len = recv_exact(sock, 1)[0]
        elif atyp in (1, 4):
            addr_len = 4 if atyp == 1 else 16
        else:
            raise ConnectionError(f"Unsupported SOCKS5 address type: {atyp}")
        recv_exact(sock, addr_len + 2)
        return sock
    except BaseException:
        sock.close()
        raise


class TorSMTP(smtplib.SMTP):
    def __init__(self, host: str, port: int, socks_host: str, socks_port: int, timeout: int):
        self._socks_host = socks_host
        self._socks_port = socks_port
        super().__init__(host, port, timeout=timeout)

    def _get_socket(self, host: str, port: int, timeout: float):
        return connect_socks5(host, port, self._socks_host, self._socks_port, max(1, int(timeout)))


class TorIMAP4(imaplib.IMAP4):
    def __init__(self, host: str, port: int, socks_host: str, socks_port: int, timeout: int):
        self._socks_host = socks_host
        self._socks_port = socks_port
        self._conn_timeout = timeout
        super().__init__(host, port)

    def _create_socket(self, timeout=None):
        eff = self._conn_timeout if timeout is None else max(1, int(timeout))
        return connect_socks5(self.host, self.port, self._socks_host, self._socks_port, eff)


def expect_reject(smtp: smtplib.SMTP, sender: str, target: str, label: str, expected_code: int) -> None:
    smtp.rset()
    mail_code, _ = smtp.mail(sender)
    if mail_code != 250:
        raise AssertionError(f"{label}: expected MAIL FROM 250, got {mail_code}")
    code, response = smtp.rcpt(target)
    if code != expected_code:
        raise AssertionError(f"{label}: expected RCPT TO {expected_code}, got {code} ({response!r})")
    print(f"{label}: {code} {format_smtp_detail(response)}", flush=True)


def extract_fetched_subject(msg_data: object) -> str | None:
    if (
        not isinstance(msg_data, list)
        or not msg_data
        or not isinstance(msg_data[0], tuple)
        or len(msg_data[0]) < 2
        or not isinstance(msg_data[0][1], (bytes, bytearray))
    ):
        raise AssertionError("Unexpected IMAP FETCH response shape")
    return extract_subject_header(bytes(msg_data[0][1]))


def load_onion(onion_file: Path, env_onion: str | None, source_label: str = "TORMAIL_ONION_DOMAIN") -> str:
    if env_onion:
        if "\x00" in env_onion or any(ch.isspace() for ch in env_onion):
            raise ValueError(f"{source_label} must not contain whitespace or NUL bytes")
        return validate_onion(env_onion)
    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(onion_file, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Onion hostname file must not be a symlink: {onion_file.name}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Onion hostname file must be a regular file: {onion_file.name}")
        if st.st_size > 256:
            raise ValueError(f"Onion hostname file must not exceed 256 bytes: {onion_file.name}")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        raw_bytes = fh.read(257)
    if len(raw_bytes) > 256:
        raise ValueError(f"Onion hostname file must not exceed 256 bytes: {onion_file.name}")
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Onion hostname file must be valid UTF-8: {onion_file.name}") from exc
    if "\x00" in raw:
        raise ValueError(f"Onion hostname file must not contain NUL bytes: {onion_file.name}")
    if "\r" in raw:
        raise ValueError(f"Onion hostname file must not contain CR characters: {onion_file.name}")
    body = raw[:-1] if raw.endswith("\n") else raw
    if "\n" in body or not body:
        raise ValueError(f"Onion hostname file must contain a single non-empty line: {onion_file.name}")
    if any(ch.isspace() for ch in body):
        raise ValueError(f"Onion hostname file must not contain whitespace: {onion_file.name}")
    return validate_onion(body)


@contextmanager
def open_smtp(args: argparse.Namespace, onion: str):
    smtp = (
        TorSMTP(onion, 587, args.socks_host, args.socks_port, args.timeout)
        if args.mode == "tor"
        else smtplib.SMTP("127.0.0.1", 587, timeout=args.timeout)
    )
    try:
        yield smtp
    finally:
        try:
            smtp.quit()
        except Exception:
            try:
                smtp.close()
            except Exception:
                pass


@contextmanager
def open_imap(args: argparse.Namespace, onion: str):
    imap = (
        TorIMAP4(onion, 143, args.socks_host, args.socks_port, args.timeout)
        if args.mode == "tor"
        else imaplib.IMAP4("127.0.0.1", 143, timeout=args.timeout)
    )
    try:
        yield imap
    finally:
        try:
            imap.logout()
        except Exception:
            try:
                imap.shutdown()
            except Exception:
                pass


def run_verification(args: argparse.Namespace) -> None:
    if args.timeout < 1:
        raise ValueError("Timeout must be at least 1 second")
    if not (1 <= args.socks_port <= 65535):
        raise ValueError(f"SOCKS5 port out of range: {args.socks_port}")

    secrets_dir = Path(args.secrets_dir)
    onion_file = Path(args.onion_file)
    if args.onion_domain is not None:
        onion_source = "--onion-domain"
        env_onion: str | None = args.onion_domain
        if not env_onion:
            raise ValueError("--onion-domain must not be empty")
    else:
        onion_source = "TORMAIL_ONION_DOMAIN"
        env_onion = os.environ.get("TORMAIL_ONION_DOMAIN")
    onion = load_onion(onion_file, env_onion, onion_source)
    account_a = validate_account(args.account_a)
    account_b = validate_account(args.account_b)
    if account_a == account_b:
        raise ValueError("Account A and Account B must be different")

    addr_a = f"{account_a}@{onion}"
    addr_b = f"{account_b}@{onion}"
    pass_b = load_password(secrets_dir / account_b)
    subject = build_subject(args.tag)

    route_label = f"Tor SOCKS5 ({args.socks_host}:{args.socks_port})" if args.mode == "tor" else "direct loopback"

    if args.action == "send":
        pass_a = load_password(secrets_dir / account_a)
        with open_smtp(args, onion) as smtp:
            smtp.ehlo()
            print(f"SMTP 587 ({route_label}): connected", flush=True)
            expect_reject(smtp, addr_a, addr_b, "Unauthenticated send", 554)
            expect_reject(
                smtp,
                addr_a,
                f"nonexistent@{onion}",
                "Unauthenticated unknown recipient",
                554,
            )
            smtp.rset()
            login_code, _ = smtp.login(addr_a, pass_a)
            if login_code != 235:
                raise AssertionError(f"Expected SASL login code 235, got {login_code}")
            print("SASL auth (account A): 235 authenticated", flush=True)
            expect_reject(smtp, addr_a, "external@example.invalid", "External domain relay", 554)
            expect_reject(smtp, addr_a, f"nonexistent@{onion}", "Unknown local recipient", 550)
            smtp.rset()
            null_code, null_resp = smtp.mail("<>")
            if null_code == 250:
                null_rcpt_code, null_resp = smtp.rcpt(addr_b)
                if null_rcpt_code != 554:
                    raise AssertionError(
                        f"Null sender: expected 554, got {null_rcpt_code} ({null_resp!r})"
                    )
            elif null_code != 554:
                raise AssertionError(f"Null sender: expected 554, got {null_code} ({null_resp!r})")
            print(f"Null sender (MAIL FROM:<>): 554 {format_smtp_detail(null_resp)}", flush=True)
            smtp.rset()
            if smtp.mail(addr_b)[0] != 250:
                raise AssertionError("MAIL FROM rejected unexpectedly during spoof check")
            spoof_code, _ = smtp.rcpt(addr_a)
            if spoof_code != 553:
                raise AssertionError(f"Expected 553 sender mismatch, got {spoof_code}")
            print("Mismatched sender identity: 553 rejected", flush=True)
            smtp.rset()
            msg = EmailMessage()
            msg["From"] = addr_a
            msg["To"] = addr_b
            msg["Subject"] = subject
            msg.set_content("Verification message delivered locally by Postfix.")
            refused = smtp.send_message(msg)
            if refused:
                raise AssertionError(f"Unexpected refused recipients: {refused}")
            print("Message A -> B: accepted by SMTP", flush=True)

    with open_imap(args, onion) as imap:
        status, _ = imap.login(addr_b, pass_b)
        if status != "OK":
            raise AssertionError(f"IMAP login failed: {status}")
        matched_subject: str | None = None
        for attempt in range(15):
            sel_status, _ = imap.select(readonly=True)
            if sel_status != "OK":
                raise AssertionError(f"IMAP select failed: {sel_status}")
            s_status, data = imap.search(None, "SUBJECT", f'"{subject}"')
            if s_status == "OK" and data and data[0]:
                for msg_id in reversed(data[0].split()):
                    f_status, msg_data = imap.fetch(msg_id, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
                    if f_status != "OK":
                        raise AssertionError(f"IMAP fetch failed: {f_status}")
                    fetched_subject = extract_fetched_subject(msg_data)
                    if fetched_subject == subject:
                        matched_subject = fetched_subject
                        break
                if matched_subject is not None:
                    break
            if attempt < 14:
                time.sleep(1)
        if matched_subject is None:
            raise RuntimeError(f"Verification message not found in INBOX (exact subject: {subject})")
        print(f"IMAP 143 ({route_label}): authenticated; subject verified in INBOX", flush=True)
        print(f"Verified subject: {matched_subject}", flush=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify Tormail SMTP and IMAP services.")
    parser.add_argument("action", choices=("send", "read"), help="Send+verify or only read existing message")
    parser.add_argument("--tag", default=None, help="Optional ASCII tag appended to message subject (1-40 chars)")
    parser.add_argument("--mode", choices=("direct", "tor"), default="direct", help="Loopback or Tor SOCKS5")
    parser.add_argument("--socks-host", default="127.0.0.1", help="Tor SOCKS5 host (tor mode)")
    parser.add_argument("--socks-port", type=int, default=9050, help="Tor SOCKS5 port (tor mode)")
    parser.add_argument("--timeout", type=int, default=55, help="Socket timeout in seconds")
    parser.add_argument(
        "--onion-file",
        default=(os.environ.get("TORMAIL_TOR_DIR") or "/var/lib/tor/tormail") + "/hostname",
        help="Path to Tor hidden service hostname file",
    )
    parser.add_argument("--onion-domain", default=None, help="Explicit onion domain (overrides file)")
    parser.add_argument(
        "--secrets-dir",
        default=os.environ.get("TORMAIL_SECRETS_DIR") or "/var/lib/tormail-secrets",
        help="Directory holding per-account password files",
    )
    parser.add_argument("--account-a", default=os.environ.get("TORMAIL_ACCOUNT_A") or "user-a")
    parser.add_argument("--account-b", default=os.environ.get("TORMAIL_ACCOUNT_B") or "user-b")
    return parser.parse_args(argv)


if __name__ == "__main__":
    run_verification(parse_args())
