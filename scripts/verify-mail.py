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
from email.message import EmailMessage
import imaplib
import os
from pathlib import Path
import re
import smtplib
import socket
import struct
import time

ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion\Z")
TAG_RE = re.compile(r"^[A-Za-z0-9-]+\Z")
ACCOUNT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}\Z")
DEFAULT_SUBJECT_PREFIX = "Tormail SMTP/IMAP verification"


def validate_onion(onion: str) -> str:
    cleaned = onion.strip()
    if not ONION_RE.match(cleaned):
        raise ValueError("Invalid v3 onion domain (expected 56 base32 characters + '.onion')")
    return cleaned


def validate_tag(tag: str) -> str:
    if not tag or not TAG_RE.match(tag):
        raise ValueError("Tag must contain only ASCII letters, digits, and hyphens")
    return tag


def validate_account(account: str) -> str:
    if not account or not ACCOUNT_RE.match(account):
        raise ValueError("Invalid account name (expected lowercase ASCII, digits, '.', '_', or '-')")
    return account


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
        eff = self._conn_timeout if timeout is None else int(timeout)
        return connect_socks5(self.host, self.port, self._socks_host, self._socks_port, eff)


def expect_reject(smtp: smtplib.SMTP, sender: str, target: str, label: str, expected_code: int) -> None:
    smtp.rset()
    mail_code, _ = smtp.mail(sender)
    if mail_code != 250:
        raise AssertionError(f"{label}: expected MAIL FROM 250, got {mail_code}")
    code, response = smtp.rcpt(target)
    if code != expected_code:
        raise AssertionError(f"{label}: expected RCPT TO {expected_code}, got {code} ({response!r})")
    detail = response.decode(errors="replace").split(":")[-1].strip()
    print(f"{label}: {code} {detail}", flush=True)


def load_onion(onion_file: Path, env_onion: str | None) -> str:
    if env_onion:
        return validate_onion(env_onion)
    return validate_onion(onion_file.read_text(encoding="utf-8"))


def open_smtp(args: argparse.Namespace, onion: str) -> smtplib.SMTP:
    if args.mode == "tor":
        return TorSMTP(onion, 587, args.socks_host, args.socks_port, args.timeout)
    return smtplib.SMTP("127.0.0.1", 587, timeout=args.timeout)


def open_imap(args: argparse.Namespace, onion: str) -> imaplib.IMAP4:
    if args.mode == "tor":
        return TorIMAP4(onion, 143, args.socks_host, args.socks_port, args.timeout)
    return imaplib.IMAP4("127.0.0.1", 143, timeout=args.timeout)


def run_verification(args: argparse.Namespace) -> None:
    if args.timeout < 1:
        raise ValueError("Timeout must be at least 1 second")
    if not (1 <= args.socks_port <= 65535):
        raise ValueError(f"SOCKS5 port out of range: {args.socks_port}")

    secrets_dir = Path(args.secrets_dir)
    onion_file = Path(args.onion_file)
    onion = load_onion(onion_file, args.onion_domain or os.environ.get("TORMAIL_ONION_DOMAIN"))
    account_a = validate_account(args.account_a)
    account_b = validate_account(args.account_b)

    addr_a = f"{account_a}@{onion}"
    addr_b = f"{account_b}@{onion}"
    pass_a = (secrets_dir / account_a).read_text(encoding="utf-8").strip()
    pass_b = (secrets_dir / account_b).read_text(encoding="utf-8").strip()
    if not pass_a or not pass_b:
        raise ValueError("Account password file must not be empty")
    subject = build_subject(args.tag)

    route_label = f"Tor SOCKS5 ({args.socks_host}:{args.socks_port})" if args.mode == "tor" else "direct loopback"

    if args.action == "send":
        with open_smtp(args, onion) as smtp:
            smtp.ehlo()
            print(f"SMTP 587 ({route_label}): connected", flush=True)
            expect_reject(smtp, addr_a, addr_b, "Unauthenticated send", 554)
            smtp.rset()
            login_code, _ = smtp.login(addr_a, pass_a)
            if login_code != 235:
                raise AssertionError(f"Expected SASL login code 235, got {login_code}")
            print("SASL auth (account A): 235 authenticated", flush=True)
            expect_reject(smtp, addr_a, "external@example.invalid", "External domain relay", 554)
            expect_reject(smtp, addr_a, f"nonexistent@{onion}", "Unknown local recipient", 550)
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
        found = None
        for _ in range(15):
            sel_status, _ = imap.select(readonly=True)
            if sel_status != "OK":
                raise AssertionError(f"IMAP select failed: {sel_status}")
            s_status, data = imap.search(None, "SUBJECT", f'"{subject}"')
            if s_status == "OK" and data and data[0]:
                found = data[0].split()[-1]
                break
            time.sleep(1)
        if found is None:
            raise RuntimeError(f"Verification message not found in INBOX (subject: {subject})")
        f_status, msg_data = imap.fetch(found, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        if f_status != "OK" or subject.encode("ascii") not in msg_data[0][1]:
            raise AssertionError("Fetched header did not contain expected subject")
        print(f"IMAP 143 ({route_label}): authenticated; subject verified in INBOX", flush=True)
        print(f"Verified subject: {subject}", flush=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify Tormail SMTP and IMAP services.")
    parser.add_argument("action", choices=("send", "read"), help="Send+verify or only read existing message")
    parser.add_argument("--tag", default=None, help="Optional ASCII tag appended to message subject")
    parser.add_argument("--mode", choices=("direct", "tor"), default="direct", help="Loopback or Tor SOCKS5")
    parser.add_argument("--socks-host", default="127.0.0.1", help="Tor SOCKS5 host (tor mode)")
    parser.add_argument("--socks-port", type=int, default=9050, help="Tor SOCKS5 port (tor mode)")
    parser.add_argument("--timeout", type=int, default=55, help="Socket timeout in seconds")
    parser.add_argument(
        "--onion-file",
        default=os.environ.get("TORMAIL_TOR_DIR", "/var/lib/tor/tormail") + "/hostname",
        help="Path to Tor hidden service hostname file",
    )
    parser.add_argument("--onion-domain", default=None, help="Explicit onion domain (overrides file)")
    parser.add_argument(
        "--secrets-dir",
        default=os.environ.get("TORMAIL_SECRETS_DIR", "/var/lib/tormail-secrets"),
        help="Directory holding per-account password files",
    )
    parser.add_argument("--account-a", default=os.environ.get("TORMAIL_ACCOUNT_A", "user-a"))
    parser.add_argument("--account-b", default=os.environ.get("TORMAIL_ACCOUNT_B", "user-b"))
    return parser.parse_args(argv)


if __name__ == "__main__":
    run_verification(parse_args())
