#!/usr/bin/env bash
set -euo pipefail

TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
ENABLE_TOR="${TORMAIL_ENABLE_TOR:-true}"

# Verify Dovecot IMAP banner on loopback 143 and Postfix SMTP banner on loopback 587,
# and confirm port 25 is NOT listening.
python3 - <<'PY'
import socket

def check_banner(port: int, prefix: bytes, label: str) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        data = sock.recv(256)
        if not data.startswith(prefix):
            raise SystemExit(f"{label} on 127.0.0.1:{port} unexpected banner: {data!r}")

def check_closed(port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)
    try:
        if sock.connect_ex(("127.0.0.1", port)) == 0:
            raise SystemExit(f"Port {port} must remain closed")
    finally:
        sock.close()

check_banner(587, b"220", "Postfix SMTP")
check_banner(143, b"* OK", "Dovecot IMAP")
check_closed(25)
PY

if [[ "$ENABLE_TOR" == "true" ]]; then
  pgrep -x tor >/dev/null || { echo "Tor process not running" >&2; exit 1; }
  [[ -s "$TOR_DIR/hostname" ]] || { echo "Missing onion hostname file" >&2; exit 1; }
fi
