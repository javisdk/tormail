#!/usr/bin/env bash
set -euo pipefail

TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
ENABLE_TOR="${TORMAIL_ENABLE_TOR:-true}"

# Verify Dovecot IMAP banner on loopback 143 and Postfix SMTP banner on loopback 587,
# confirm port 25 is NOT listening on any interface, and confirm mail/Tor ports are
# bound strictly to loopback.
python3 - <<'PY'
from pathlib import Path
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

def check_listeners() -> None:
    loopback_only_ports = {143, 587, 9050}
    forbidden_ports = {25}
    for proc_file, loopback_addrs in (
        ("/proc/net/tcp", {"0100007F"}),
        ("/proc/net/tcp6", {"00000000000000000000000001000000"}),
    ):
        p = Path(proc_file)
        if not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8").splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A":
                continue
            addr_hex, port_hex = parts[1].split(":")
            port = int(port_hex, 16)
            if port in forbidden_ports:
                raise SystemExit(f"Forbidden listener on port {port} ({proc_file})")
            if port in loopback_only_ports and addr_hex.upper() not in loopback_addrs:
                raise SystemExit(f"Port {port} bound to non-loopback address in {proc_file}")

check_listeners()
check_banner(587, b"220", "Postfix SMTP")
check_banner(143, b"* OK", "Dovecot IMAP")
check_closed(25)
PY

if [[ "$ENABLE_TOR" == "true" ]]; then
  pgrep -x tor >/dev/null || { echo "Tor process not running" >&2; exit 1; }
  [[ -s "$TOR_DIR/hostname" ]] || { echo "Missing onion hostname file" >&2; exit 1; }
fi
