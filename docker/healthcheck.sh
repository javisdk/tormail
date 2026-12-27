#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
ENABLE_TOR="${TORMAIL_ENABLE_TOR:-true}"
ENABLE_SOCKS="${TORMAIL_ENABLE_SOCKS:-true}"

require_bool() {
  local label="$1" value="$2"
  if [[ "$value" != "true" && "$value" != "false" ]]; then
    echo "Invalid boolean for $label: expected 'true' or 'false'" >&2
    exit 1
  fi
}

require_bool TORMAIL_ENABLE_TOR "$ENABLE_TOR"
require_bool TORMAIL_ENABLE_SOCKS "$ENABLE_SOCKS"

# Verify Dovecot SASL socket exists for Postfix authentication.
if [[ ! -S /var/spool/postfix/private/auth ]]; then
  echo "Missing Dovecot SASL socket: /var/spool/postfix/private/auth" >&2
  exit 1
fi

# Verify Dovecot IMAP banner on loopback 143 and Postfix SMTP banner on loopback 587,
# confirm port 25 is NOT listening on any interface, confirm mail/Tor ports are
# bound strictly to loopback, and confirm SOCKS5 9050 is listening when enabled.
ENABLE_TOR="$ENABLE_TOR" ENABLE_SOCKS="$ENABLE_SOCKS" python3 - <<'PY'
import ipaddress
import os
from pathlib import Path
import socket
import sys

enable_tor = os.environ.get("ENABLE_TOR") == "true"
enable_socks = os.environ.get("ENABLE_SOCKS") == "true"

def is_loopback_hex(addr_hex: str, is_ipv6: bool) -> bool:
    raw = bytes.fromhex(addr_hex)
    if not is_ipv6:
        ip = ipaddress.IPv4Address(int.from_bytes(raw, sys.byteorder))
        return ip.is_loopback
    words = [raw[i : i + 4] for i in range(0, 16, 4)]
    if sys.byteorder == "little":
        words = [w[::-1] for w in words]
    ip6 = ipaddress.IPv6Address(b"".join(words))
    mapped = ip6.ipv4_mapped
    return mapped.is_loopback if mapped is not None else ip6.is_loopback

def check_banner(port: int, prefix: bytes, label: str, goodbye: bytes) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
        sock.settimeout(2)
        with sock.makefile("rb") as reader:
            data = reader.readline(256)
        try:
            sock.sendall(goodbye)
        except OSError:
            pass
        if not data.startswith(prefix):
            raise SystemExit(f"{label} on 127.0.0.1:{port} unexpected banner: {data!r}")

def check_closed(port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)
    try:
        if sock.connect_ex(("127.0.0.1", port)) == 0:
            raise SystemExit(f"Port {port} must remain closed")
    finally:
        sock.close()

def check_listeners() -> None:
    loopback_only_ports = {143, 587, 9050}
    forbidden_ports = {25}
    socks_loopback_listening = False
    for proc_file, is_ipv6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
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
            if port in loopback_only_ports:
                if not is_loopback_hex(addr_hex, is_ipv6):
                    raise SystemExit(f"Port {port} bound to non-loopback address in {proc_file}")
                if port == 9050:
                    socks_loopback_listening = True
    if enable_tor and enable_socks and not socks_loopback_listening:
        raise SystemExit("Tor SOCKS5 proxy must be listening on loopback port 9050")

check_listeners()
check_banner(587, b"220", "Postfix SMTP", b"QUIT\r\n")
check_banner(143, b"* OK", "Dovecot IMAP", b"a0 LOGOUT\r\n")
check_closed(25)
PY

if [[ "$ENABLE_TOR" == "true" ]]; then
  ps -eo comm=,stat= | awk '$1 == "tor" && $2 !~ /^Z/ { found=1 } END { exit !found }' || {
    echo "Tor process not running" >&2
    exit 1
  }
  [[ -s "$TOR_DIR/hostname" ]] || { echo "Missing onion hostname file" >&2; exit 1; }
fi
