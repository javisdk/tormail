#!/usr/bin/env bash
set -euo pipefail

TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
SECRETS_DIR="${TORMAIL_SECRETS_DIR:-/var/lib/tormail-secrets}"
VMAIL_DIR="${TORMAIL_VMAIL_DIR:-/var/vmail}"
BACKUP_DIR="${TORMAIL_BACKUP_DIR:-/backup}"
ENABLE_TOR="${TORMAIL_ENABLE_TOR:-true}"
ENABLE_SOCKS="${TORMAIL_ENABLE_SOCKS:-true}"

tor_pid=""

shutdown() {
  echo "Stopping Tormail services..."
  postfix stop >/dev/null 2>&1 || true
  if [[ -f /run/dovecot/master.pid ]]; then
    kill -TERM "$(cat /run/dovecot/master.pid)" >/dev/null 2>&1 || true
  fi
  if [[ -n "$tor_pid" ]] && kill -0 "$tor_pid" >/dev/null 2>&1; then
    kill -TERM "$tor_pid" >/dev/null 2>&1 || true
    wait "$tor_pid" >/dev/null 2>&1 || true
  fi
  exit 0
}

trap shutdown SIGTERM SIGINT

mkdir -p "$SECRETS_DIR" "$VMAIL_DIR" "$BACKUP_DIR"
chmod 0700 "$SECRETS_DIR" "$BACKUP_DIR"

if [[ "$ENABLE_TOR" == "true" ]]; then
  mkdir -p "$TOR_DIR" /var/lib/tor /run/tor
  chown -R debian-tor:debian-tor /var/lib/tor /run/tor
  chmod 0700 "$TOR_DIR"

  {
    echo "DataDirectory /var/lib/tor"
    echo "Log notice stdout"
    if [[ "$ENABLE_SOCKS" == "true" ]]; then
      echo "SocksPort 127.0.0.1:9050"
    else
      echo "SocksPort 0"
    fi
    echo "HiddenServiceDir $TOR_DIR"
    echo "HiddenServiceVersion 3"
    echo "HiddenServicePort 587 127.0.0.1:587"
    echo "HiddenServicePort 143 127.0.0.1:143"
  } > /etc/tor/torrc
  chmod 0644 /etc/tor/torrc

  su -s /bin/sh debian-tor -c "tor -f /etc/tor/torrc" &
  tor_pid=$!

  echo "Waiting for Tor v3 onion hostname generation..."
  for _ in $(seq 1 60); do
    if [[ -s "$TOR_DIR/hostname" ]]; then
      break
    fi
    if ! kill -0 "$tor_pid" >/dev/null 2>&1; then
      echo "Tor exited unexpectedly before generating hostname" >&2
      exit 1
    fi
    sleep 0.5
  done

  if [[ ! -s "$TOR_DIR/hostname" ]]; then
    echo "Timed out waiting for $TOR_DIR/hostname" >&2
    exit 1
  fi
else
  if [[ -z "${TORMAIL_ONION_DOMAIN:-}" ]]; then
    echo "TORMAIL_ENABLE_TOR=false requires TORMAIL_ONION_DOMAIN to be set (56 base32 chars + '.onion')" >&2
    exit 1
  fi
  echo "Tor daemon disabled (offline mode); using configured onion domain for local mail testing."
fi

TORMAIL_SKIP_SYSTEMCTL=true /opt/tormail/scripts/configure-mail.sh

# Ensure Maildir base directory is owned by vmail.
chown vmail:vmail "$VMAIL_DIR"
chmod 0700 "$VMAIL_DIR"

# Start Dovecot first so Postfix's SASL auth socket exists.
dovecot
for _ in $(seq 1 20); do
  if [[ -S /var/spool/postfix/private/auth ]]; then
    break
  fi
  sleep 0.25
done
if [[ ! -S /var/spool/postfix/private/auth ]]; then
  echo "Dovecot auth socket not created at /var/spool/postfix/private/auth" >&2
  exit 1
fi

postfix start
echo "Tormail services started (SMTP 127.0.0.1:587, IMAP 127.0.0.1:143, port 25 disabled)."

# Supervise processes cleanly.
while true; do
  if [[ "$ENABLE_TOR" == "true" ]] && ! kill -0 "$tor_pid" >/dev/null 2>&1; then
    echo "Tor process exited unexpectedly" >&2
    exit 1
  fi
  if [[ ! -f /run/dovecot/master.pid ]] || ! kill -0 "$(cat /run/dovecot/master.pid)" >/dev/null 2>&1; then
    echo "Dovecot process exited unexpectedly" >&2
    exit 1
  fi
  if ! postfix status >/dev/null 2>&1; then
    echo "Postfix process exited unexpectedly" >&2
    exit 1
  fi
  sleep 5 &
  wait $! || true
done
