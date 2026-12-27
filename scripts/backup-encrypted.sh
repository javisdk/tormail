#!/usr/bin/env bash
# Create an AES-256 symmetric GPG-encrypted archive of Tormail state and configs.
# Run as root. Store a copy of the archive AND the passphrase off-host separately.
set -euo pipefail
umask 077

BACKUP_DIR="${TORMAIL_BACKUP_DIR:-/backup}"
SECRETS_DIR="${TORMAIL_SECRETS_DIR:-/var/lib/tormail-secrets}"
PASSPHRASE_FILE="${TORMAIL_BACKUP_PASSPHRASE_FILE:-$SECRETS_DIR/backup-passphrase}"
TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
VMAIL_DIR="${TORMAIL_VMAIL_DIR:-/var/vmail}"
REQUIRE_MOUNT="${TORMAIL_REQUIRE_BACKUP_MOUNT:-true}"
LOCK_FILE="/run/lock/tormail-backup.lock"

if [[ "$REQUIRE_MOUNT" == "true" ]]; then
  mountpoint -q "$BACKUP_DIR" || {
    echo "Backup directory is not a mount point: $BACKUP_DIR" >&2
    exit 1
  }
else
  mkdir -p "$BACKUP_DIR"
fi

mkdir -p "$(dirname "$LOCK_FILE")"
exec 8>"$LOCK_FILE"
flock -n 8 || {
  echo "Another backup is already running" >&2
  exit 1
}

if [[ ! -s "$PASSPHRASE_FILE" ]]; then
  echo "Missing backup passphrase file: $PASSPHRASE_FILE" >&2
  exit 1
fi

tor_rel="${TOR_DIR#/}"
vmail_rel="${VMAIL_DIR#/}"

items=(
  etc/postfix/main.cf
  etc/postfix/master.cf
  etc/postfix/virtual_mailboxes
  etc/postfix/sender_logins
  etc/dovecot/dovecot.conf
  etc/dovecot/mail-accounts
  "$vmail_rel"
)

if [[ -f /etc/tor/torrc ]]; then
  items=(etc/tor/torrc "${items[@]}")
fi
if [[ -d "$TOR_DIR" ]]; then
  items=("$tor_rel" "${items[@]}")
fi

dest="$BACKUP_DIR/tormail-$(date -u +%Y%m%dT%H%M%SZ).tar.gz.gpg"
tmp="$(mktemp "$BACKUP_DIR/.tormail-XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT

tar -C / -czf - "${items[@]}" |
  gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
    --symmetric --cipher-algo AES256 --output "$tmp" 3<"$PASSPHRASE_FILE"

mv -T -- "$tmp" "$dest"
printf '%s\n' "$dest"
