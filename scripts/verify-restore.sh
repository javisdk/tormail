#!/usr/bin/env bash
# Decrypt an encrypted Tormail backup into an isolated temporary directory and
# verify its files match the active configuration and Maildir contents.
# Does not overwrite any live files or restart any services.
set -euo pipefail
umask 077

archive="${1:?Usage: verify-restore.sh <path-to-backup.tar.gz.gpg>}"
SECRETS_DIR="${TORMAIL_SECRETS_DIR:-/var/lib/tormail-secrets}"
PASSPHRASE_FILE="${TORMAIL_BACKUP_PASSPHRASE_FILE:-$SECRETS_DIR/backup-passphrase}"
TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
VMAIL_DIR="${TORMAIL_VMAIL_DIR:-/var/vmail}"

if [[ ! -f "$archive" ]]; then
  echo "Backup archive not found: $archive" >&2
  exit 1
fi
if [[ ! -s "$PASSPHRASE_FILE" ]]; then
  echo "Missing backup passphrase file: $PASSPHRASE_FILE" >&2
  exit 1
fi

tmp_base="/dev/shm"
if [[ ! -d "$tmp_base" || ! -w "$tmp_base" ]]; then
  tmp_base="${TMPDIR:-/tmp}"
fi
tmpdir="$(mktemp -d "$tmp_base/tormail-restore.XXXXXX")"
trap 'rm -rf -- "$tmpdir"' EXIT

printf 'Archive: %s\n' "$archive"
gpg --batch --pinentry-mode loopback --passphrase-fd 3 \
  --decrypt "$archive" 3<"$PASSPHRASE_FILE" |
  tar -xzf - -C "$tmpdir"

pairs=(
  "Postfix main config|/etc/postfix/main.cf"
  "Dovecot config|/etc/dovecot/dovecot.conf"
  "Mail accounts DB|/etc/dovecot/mail-accounts"
)

if [[ -f /etc/tor/torrc && -f "$tmpdir/etc/tor/torrc" ]]; then
  pairs=("Tor config|/etc/tor/torrc" "${pairs[@]}")
fi
if [[ -f "$TOR_DIR/hs_ed25519_secret_key" && -f "$tmpdir${TOR_DIR}/hs_ed25519_secret_key" ]]; then
  pairs=("Onion private key|${TOR_DIR}/hs_ed25519_secret_key" "${pairs[@]}")
fi

for entry in "${pairs[@]}"; do
  label="${entry%%|*}"
  path="${entry#*|}"
  cmp "$path" "$tmpdir$path"
  printf 'cmp OK: %s\n' "$label"
done

message="$(find "$tmpdir${VMAIL_DIR}" -path '*/Maildir/new/*' -type f -print -quit || true)"
if [[ -z "$message" ]]; then
  message="$(find "$tmpdir${VMAIL_DIR}" -path '*/Maildir/cur/*' -type f -print -quit || true)"
fi
if [[ -z "$message" ]]; then
  echo "No Maildir message found in restored archive" >&2
  exit 1
fi

relative="${message#"$tmpdir"}"
cmp "$relative" "$message"
printf 'cmp OK: Maildir message (%s)\n' "$relative"
