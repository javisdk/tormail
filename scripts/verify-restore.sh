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

validate_abs_path() {
  local label="$1" value="$2"
  if [[ "$value" != /* || "$value" == *$'\n'* || "$value" == *$'\r'* || "$value" == *"/../"* || "$value" == */.. ]]; then
    echo "Invalid absolute path for $label" >&2
    exit 1
  fi
}

validate_abs_path TORMAIL_SECRETS_DIR "$SECRETS_DIR"
validate_abs_path TORMAIL_BACKUP_PASSPHRASE_FILE "$PASSPHRASE_FILE"
validate_abs_path TORMAIL_TOR_DIR "$TOR_DIR"
validate_abs_path TORMAIL_VMAIL_DIR "$VMAIL_DIR"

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
tar_tmp="$tmpdir/archive.tar.gz"
extract_dir="$tmpdir/extracted"
mkdir -m 0700 "$extract_dir"

printf 'Archive: %s\n' "$archive"
# Decrypt to a private temp file first so GPG finishes verifying integrity
# (MDC/AEAD) before tar parses any decrypted bytes.
gpg --batch --pinentry-mode loopback --passphrase-fd 3 --no-symkey-cache \
  --output "$tar_tmp" --decrypt -- "$archive" 3<"$PASSPHRASE_FILE"
chmod 0600 "$tar_tmp"

# Reject path traversal, absolute paths, links, and special device entries.
python3 - "$tar_tmp" <<'PY'
from pathlib import PurePosixPath
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:gz") as tf:
    for member in tf.getmembers():
        if member.name.startswith("/"):
            raise SystemExit(f"Unsafe absolute archive member: {member.name!r}")
        if ".." in PurePosixPath(member.name).parts:
            raise SystemExit(f"Unsafe path traversal member: {member.name!r}")
        if not (member.isreg() or member.isdir()):
            raise SystemExit(f"Disallowed non-regular archive member: {member.name!r}")
PY

tar --no-same-owner --no-same-permissions -xzf "$tar_tmp" -C "$extract_dir"
rm -f -- "$tar_tmp"

pairs=(
  "Postfix main config|/etc/postfix/main.cf"
  "Dovecot config|/etc/dovecot/dovecot.conf"
  "Mail accounts DB|/etc/dovecot/mail-accounts"
)

if [[ -f /etc/tor/torrc && -f "$extract_dir/etc/tor/torrc" ]]; then
  pairs=("Tor config|/etc/tor/torrc" "${pairs[@]}")
fi
if [[ -f "$TOR_DIR/hs_ed25519_secret_key" && -f "$extract_dir${TOR_DIR}/hs_ed25519_secret_key" ]]; then
  pairs=("Onion private key|${TOR_DIR}/hs_ed25519_secret_key" "${pairs[@]}")
fi

for entry in "${pairs[@]}"; do
  label="${entry%%|*}"
  path="${entry#*|}"
  cmp -- "$path" "$extract_dir$path"
  printf 'cmp OK: %s\n' "$label"
done

message="$(find "$extract_dir${VMAIL_DIR}" -path '*/Maildir/new/*' -type f -print -quit || true)"
if [[ -z "$message" ]]; then
  message="$(find "$extract_dir${VMAIL_DIR}" -path '*/Maildir/cur/*' -type f -print -quit || true)"
fi
if [[ -z "$message" ]]; then
  echo "No Maildir message found in restored archive" >&2
  exit 1
fi

relative="${message#"$extract_dir"}"
cmp -- "$relative" "$message"
printf 'cmp OK: Maildir message (%s)\n' "$relative"
