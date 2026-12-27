#!/usr/bin/env bash
# Decrypt an encrypted Tormail backup into an isolated temporary directory and
# verify its files match the active configuration and Maildir contents.
# Does not overwrite any live files or restart any services.
set -euo pipefail
umask 077

require_message=false
archive=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --require-message)
      require_message=true
      shift
      ;;
    -h|--help)
      echo "Usage: verify-restore.sh [--require-message] <path-to-backup.tar.gz.gpg>" >&2
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "Unknown option: $1" >&2
      echo "Usage: verify-restore.sh [--require-message] <path-to-backup.tar.gz.gpg>" >&2
      exit 1
      ;;
    *)
      if [[ -n "$archive" ]]; then
        echo "Unexpected extra argument: $1" >&2
        exit 1
      fi
      archive="$1"
      shift
      ;;
  esac
done

if [[ $# -gt 0 ]]; then
  if [[ -n "$archive" || $# -gt 1 ]]; then
    echo "Usage: verify-restore.sh [--require-message] <path-to-backup.tar.gz.gpg>" >&2
    exit 1
  fi
  archive="$1"
fi

if [[ -z "$archive" ]]; then
  echo "Usage: verify-restore.sh [--require-message] <path-to-backup.tar.gz.gpg>" >&2
  exit 1
fi

SECRETS_DIR="${TORMAIL_SECRETS_DIR:-/var/lib/tormail-secrets}"
PASSPHRASE_FILE="${TORMAIL_BACKUP_PASSPHRASE_FILE:-$SECRETS_DIR/backup-passphrase}"
TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
VMAIL_DIR="${TORMAIL_VMAIL_DIR:-/var/vmail}"

validate_abs_path() {
  local label="$1" value="$2"
  if [[ -z "$value" \
     || "$value" != /* \
     || "$value" == "/" \
     || "$value" == *//* \
     || "$value" == */ \
     || "$value" == *$'\n'* \
     || "$value" == *$'\r'* \
     || "$value" == *"/../"* \
     || "$value" == */.. \
     || "$value" == *"/./"* \
     || "$value" == */. \
     || ! "$value" =~ ^/[A-Za-z0-9._/@:+-]+$ ]]; then
    echo "Invalid absolute path for $label" >&2
    exit 1
  fi
}

validate_passphrase_file() {
  local file="$1"
  if [[ -L "$file" || ! -f "$file" || ! -s "$file" ]]; then
    echo "Missing, empty, or non-regular backup passphrase file: $file" >&2
    exit 1
  fi
  local pass_mode
  pass_mode="$(stat -c '%a' -- "$file")"
  if [[ "$pass_mode" != "600" && "$pass_mode" != "400" ]]; then
    echo "Insecure permissions on passphrase file ($pass_mode); expected 0600 or 0400: $file" >&2
    exit 1
  fi
  python3 - "$file" <<'PY'
import sys

with open(sys.argv[1], "rb") as fh:
    raw = fh.read()
if b"\x00" in raw:
    raise SystemExit("Passphrase file must not contain NUL bytes")
if b"\r" in raw:
    raise SystemExit("Passphrase file must use LF line endings (no CR bytes)")
if not raw.endswith(b"\n"):
    raise SystemExit("Passphrase file must end with a single LF newline")
body = raw[:-1]
if b"\n" in body or not body:
    raise SystemExit("Passphrase file must contain a single non-empty line")
if not body.strip():
    raise SystemExit("Passphrase file must not be whitespace-only")
PY
}

validate_abs_path TORMAIL_SECRETS_DIR "$SECRETS_DIR"
validate_abs_path TORMAIL_BACKUP_PASSPHRASE_FILE "$PASSPHRASE_FILE"
validate_abs_path TORMAIL_TOR_DIR "$TOR_DIR"
validate_abs_path TORMAIL_VMAIL_DIR "$VMAIL_DIR"
if [[ "$VMAIL_DIR" == *%* ]]; then
  echo "Invalid TORMAIL_VMAIL_DIR: must not contain '%'" >&2
  exit 1
fi

secrets_real="$(realpath -m -- "$SECRETS_DIR")"
pass_real="$(realpath -m -- "$PASSPHRASE_FILE")"
if [[ "$pass_real" == "$secrets_real/active-onion" ]]; then
  echo "TORMAIL_BACKUP_PASSPHRASE_FILE must not point to $SECRETS_DIR/active-onion" >&2
  exit 1
fi

if [[ ! -f "$archive" ]]; then
  echo "Backup archive not found: $archive" >&2
  exit 1
fi
validate_passphrase_file "$PASSPHRASE_FILE"

archive_bytes="$(stat -L -c '%s' -- "$archive")"
archive_kb=$(( (archive_bytes + 1023) / 1024 ))
min_kb=$(( archive_kb * 3 ))
if (( min_kb < 16384 )); then
  min_kb=16384
fi

free_kb_for() {
  local dir="$1" avail=""
  avail="$(df -k --output=avail -- "$dir" 2>/dev/null | awk 'NR==2 {print $1}' || true)"
  if [[ "$avail" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$avail"
    return 0
  fi
  df -Pk -- "$dir" 2>/dev/null | awk 'NR==2 {print $4}'
}

tmp_base="/dev/shm"
shm_free="$(free_kb_for "$tmp_base" || true)"
if [[ ! -d "$tmp_base" || ! -w "$tmp_base" || ! "$shm_free" =~ ^[0-9]+$ ]] || (( shm_free < min_kb )); then
  tmp_base="${TMPDIR:-/tmp}"
  fallback_free="$(free_kb_for "$tmp_base" || true)"
  if [[ ! -d "$tmp_base" || ! -w "$tmp_base" || ! "$fallback_free" =~ ^[0-9]+$ ]]; then
    echo "Unable to determine free space in fallback directory: $tmp_base" >&2
    exit 1
  fi
  if (( fallback_free < min_kb )); then
    echo "Insufficient free space in $tmp_base (${fallback_free} KB available, need >= ${min_kb} KB)" >&2
    exit 1
  fi
fi

tmpdir="$(mktemp -d -p "$tmp_base" tormail-restore.XXXXXX)"
chmod 0700 "$tmpdir"
trap 'rm -rf -- "$tmpdir"' EXIT
gpg_home="$tmpdir/gnupg"
mkdir -m 0700 "$gpg_home"
tar_tmp="$tmpdir/archive.tar.gz"
extract_dir="$tmpdir/extracted"
mkdir -m 0700 "$extract_dir"

printf 'Archive: %s\n' "$archive"
# Decrypt to a private temp file first so GPG finishes verifying integrity
# (MDC/AEAD) before tar parses any decrypted bytes.
gpg --no-options --homedir "$gpg_home" --batch --pinentry-mode loopback \
  --passphrase-fd 3 --no-symkey-cache \
  --output "$tar_tmp" --decrypt -- "$archive" 3<"$PASSPHRASE_FILE"
chmod 0600 "$tar_tmp"

# Reject path traversal, absolute paths, links, special device entries, and
# uncompressed sizes that would exceed available temp space (with headroom).
extract_free_kb="$(free_kb_for "$tmp_base" || true)"
if [[ ! "$extract_free_kb" =~ ^[0-9]+$ ]]; then
  echo "Unable to determine available free space in $tmp_base before extraction" >&2
  exit 1
fi
python3 - "$tar_tmp" "$extract_free_kb" <<'PY'
from pathlib import PurePosixPath
import sys
import tarfile

avail_bytes = int(sys.argv[2]) * 1024
headroom = max(4 * 1024 * 1024, avail_bytes // 10)
max_total_bytes = avail_bytes - headroom
if max_total_bytes <= 0:
    raise SystemExit(
        f"Insufficient free space headroom for extraction ({avail_bytes} bytes available)"
    )

total_bytes = 0
with tarfile.open(sys.argv[1], "r:gz") as tf:
    for member in tf:
        if member.name.startswith("/"):
            raise SystemExit(f"Unsafe absolute archive member: {member.name!r}")
        if ".." in PurePosixPath(member.name).parts:
            raise SystemExit(f"Unsafe path traversal member: {member.name!r}")
        if not (member.isreg() or member.isdir()):
            raise SystemExit(f"Disallowed non-regular archive member: {member.name!r}")
        if member.size < 0:
            raise SystemExit(f"Negative size for archive member: {member.name!r}")
        if member.isreg() and member.size > 0:
            entry_bytes = ((member.size + 4095) // 4096) * 4096
        else:
            entry_bytes = 4096
        total_bytes += entry_bytes
        if total_bytes > max_total_bytes:
            raise SystemExit(
                f"Uncompressed archive size exceeds safe temp space limit "
                f"(> {max_total_bytes} bytes, available {avail_bytes} bytes)"
            )
PY

tar --no-same-owner --no-same-permissions -xzf "$tar_tmp" -C "$extract_dir"
rm -f -- "$tar_tmp"

pairs=(
  "Postfix main config|/etc/postfix/main.cf"
  "Postfix master config|/etc/postfix/master.cf"
  "Postfix virtual_mailboxes|/etc/postfix/virtual_mailboxes"
  "Postfix sender_logins|/etc/postfix/sender_logins"
  "Dovecot config|/etc/dovecot/dovecot.conf"
  "Mail accounts DB|/etc/dovecot/mail-accounts"
)

for opt_entry in \
  "Postfix sender_access|/etc/postfix/sender_access" \
  "Tor config|/etc/tor/torrc" \
  "Onion private key|${TOR_DIR}/hs_ed25519_secret_key"; do
  opt_label="${opt_entry%%|*}"
  opt_path="${opt_entry#*|}"
  if [[ -f "$opt_path" ]]; then
    if [[ ! -f "$extract_dir$opt_path" ]]; then
      echo "Missing expected file in restored archive: $opt_label ($opt_path)" >&2
      exit 1
    fi
    pairs=("$opt_entry" "${pairs[@]}")
  fi
done

for entry in "${pairs[@]}"; do
  label="${entry%%|*}"
  path="${entry#*|}"
  if [[ ! -f "$extract_dir$path" ]]; then
    echo "Missing required file in restored archive: $label ($path)" >&2
    exit 1
  fi
  cmp -- "$path" "$extract_dir$path"
  printf 'cmp OK: %s\n' "$label"
done

if [[ ! -d "$extract_dir${VMAIL_DIR}" ]]; then
  echo "Missing Maildir base directory in restored archive: ${VMAIL_DIR}" >&2
  exit 1
fi

message="$(find "$extract_dir${VMAIL_DIR}" -path '*/Maildir/new/*' -type f -print -quit || true)"
if [[ -z "$message" ]]; then
  message="$(find "$extract_dir${VMAIL_DIR}" -path '*/Maildir/cur/*' -type f -print -quit || true)"
fi
if [[ -z "$message" ]]; then
  if [[ "$require_message" == "true" ]]; then
    echo "No Maildir message found in restored archive" >&2
    exit 1
  fi
  echo "Warning: no Maildir messages found in restored archive (skipping Maildir cmp)" >&2
  exit 0
fi

relative="${message#"$extract_dir"}"
live_match=""
if [[ -f "$relative" ]]; then
  live_match="$relative"
else
  msg_name="$(basename -- "$relative")"
  base_id="${msg_name%%:*}"
  msg_dir="$(dirname -- "$relative")"
  case "$msg_dir" in
    */Maildir/new) maildir_cur="$(dirname -- "$msg_dir")/cur" ;;
    */Maildir/cur) maildir_cur="$msg_dir" ;;
    *) maildir_cur="" ;;
  esac
  if [[ -n "$maildir_cur" && -d "$maildir_cur" ]]; then
    for candidate in "$maildir_cur"/*; do
      [[ -f "$candidate" ]] || continue
      cand_name="$(basename -- "$candidate")"
      if [[ "$cand_name" == "$base_id" || "$cand_name" == "${base_id}:2,"* ]]; then
        live_match="$candidate"
        break
      fi
    done
  fi
fi

if [[ -z "$live_match" ]]; then
  echo "Restored Maildir message not found on live filesystem: $relative" >&2
  exit 1
fi

cmp -- "$live_match" "$message"
printf 'cmp OK: Maildir message (%s)\n' "${live_match}"
