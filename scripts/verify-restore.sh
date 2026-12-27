#!/usr/bin/env bash
# Decrypt an encrypted Tormail backup into an isolated temporary directory and
# verify its files match the active configuration and Maildir contents.
# Does not overwrite any live files or restart any services.
set -euo pipefail
export LC_ALL=C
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
BACKUP_DIR="${TORMAIL_BACKUP_DIR:-}"
ACCOUNT_A="${TORMAIL_ACCOUNT_A:-user-a}"
ACCOUNT_B="${TORMAIL_ACCOUNT_B:-user-b}"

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

validate_account() {
  local name="$1"
  if [[ ! $name =~ ^[a-z0-9][a-z0-9._-]{0,31}$ ]]; then
    echo "Invalid account name: $name (use lowercase ASCII, digits, '.', '_', or '-')" >&2
    exit 1
  fi
  if [[ "$name" == "active-onion" || "$name" == "backup-passphrase" ]]; then
    echo "Reserved account name rejected: $name" >&2
    exit 1
  fi
}

validate_passphrase_file() {
  local file="$1"
  if [[ -L "$file" || ! -f "$file" || ! -s "$file" ]]; then
    echo "Missing, empty, or non-regular backup passphrase file: $file" >&2
    exit 1
  fi
  local pass_uid pass_mode
  pass_uid="$(stat -c '%u' -- "$file")"
  if [[ "$pass_uid" != "0" ]]; then
    echo "Passphrase file must be owned by root (uid 0), got uid $pass_uid: $file" >&2
    exit 1
  fi
  pass_mode="$(stat -c '%a' -- "$file")"
  if [[ "$pass_mode" != "600" && "$pass_mode" != "400" ]]; then
    echo "Insecure permissions on passphrase file ($pass_mode); expected 0600 or 0400: $file" >&2
    exit 1
  fi
  python3 - "$file" <<'PY'
import errno
import os
import stat
import sys

flags = os.O_RDONLY | os.O_NOFOLLOW
if hasattr(os, "O_NONBLOCK"):
    flags |= os.O_NONBLOCK
try:
    fd = os.open(sys.argv[1], flags)
except OSError as exc:
    if exc.errno == errno.ELOOP:
        raise SystemExit("Passphrase file must not be a symlink") from exc
    raise
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit("Passphrase file must be a regular file")
    if st.st_nlink != 1:
        raise SystemExit("Passphrase file must not have multiple hard links")
    if st.st_uid != 0:
        raise SystemExit(f"Passphrase file must be owned by root (uid 0), got uid {st.st_uid}")
    if stat.S_IMODE(st.st_mode) not in (0o600, 0o400):
        raise SystemExit(
            f"Insecure permissions on passphrase file ({stat.S_IMODE(st.st_mode):04o}); expected 0600 or 0400"
        )
    if st.st_size > 1024:
        raise SystemExit("Passphrase file must not exceed 1024 bytes")
except BaseException:
    os.close(fd)
    raise
with os.fdopen(fd, "rb") as fh:
    raw = fh.read(1025)
if len(raw) > 1024:
    raise SystemExit("Passphrase file must not exceed 1024 bytes")
if b"\x00" in raw:
    raise SystemExit("Passphrase file must not contain NUL bytes")
if b"\r" in raw:
    raise SystemExit("Passphrase file must use LF line endings (no CR bytes)")
if not raw.endswith(b"\n"):
    raise SystemExit("Passphrase file must end with a single LF newline")
body = raw[:-1]
if b"\n" in body or not body:
    raise SystemExit("Passphrase file must contain a single non-empty line")
try:
    text = body.decode("utf-8")
except UnicodeDecodeError as exc:
    raise SystemExit("Passphrase file must be valid UTF-8") from exc
if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text):
    raise SystemExit("Passphrase file must not contain control characters")
if not text.strip():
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
if [[ -n "$BACKUP_DIR" ]]; then
  validate_abs_path TORMAIL_BACKUP_DIR "$BACKUP_DIR"
fi
if [[ -n "${TMPDIR:-}" ]]; then
  validate_abs_path TMPDIR "$TMPDIR"
  tmpdir_real="$(realpath -m -- "$TMPDIR")"
  if [[ -L "$TMPDIR" || "$TMPDIR" != "$tmpdir_real" ]]; then
    echo "TMPDIR must not be a symlink or traverse symlinked parents; use the canonical path: $TMPDIR" >&2
    exit 1
  fi
fi

paths_overlap() {
  local a="$1" b="$2"
  [[ "$a" == "$b" || "$a" == "$b"/* || "$b" == "$a"/* ]]
}

secrets_real="$(realpath -m -- "$SECRETS_DIR")"
pass_real="$(realpath -m -- "$PASSPHRASE_FILE")"
tor_real="$(realpath -m -- "$TOR_DIR")"
vmail_real="$(realpath -m -- "$VMAIL_DIR")"
var_lib_tor_real="$(realpath -m -- /var/lib/tor)"
run_tor_real="$(realpath -m -- /run/tor)"
etc_postfix_real="$(realpath -m -- /etc/postfix)"
etc_dovecot_real="$(realpath -m -- /etc/dovecot)"
etc_tor_real="$(realpath -m -- /etc/tor)"

if [[ "$pass_real" == "$secrets_real/active-onion" ]]; then
  echo "TORMAIL_BACKUP_PASSPHRASE_FILE must not point to $SECRETS_DIR/active-onion" >&2
  exit 1
fi

for entry in "TORMAIL_ACCOUNT_A|$ACCOUNT_A" "TORMAIL_ACCOUNT_B|$ACCOUNT_B"; do
  acc_var="${entry%%|*}"
  acc_val="${entry#*|}"
  validate_account "$acc_val"
  acc_real="$(realpath -m -- "$secrets_real/$acc_val")"
  if [[ "$pass_real" == "$acc_real" ]]; then
    echo "TORMAIL_BACKUP_PASSPHRASE_FILE ($pass_real) must not point to active account secret ($acc_var)" >&2
    exit 1
  fi
done
if [[ "$ACCOUNT_A" == "$ACCOUNT_B" ]]; then
  echo "TORMAIL_ACCOUNT_A and TORMAIL_ACCOUNT_B must be different" >&2
  exit 1
fi

backup_real="$(realpath -m -- "${BACKUP_DIR:-/backup}")"
pass_forbidden_entries=(
  "TORMAIL_BACKUP_DIR|$backup_real"
  "TORMAIL_VMAIL_DIR|$vmail_real"
  "TORMAIL_TOR_DIR|$tor_real"
  "/var/lib/tor|$var_lib_tor_real"
  "/run/tor|$run_tor_real"
  "/run/tormail|$(realpath -m -- /run/tormail)"
  "/run/dovecot|$(realpath -m -- /run/dovecot)"
  "/etc/postfix|$etc_postfix_real"
  "/etc/dovecot|$etc_dovecot_real"
  "/etc/tor|$etc_tor_real"
)

for pass_forbidden in "${pass_forbidden_entries[@]}"; do
  fb_label="${pass_forbidden%%|*}"
  fb_path="${pass_forbidden#*|}"
  if paths_overlap "$pass_real" "$fb_path"; then
    echo "TORMAIL_BACKUP_PASSPHRASE_FILE ($pass_real) must not overlap $fb_label ($fb_path)" >&2
    exit 1
  fi
done

if [[ -n "${TMPDIR:-}" ]]; then
  for tmp_forbidden in \
    "TORMAIL_TOR_DIR|$tor_real" \
    "TORMAIL_VMAIL_DIR|$vmail_real" \
    "TORMAIL_SECRETS_DIR|$secrets_real" \
    "TORMAIL_BACKUP_DIR|$backup_real" \
    "/var/lib/tor|$var_lib_tor_real" \
    "/run/tor|$run_tor_real" \
    "/run/tormail|$(realpath -m -- /run/tormail)" \
    "/run/dovecot|$(realpath -m -- /run/dovecot)" \
    "/var/lib/postfix|$(realpath -m -- /var/lib/postfix)" \
    "/var/lib/dovecot|$(realpath -m -- /var/lib/dovecot)" \
    "/var/spool|$(realpath -m -- /var/spool)" \
    "/etc/postfix|$etc_postfix_real" \
    "/etc/dovecot|$etc_dovecot_real" \
    "/etc/tor|$etc_tor_real"; do
    fb_label="${tmp_forbidden%%|*}"
    fb_path="${tmp_forbidden#*|}"
    if paths_overlap "$tmpdir_real" "$fb_path"; then
      echo "TMPDIR ($tmpdir_real) must not overlap $fb_label ($fb_path)" >&2
      exit 1
    fi
  done
fi

if [[ -L "$TOR_DIR" || "$TOR_DIR" != "$tor_real" ]]; then
  echo "TORMAIL_TOR_DIR must not be a symlink or traverse symlinked parents; use the canonical path: $TOR_DIR" >&2
  exit 1
fi
if [[ -L "$VMAIL_DIR" || "$VMAIL_DIR" != "$vmail_real" ]]; then
  echo "TORMAIL_VMAIL_DIR must not be a symlink or traverse symlinked parents; use the canonical path: $VMAIL_DIR" >&2
  exit 1
fi
if [[ -L "$SECRETS_DIR" || "$SECRETS_DIR" != "$secrets_real" ]]; then
  echo "TORMAIL_SECRETS_DIR must not be a symlink or traverse symlinked parents; use the canonical path: $SECRETS_DIR" >&2
  exit 1
fi
if [[ -L "$PASSPHRASE_FILE" || "$PASSPHRASE_FILE" != "$pass_real" ]]; then
  echo "TORMAIL_BACKUP_PASSPHRASE_FILE must not be a symlink or traverse symlinked parents; use the canonical path: $PASSPHRASE_FILE" >&2
  exit 1
fi
if [[ -n "$BACKUP_DIR" && ( -L "$BACKUP_DIR" || "$BACKUP_DIR" != "$backup_real" ) ]]; then
  echo "TORMAIL_BACKUP_DIR must not be a symlink or traverse symlinked parents; use the canonical path: $BACKUP_DIR" >&2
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
  echo "Warning: /dev/shm unavailable or too small (${shm_free:-unknown} KB free, need >= ${min_kb} KB); falling back to $tmp_base" >&2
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
gpg_home=""
active_pid=""

is_pid_alive() {
  local pid="$1" stat_line="" state=""
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  kill -0 "$pid" >/dev/null 2>&1 || return 1
  if [[ ! -e "/proc/self" ]]; then
    return 0
  fi
  stat_line="$(cat -- "/proc/$pid/stat" 2>/dev/null)" || return 1
  stat_line="${stat_line##*) }"
  state="${stat_line%% *}"
  [[ -n "$state" && "$state" != "Z" && "$state" != "X" && "$state" != "x" ]]
}

cleanup() {
  trap '' TERM INT HUP
  if [[ -n "$gpg_home" ]]; then
    gpgconf --homedir "$gpg_home" --kill gpg-agent >/dev/null 2>&1 || true
    gpgconf --homedir "$gpg_home" --remove-socketdir >/dev/null 2>&1 || true
    gpg_home=""
  fi
  if [[ -n "$tmpdir" ]]; then
    rm -rf -- "$tmpdir"
    tmpdir=""
  fi
}

on_signal() {
  local code="$1" i
  trap - EXIT
  trap '' TERM INT HUP
  if [[ -n "$active_pid" ]]; then
    kill -TERM "$active_pid" 2>/dev/null || true
    for (( i=0; i<40; i++ )); do
      if ! is_pid_alive "$active_pid"; then
        break
      fi
      sleep 0.1
    done
    if is_pid_alive "$active_pid"; then
      kill -KILL "$active_pid" 2>/dev/null || true
    fi
    wait "$active_pid" 2>/dev/null || true
    active_pid=""
  fi
  cleanup
  exit "$code"
}

trap cleanup EXIT
trap 'on_signal 143' TERM
trap 'on_signal 130' INT
trap 'on_signal 129' HUP

gpg_home="$tmpdir/gnupg"
mkdir -m 0700 "$gpg_home"
tar_tmp="$tmpdir/archive.tar.gz"
extract_dir="$tmpdir/extracted"
mkdir -m 0700 "$extract_dir"

run_gpg_with_passphrase() {
  local pass_file="$1" ghome="$2" out_file="$3" enc_archive="$4"
  exec python3 - "$pass_file" "$ghome" "$out_file" "$enc_archive" <<'PY'
import errno
import os
import signal
import stat
import subprocess
import sys
import time


def open_and_validate_passphrase(path: str) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SystemExit("Passphrase file must not be a symlink") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit("Passphrase file must be a regular file")
        if st.st_nlink != 1:
            raise SystemExit("Passphrase file must not have multiple hard links")
        if st.st_uid != 0:
            raise SystemExit(f"Passphrase file must be owned by root (uid 0), got uid {st.st_uid}")
        if stat.S_IMODE(st.st_mode) not in (0o600, 0o400):
            raise SystemExit(
                f"Insecure permissions on passphrase file ({stat.S_IMODE(st.st_mode):04o}); expected 0600 or 0400"
            )
        if st.st_size > 1024:
            raise SystemExit("Passphrase file must not exceed 1024 bytes")
        chunks = bytearray()
        while len(chunks) <= 1024:
            chunk = os.read(fd, 1025 - len(chunks))
            if not chunk:
                break
            chunks.extend(chunk)
        raw = bytes(chunks)
        if len(raw) > 1024:
            raise SystemExit("Passphrase file must not exceed 1024 bytes")
        if b"\x00" in raw:
            raise SystemExit("Passphrase file must not contain NUL bytes")
        if b"\r" in raw:
            raise SystemExit("Passphrase file must use LF line endings (no CR bytes)")
        if not raw.endswith(b"\n"):
            raise SystemExit("Passphrase file must end with a single LF newline")
        body = raw[:-1]
        if b"\n" in body or not body:
            raise SystemExit("Passphrase file must contain a single non-empty line")
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SystemExit("Passphrase file must be valid UTF-8") from exc
        if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text):
            raise SystemExit("Passphrase file must not contain control characters")
        if not text.strip():
            raise SystemExit("Passphrase file must not be whitespace-only")
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise


def main() -> int:
    pass_file, ghome, out_file, enc_archive = sys.argv[1:]
    fd = open_and_validate_passphrase(pass_file)
    gpg_cmd = [
        "gpg",
        "--no-options",
        "--homedir",
        ghome,
        "--batch",
        "--pinentry-mode",
        "loopback",
        "--passphrase-fd",
        str(fd),
        "--no-symkey-cache",
        "--output",
        out_file,
        "--decrypt",
        "--",
        enc_archive,
    ]
    procs: list[subprocess.Popen[bytes]] = []
    interrupted_sig = 0

    def stop_children() -> None:
        for proc in procs:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
        deadline = time.monotonic() + 2.0
        for proc in procs:
            if proc.poll() is None:
                remaining = max(0.0, deadline - time.monotonic())
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass

    def handle_signal(signum: int, _frame: object) -> None:
        nonlocal interrupted_sig
        interrupted_sig = signum
        for proc in list(procs):
            if proc.returncode is None:
                try:
                    os.kill(proc.pid, signal.SIGTERM)
                except OSError:
                    pass

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, handle_signal)

    try:
        gpg_proc = subprocess.Popen(gpg_cmd, pass_fds=(fd,))
        procs.append(gpg_proc)
    except BaseException:
        stop_children()
        raise
    finally:
        os.close(fd)

    while True:
        if interrupted_sig:
            stop_children()
            return 128 + interrupted_sig
        try:
            rc = gpg_proc.wait(timeout=0.2)
            break
        except subprocess.TimeoutExpired:
            continue
    if interrupted_sig:
        stop_children()
        return 128 + interrupted_sig
    return rc if rc >= 0 else (128 + abs(rc))


raise SystemExit(main())
PY
}

printf 'Archive: %s\n' "$archive"
# Decrypt to a private temp file first so GPG finishes verifying integrity
# (MDC/AEAD) before tar parses any decrypted bytes.
set +e
run_gpg_with_passphrase "$PASSPHRASE_FILE" "$gpg_home" "$tar_tmp" "$archive" &
active_pid=$!
wait "$active_pid"
gpg_rc=$?
active_pid=""
set -e
if (( gpg_rc != 0 )); then
  exit "$gpg_rc"
fi
chmod 0600 "$tar_tmp"

# Reject path traversal, absolute paths, links, special device entries, and
# uncompressed sizes that would exceed available temp space (with headroom).
extract_free_kb="$(free_kb_for "$tmp_base" || true)"
if [[ ! "$extract_free_kb" =~ ^[0-9]+$ ]]; then
  echo "Unable to determine available free space in $tmp_base before extraction" >&2
  exit 1
fi
inspect_archive_safety() {
  exec python3 - "$1" "$2" <<'PY'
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
    while (member := tf.next()) is not None:
        tf.members.clear()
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
}

set +e
inspect_archive_safety "$tar_tmp" "$extract_free_kb" &
active_pid=$!
wait "$active_pid"
inspect_rc=$?
active_pid=""
set -e
if (( inspect_rc != 0 )); then
  exit "$inspect_rc"
fi

set +e
tar --no-same-owner --no-same-permissions -xzf "$tar_tmp" -C "$extract_dir" &
active_pid=$!
wait "$active_pid"
tar_rc=$?
active_pid=""
set -e
if (( tar_rc != 0 )); then
  exit "$tar_rc"
fi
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
  "Onion hostname|${TOR_DIR}/hostname" \
  "Onion public key|${TOR_DIR}/hs_ed25519_public_key" \
  "Onion private key|${TOR_DIR}/hs_ed25519_secret_key"; do
  opt_label="${opt_entry%%|*}"
  opt_path="${opt_entry#*|}"
  if [[ ! -L "$opt_path" && -f "$opt_path" ]]; then
    if [[ -L "$extract_dir$opt_path" || ! -f "$extract_dir$opt_path" ]]; then
      echo "Missing expected file in restored archive: $opt_label ($opt_path)" >&2
      exit 1
    fi
    pairs=("$opt_entry" "${pairs[@]}")
  fi
done

for entry in "${pairs[@]}"; do
  label="${entry%%|*}"
  path="${entry#*|}"
  if [[ -L "$path" || ! -f "$path" ]]; then
    echo "Missing or non-regular live file: $label ($path)" >&2
    exit 1
  fi
  if [[ -L "$extract_dir$path" || ! -f "$extract_dir$path" ]]; then
    echo "Missing or non-regular file in restored archive: $label ($path)" >&2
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
if [[ ! -L "$relative" && -f "$relative" ]]; then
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
    prev_dotglob="$(shopt -p dotglob || true)"
    prev_nullglob="$(shopt -p nullglob || true)"
    shopt -s dotglob nullglob
    for candidate in "$maildir_cur"/*; do
      [[ ! -L "$candidate" && -f "$candidate" ]] || continue
      cand_name="$(basename -- "$candidate")"
      if [[ "$cand_name" == "$base_id" || "$cand_name" == "${base_id}:2,"* ]]; then
        live_match="$candidate"
        break
      fi
    done
    eval "$prev_dotglob"
    eval "$prev_nullglob"
  fi
fi

if [[ -z "$live_match" ]]; then
  echo "Restored Maildir message not found on live filesystem: $relative" >&2
  exit 1
fi
if [[ -L "$live_match" || ! -f "$live_match" ]]; then
  echo "Live Maildir match must be a regular file (not a symlink): $live_match" >&2
  exit 1
fi

cmp -- "$live_match" "$message"
printf 'cmp OK: Maildir message (%s)\n' "${live_match}"
