#!/usr/bin/env bash
# Create an AES-256 symmetric GPG-encrypted archive of Tormail state and configs.
# Run as root. Store a copy of the archive AND the passphrase off-host separately.
set -euo pipefail
export LC_ALL=C
umask 077

BACKUP_DIR="${TORMAIL_BACKUP_DIR:-/backup}"
SECRETS_DIR="${TORMAIL_SECRETS_DIR:-/var/lib/tormail-secrets}"
PASSPHRASE_FILE="${TORMAIL_BACKUP_PASSPHRASE_FILE:-$SECRETS_DIR/backup-passphrase}"
TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
VMAIL_DIR="${TORMAIL_VMAIL_DIR:-/var/vmail}"
ACCOUNT_A="${TORMAIL_ACCOUNT_A:-user-a}"
ACCOUNT_B="${TORMAIL_ACCOUNT_B:-user-b}"
REQUIRE_MOUNT="${TORMAIL_REQUIRE_BACKUP_MOUNT:-true}"
LOCK_DIR="/run/tormail"
LOCK_FILE="$LOCK_DIR/backup.lock"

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

require_bool() {
  local label="$1" value="$2"
  if [[ "$value" != "true" && "$value" != "false" ]]; then
    echo "Invalid boolean for $label: expected 'true' or 'false'" >&2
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

validate_abs_path TORMAIL_BACKUP_DIR "$BACKUP_DIR"
validate_abs_path TORMAIL_SECRETS_DIR "$SECRETS_DIR"
validate_abs_path TORMAIL_BACKUP_PASSPHRASE_FILE "$PASSPHRASE_FILE"
validate_abs_path TORMAIL_TOR_DIR "$TOR_DIR"
validate_abs_path TORMAIL_VMAIL_DIR "$VMAIL_DIR"
if [[ "$VMAIL_DIR" == *%* ]]; then
  echo "Invalid TORMAIL_VMAIL_DIR: must not contain '%'" >&2
  exit 1
fi
if [[ -n "${TMPDIR:-}" ]]; then
  validate_abs_path TMPDIR "$TMPDIR"
  tmpdir_real="$(realpath -m -- "$TMPDIR")"
  if [[ -L "$TMPDIR" || "$TMPDIR" != "$tmpdir_real" ]]; then
    echo "TMPDIR must not be a symlink or traverse symlinked parents; use the canonical path: $TMPDIR" >&2
    exit 1
  fi
fi
require_bool TORMAIL_REQUIRE_BACKUP_MOUNT "$REQUIRE_MOUNT"

paths_overlap() {
  local a="$1" b="$2"
  [[ "$a" == "$b" || "$a" == "$b"/* || "$b" == "$a"/* ]]
}

backup_real="$(realpath -m -- "$BACKUP_DIR")"
secrets_real="$(realpath -m -- "$SECRETS_DIR")"
pass_real="$(realpath -m -- "$PASSPHRASE_FILE")"
vmail_real="$(realpath -m -- "$VMAIL_DIR")"
tor_real="$(realpath -m -- "$TOR_DIR")"
var_lib_tor_real="$(realpath -m -- /var/lib/tor)"
run_tor_real="$(realpath -m -- /run/tor)"
etc_postfix_real="$(realpath -m -- /etc/postfix)"
etc_dovecot_real="$(realpath -m -- /etc/dovecot)"
etc_tor_real="$(realpath -m -- /etc/tor)"

dirs=(
  "TORMAIL_BACKUP_DIR|$backup_real"
  "TORMAIL_SECRETS_DIR|$secrets_real"
  "TORMAIL_VMAIL_DIR|$vmail_real"
  "TORMAIL_TOR_DIR|$tor_real"
)

for sys_dir in /var /var/lib /run /tmp /root /opt /home; do
  for entry in "${dirs[@]}"; do
    entry_label="${entry%%|*}"
    entry_path="${entry#*|}"
    if [[ "$entry_path" == "$sys_dir" ]]; then
      echo "Refusing unsafe system directory for $entry_label: $entry_path" >&2
      exit 1
    fi
  done
done

for sys_tree in /etc /usr /bin /sbin /lib /lib64 /boot /dev /proc /sys /opt/tormail /var/spool /run/tormail /run/dovecot /var/lib/postfix /var/lib/dovecot; do
  for entry in "${dirs[@]}"; do
    entry_label="${entry%%|*}"
    entry_path="${entry#*|}"
    if [[ "$entry_path" == "$sys_tree" || "$entry_path" == "$sys_tree"/* ]]; then
      echo "Refusing unsafe system directory for $entry_label: $entry_path" >&2
      exit 1
    fi
  done
done

if [[ "$tor_real" == "$var_lib_tor_real" || "$var_lib_tor_real" == "$tor_real"/* ]]; then
  echo "Directory overlap rejected between TORMAIL_TOR_DIR ($tor_real) and /var/lib/tor ($var_lib_tor_real)" >&2
  exit 1
fi

if paths_overlap "$tor_real" "$run_tor_real"; then
  echo "Directory overlap rejected between TORMAIL_TOR_DIR ($tor_real) and /run/tor ($run_tor_real)" >&2
  exit 1
fi

for (( i=0; i<${#dirs[@]}; i++ )); do
  a_label="${dirs[i]%%|*}"
  a_path="${dirs[i]#*|}"
  for (( j=i+1; j<${#dirs[@]}; j++ )); do
    b_label="${dirs[j]%%|*}"
    b_path="${dirs[j]#*|}"
    if paths_overlap "$a_path" "$b_path"; then
      echo "$a_label ($a_path) must not equal or be inside or contain $b_label ($b_path)" >&2
      exit 1
    fi
  done
done

for tor_entry in "/var/lib/tor|$var_lib_tor_real" "/run/tor|$run_tor_real"; do
  tor_label="${tor_entry%%|*}"
  tor_path="${tor_entry#*|}"
  for data_entry in \
    "TORMAIL_SECRETS_DIR|$secrets_real" \
    "TORMAIL_VMAIL_DIR|$vmail_real" \
    "TORMAIL_BACKUP_DIR|$backup_real"; do
    data_label="${data_entry%%|*}"
    data_path="${data_entry#*|}"
    if paths_overlap "$tor_path" "$data_path"; then
      echo "Directory overlap rejected between $tor_label ($tor_path) and $data_label ($data_path)" >&2
      exit 1
    fi
  done
done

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

for pass_forbidden in \
  "TORMAIL_BACKUP_DIR|$backup_real" \
  "TORMAIL_VMAIL_DIR|$vmail_real" \
  "TORMAIL_TOR_DIR|$tor_real" \
  "/var/lib/tor|$var_lib_tor_real" \
  "/run/tor|$run_tor_real" \
  "/run/tormail|$(realpath -m -- /run/tormail)" \
  "/run/dovecot|$(realpath -m -- /run/dovecot)" \
  "/etc/postfix|$etc_postfix_real" \
  "/etc/dovecot|$etc_dovecot_real" \
  "/etc/tor|$etc_tor_real"; do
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
if [[ -L "$BACKUP_DIR" || "$BACKUP_DIR" != "$backup_real" ]]; then
  echo "TORMAIL_BACKUP_DIR must not be a symlink or traverse symlinked parents; use the canonical path: $BACKUP_DIR" >&2
  exit 1
fi
if [[ -L "$PASSPHRASE_FILE" || "$PASSPHRASE_FILE" != "$pass_real" ]]; then
  echo "TORMAIL_BACKUP_PASSPHRASE_FILE must not be a symlink or traverse symlinked parents; use the canonical path: $PASSPHRASE_FILE" >&2
  exit 1
fi

if [[ "$REQUIRE_MOUNT" == "true" ]]; then
  mountpoint -q "$BACKUP_DIR" || {
    echo "Backup directory is not a mount point: $BACKUP_DIR" >&2
    exit 1
  }
else
  mkdir -p "$BACKUP_DIR"
  chmod 0700 "$BACKUP_DIR"
fi

if [[ -L "$LOCK_DIR" ]]; then
  echo "Refusing symlinked lock directory: $LOCK_DIR" >&2
  exit 1
fi
install -d -o root -g root -m 0700 "$LOCK_DIR"
if [[ -L "$LOCK_FILE" ]]; then
  echo "Refusing symlinked lock file: $LOCK_FILE" >&2
  exit 1
fi
if [[ -e "$LOCK_FILE" && ! -f "$LOCK_FILE" ]]; then
  echo "Refusing non-regular lock file: $LOCK_FILE" >&2
  exit 1
fi
exec 8>"$LOCK_FILE"
flock -n 8 || {
  echo "Another backup is already running" >&2
  exit 1
}

validate_passphrase_file "$PASSPHRASE_FILE"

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

if [[ ! -L /etc/postfix/sender_access && -f /etc/postfix/sender_access ]]; then
  items=(etc/postfix/sender_access "${items[@]}")
fi
if [[ ! -L /etc/tor/torrc && -f /etc/tor/torrc ]]; then
  items=(etc/tor/torrc "${items[@]}")
fi
if [[ ! -L "$TOR_DIR" && -d "$TOR_DIR" ]]; then
  items=("$tor_rel" "${items[@]}")
fi

suffix="$(openssl rand -hex 3)"
dest="$BACKUP_DIR/tormail-$(date -u +%Y%m%dT%H%M%SZ)-${suffix}.tar.gz.gpg"
if [[ -e "$dest" || -L "$dest" ]]; then
  echo "Backup destination already exists: $dest" >&2
  exit 1
fi
tmp=""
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
  if [[ -n "$tmp" ]]; then
    rm -f -- "$tmp"
    tmp=""
  fi
  if [[ -n "$gpg_home" ]]; then
    gpgconf --homedir "$gpg_home" --kill gpg-agent >/dev/null 2>&1 || true
    gpgconf --homedir "$gpg_home" --remove-socketdir >/dev/null 2>&1 || true
    rm -rf -- "$gpg_home"
    gpg_home=""
  fi
}

on_signal() {
  local code="$1" i
  trap - EXIT
  trap '' TERM INT HUP
  if [[ -n "$active_pid" ]]; then
    kill -TERM "$active_pid" 2>/dev/null || true
    for (( i=0; i<50; i++ )); do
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

tmp="$(mktemp "$BACKUP_DIR/.tormail-XXXXXX")"
gpg_home="$(mktemp -d -p "${TMPDIR:-/tmp}" tormail-gnupg.XXXXXX)"
chmod 0700 "$gpg_home"

run_tar_and_gpg_with_passphrase() {
  local pass_file="$1" ghome="$2" out_file="$3"
  shift 3
  if [[ "${1:-}" == "--" ]]; then
    shift
  fi
  exec python3 - "$pass_file" "$ghome" "$out_file" -- "$@" <<'PY'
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
    pass_file, ghome, out_file, sep, *items = sys.argv[1:]
    if sep != "--" or not items:
        raise SystemExit("Invalid arguments to backup runner")
    fd = open_and_validate_passphrase(pass_file)
    gpg_cmd = [
        "gpg",
        "--no-options",
        "--homedir",
        ghome,
        "--batch",
        "--yes",
        "--pinentry-mode",
        "loopback",
        "--passphrase-fd",
        str(fd),
        "--no-symkey-cache",
        "--symmetric",
        "--cipher-algo",
        "AES256",
        "--s2k-digest-algo",
        "SHA512",
        "--s2k-mode",
        "3",
        "--s2k-count",
        "65011712",
        "--output",
        out_file,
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
                    pass
        still_alive = [proc for proc in procs if proc.poll() is None]
        for proc in still_alive:
            try:
                proc.kill()
            except OSError:
                pass
        kill_deadline = time.monotonic() + 1.0
        for proc in still_alive:
            remaining = max(0.0, kill_deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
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

    def wait_proc(proc: subprocess.Popen[bytes]) -> int:
        while True:
            if interrupted_sig:
                stop_children()
                return proc.returncode if proc.returncode is not None else (128 + interrupted_sig)
            try:
                return proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                continue

    tar_proc: subprocess.Popen[bytes] | None = None
    gpg_proc: subprocess.Popen[bytes] | None = None
    try:
        tar_proc = subprocess.Popen(
            ["tar", "-C", "/", "-czf", "-", "--", *items],
            stdout=subprocess.PIPE,
        )
        procs.append(tar_proc)
        if interrupted_sig:
            stop_children()
            return 128 + interrupted_sig
        gpg_proc = subprocess.Popen(
            gpg_cmd,
            stdin=tar_proc.stdout,
            pass_fds=(fd,),
        )
        procs.append(gpg_proc)
    except BaseException:
        stop_children()
        raise
    finally:
        if tar_proc is not None and tar_proc.stdout is not None:
            tar_proc.stdout.close()
        os.close(fd)

    if interrupted_sig:
        stop_children()
        return 128 + interrupted_sig
    gpg_rc = wait_proc(gpg_proc)
    if interrupted_sig:
        stop_children()
        return 128 + interrupted_sig
    if gpg_rc != 0 and tar_proc.poll() is None:
        stop_children()
    tar_rc = wait_proc(tar_proc)
    if interrupted_sig:
        stop_children()
        return 128 + interrupted_sig

    if gpg_rc != 0:
        print(f"gpg encryption failed with exit code {gpg_rc}", file=sys.stderr)
        return gpg_rc if gpg_rc > 0 else (128 + abs(gpg_rc))
    if tar_rc < 0:
        print(f"tar terminated by signal {abs(tar_rc)}", file=sys.stderr)
        return 128 + abs(tar_rc)
    if tar_rc >= 2:
        print(f"tar failed with exit code {tar_rc}", file=sys.stderr)
        return tar_rc
    if tar_rc == 1:
        print("Warning: tar reported files changed while reading (exit 1); continuing", file=sys.stderr)
    return 0


raise SystemExit(main())
PY
}

set +e
run_tar_and_gpg_with_passphrase "$PASSPHRASE_FILE" "$gpg_home" "$tmp" -- "${items[@]}" &
active_pid=$!
wait "$active_pid"
rc=$?
active_pid=""
set -e

if (( rc != 0 )); then
  exit "$rc"
fi

chmod 0600 "$tmp"
if ! mv -nT -- "$tmp" "$dest"; then
  echo "Failed to finalize backup destination without overwriting: $dest" >&2
  exit 1
fi
if [[ -e "$tmp" ]]; then
  echo "Refusing to overwrite existing backup destination: $dest" >&2
  exit 1
fi
tmp=""
printf '%s\n' "$dest"
