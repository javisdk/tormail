#!/usr/bin/env bash
# Configure Postfix (SMTP submission on 127.0.0.1:587) and Dovecot (IMAP on 127.0.0.1:143)
# for a single-server Tor onion mail instance.
#
# Run as root on Debian 13+, Ubuntu 25.10+/26.04+, Fedora/RHEL-family, or Arch Linux
# with Postfix 3.10+ and Dovecot 2.4+ installed (uses Dovecot 2.4 configuration syntax).
set -euo pipefail
export LC_ALL=C
umask 077

TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
SECRETS_DIR="${TORMAIL_SECRETS_DIR:-/var/lib/tormail-secrets}"
PASSPHRASE_FILE="${TORMAIL_BACKUP_PASSPHRASE_FILE:-$SECRETS_DIR/backup-passphrase}"
VMAIL_DIR="${TORMAIL_VMAIL_DIR:-/var/vmail}"
MAIL_HOSTNAME="${TORMAIL_HOSTNAME:-tormail.internal}"
ACCOUNT_A="${TORMAIL_ACCOUNT_A:-user-a}"
ACCOUNT_B="${TORMAIL_ACCOUNT_B:-user-b}"
SKIP_SYSTEMCTL="${TORMAIL_SKIP_SYSTEMCTL:-false}"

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

require_bool() {
  local label="$1" value="$2"
  if [[ "$value" != "true" && "$value" != "false" ]]; then
    echo "Invalid boolean for $label: expected 'true' or 'false'" >&2
    exit 1
  fi
}

ensure_dir_with_parents() {
  local dir="$1" owner="$2" group="$3" mode="$4"
  local parent
  parent="$(dirname -- "$dir")"
  if [[ "$parent" != "/" && ! -d "$parent" ]]; then
    (umask 022 && mkdir -p -- "$parent")
  fi
  install -d -o "$owner" -g "$group" -m "$mode" -- "$dir"
}

validate_abs_path TORMAIL_TOR_DIR "$TOR_DIR"
validate_abs_path TORMAIL_SECRETS_DIR "$SECRETS_DIR"
validate_abs_path TORMAIL_BACKUP_PASSPHRASE_FILE "$PASSPHRASE_FILE"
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
require_bool TORMAIL_SKIP_SYSTEMCTL "$SKIP_SYSTEMCTL"

paths_overlap() {
  local a="$1" b="$2"
  [[ "$a" == "$b" || "$a" == "$b"/* || "$b" == "$a"/* ]]
}

tor_real="$(realpath -m -- "$TOR_DIR")"
var_lib_tor_real="$(realpath -m -- /var/lib/tor)"
run_tor_real="$(realpath -m -- /run/tor)"
secrets_real="$(realpath -m -- "$SECRETS_DIR")"
pass_real="$(realpath -m -- "$PASSPHRASE_FILE")"
vmail_real="$(realpath -m -- "$VMAIL_DIR")"

dirs=(
  "TORMAIL_TOR_DIR|$tor_real"
  "TORMAIL_SECRETS_DIR|$secrets_real"
  "TORMAIL_VMAIL_DIR|$vmail_real"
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
      echo "Directory overlap rejected between $a_label ($a_path) and $b_label ($b_path)" >&2
      exit 1
    fi
  done
done

for tor_entry in "/var/lib/tor|$var_lib_tor_real" "/run/tor|$run_tor_real"; do
  tor_label="${tor_entry%%|*}"
  tor_path="${tor_entry#*|}"
  for data_entry in \
    "TORMAIL_SECRETS_DIR|$secrets_real" \
    "TORMAIL_VMAIL_DIR|$vmail_real"; do
    data_label="${data_entry%%|*}"
    data_path="${data_entry#*|}"
    if paths_overlap "$tor_path" "$data_path"; then
      echo "Directory overlap rejected between $tor_label ($tor_path) and $data_label ($data_path)" >&2
      exit 1
    fi
  done
done

if [[ -n "${TMPDIR:-}" ]]; then
  backup_dir_for_tmp="${TORMAIL_BACKUP_DIR:-/backup}"
  if [[ -n "${TORMAIL_BACKUP_DIR:-}" ]]; then
    validate_abs_path TORMAIL_BACKUP_DIR "$TORMAIL_BACKUP_DIR"
  fi
  backup_real_for_tmp="$(realpath -m -- "$backup_dir_for_tmp")"
  for tmp_forbidden in \
    "TORMAIL_TOR_DIR|$tor_real" \
    "TORMAIL_VMAIL_DIR|$vmail_real" \
    "TORMAIL_SECRETS_DIR|$secrets_real" \
    "TORMAIL_BACKUP_DIR|$backup_real_for_tmp" \
    "/var/lib/tor|$var_lib_tor_real" \
    "/run/tor|$run_tor_real" \
    "/run/tormail|$(realpath -m -- /run/tormail)" \
    "/run/dovecot|$(realpath -m -- /run/dovecot)" \
    "/var/lib/postfix|$(realpath -m -- /var/lib/postfix)" \
    "/var/lib/dovecot|$(realpath -m -- /var/lib/dovecot)" \
    "/var/spool|$(realpath -m -- /var/spool)" \
    "/etc/postfix|$(realpath -m -- /etc/postfix)" \
    "/etc/dovecot|$(realpath -m -- /etc/dovecot)" \
    "/etc/tor|$(realpath -m -- /etc/tor)"; do
    fb_label="${tmp_forbidden%%|*}"
    fb_path="${tmp_forbidden#*|}"
    if paths_overlap "$tmpdir_real" "$fb_path"; then
      echo "TMPDIR ($tmpdir_real) must not overlap $fb_label ($fb_path)" >&2
      exit 1
    fi
  done
fi

validate_hostname() {
  local host="$1" label
  if [[ -z "$host" \
     || "$host" == *$'\n'* \
     || "$host" == *$'\r'* \
     || ${#host} -gt 253 \
     || "$host" == .* \
     || "$host" == *. \
     || "$host" == *..* ]]; then
    echo "Invalid TORMAIL_HOSTNAME: $host" >&2
    exit 1
  fi
  local IFS='.'
  local -a labels
  read -r -a labels <<< "$host"
  for label in "${labels[@]}"; do
    if [[ ! "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]]; then
      echo "Invalid TORMAIL_HOSTNAME: $host" >&2
      exit 1
    fi
  done
}

validate_hostname "$MAIL_HOSTNAME"

if [[ "$pass_real" == "$secrets_real/active-onion" ]]; then
  echo "TORMAIL_BACKUP_PASSPHRASE_FILE must not point to $SECRETS_DIR/active-onion" >&2
  exit 1
fi

validate_account "$ACCOUNT_A"
validate_account "$ACCOUNT_B"
if [[ "$ACCOUNT_A" == "$ACCOUNT_B" ]]; then
  echo "TORMAIL_ACCOUNT_A and TORMAIL_ACCOUNT_B must be different" >&2
  exit 1
fi
for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  if [[ "$(realpath -m -- "$secrets_real/$account")" == "$pass_real" ]]; then
    echo "Account name collides with TORMAIL_BACKUP_PASSPHRASE_FILE: $account" >&2
    exit 1
  fi
done

assert_no_symlink_path() {
  local label="$1" path="$2" real="$3"
  if [[ -L "$path" || "$path" != "$real" ]]; then
    echo "$label must not be a symlink or traverse symlinked parents; use the canonical path: $path" >&2
    exit 1
  fi
}

assert_no_symlink_path TORMAIL_TOR_DIR "$TOR_DIR" "$tor_real"
assert_no_symlink_path TORMAIL_SECRETS_DIR "$SECRETS_DIR" "$secrets_real"
assert_no_symlink_path TORMAIL_VMAIL_DIR "$VMAIL_DIR" "$vmail_real"

read_onion_file() {
  local file="$1"
  if [[ -L "$file" || ! -f "$file" || ! -s "$file" ]]; then
    echo "Invalid or missing onion hostname file: $file" >&2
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
        raise SystemExit("Onion hostname file must not be a symlink")
    raise
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit("Onion hostname file must be a regular file")
    if st.st_size > 256:
        raise SystemExit("Onion hostname file must not exceed 256 bytes")
except BaseException:
    os.close(fd)
    raise
with os.fdopen(fd, "rb") as fh:
    raw_bytes = fh.read(257)
if len(raw_bytes) > 256:
    raise SystemExit("Onion hostname file must not exceed 256 bytes")
try:
    raw = raw_bytes.decode("utf-8")
except UnicodeDecodeError as exc:
    raise SystemExit("Onion hostname file must be valid UTF-8") from exc
if "\x00" in raw or "\r" in raw:
    raise SystemExit("Onion hostname file must not contain NUL or CR bytes")
body = raw[:-1] if raw.endswith("\n") else raw
if "\n" in body or not body or any(ch.isspace() for ch in body):
    raise SystemExit("Onion hostname file must contain a single hostname without whitespace")
print(body)
PY
}

if [[ -n "${TORMAIL_ONION_DOMAIN:-}" ]]; then
  onion="$TORMAIL_ONION_DOMAIN"
else
  hostname_file="$TOR_DIR/hostname"
  if [[ -L "$hostname_file" ]]; then
    echo "Refusing symlink onion hostname file: $hostname_file" >&2
    exit 1
  fi
  if [[ ! -f "$hostname_file" || ! -s "$hostname_file" ]]; then
    echo "Missing onion hostname file: $hostname_file" >&2
    echo "Start Tor first to generate the v3 onion identity, or set TORMAIL_ONION_DOMAIN for offline testing." >&2
    exit 1
  fi
  onion="$(read_onion_file "$hostname_file")"
fi

if [[ ! $onion =~ ^[a-z2-7]{56}\.onion$ ]]; then
  echo "Invalid v3 onion hostname format (expected 56 base32 chars + '.onion')" >&2
  exit 1
fi

# Ensure dedicated virtual mailbox user/group exist.
if ! getent group vmail >/dev/null 2>&1; then
  if ! getent group 5000 >/dev/null 2>&1; then
    groupadd --system --gid 5000 vmail
  else
    groupadd --system vmail
  fi
fi
if ! id vmail >/dev/null 2>&1; then
  if ! getent passwd 5000 >/dev/null 2>&1; then
    useradd --system --uid 5000 --gid vmail \
      --home-dir "$VMAIL_DIR" --shell /usr/sbin/nologin vmail
  else
    useradd --system --gid vmail \
      --home-dir "$VMAIL_DIR" --shell /usr/sbin/nologin vmail
  fi
fi
uid_mail="$(id -u vmail)"
gid_mail="$(id -g vmail)"
if [[ ! "$uid_mail" =~ ^[0-9]+$ ]] || (( uid_mail < 1 )); then
  echo "Invalid UID for vmail user: $uid_mail" >&2
  exit 1
fi
if [[ ! "$gid_mail" =~ ^[0-9]+$ ]] || (( gid_mail < 1 )); then
  echo "Invalid GID for vmail group: $gid_mail" >&2
  exit 1
fi

ensure_dir_with_parents "$VMAIL_DIR" vmail vmail 0700
ensure_dir_with_parents "$SECRETS_DIR" root root 0700

validate_secret_file() {
  local file="$1" mode="${2:-validate}"
  if [[ -L "$file" || ! -f "$file" || ! -s "$file" ]]; then
    echo "Invalid or missing secret file: $file" >&2
    exit 1
  fi
  python3 - "$file" "$mode" <<'PY'
import errno
import os
from pathlib import Path
import stat
import subprocess
import sys

p = Path(sys.argv[1])
mode = sys.argv[2]
if mode not in ("validate", "--hash"):
    raise SystemExit(f"Unsupported validate_secret_file mode: {mode}")
flags = os.O_RDONLY | os.O_NOFOLLOW
if hasattr(os, "O_NONBLOCK"):
    flags |= os.O_NONBLOCK
try:
    fd = os.open(p, flags)
except OSError as exc:
    if exc.errno == errno.ELOOP:
        raise SystemExit(f"Secret file must not be a symlink: {p.name}")
    raise
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"Secret file must be a regular file: {p.name}")
    if st.st_nlink != 1:
        raise SystemExit(f"Secret file must not have multiple hard links: {p.name}")
    if st.st_uid != 0:
        raise SystemExit(f"Secret file must be owned by root (uid 0), got uid {st.st_uid}: {p.name}")
    if st.st_size > 257:
        raise SystemExit(f"Secret file must not exceed 256 bytes: {p.name}")
    with os.fdopen(fd, "rb", closefd=False) as fh:
        raw_bytes = fh.read(258)
    if len(raw_bytes) > 257:
        raise SystemExit(f"Secret file must not exceed 256 bytes: {p.name}")
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit(f"Secret file must be valid UTF-8: {p.name}") from exc
    if "\x00" in raw:
        raise SystemExit(f"Secret file must not contain NUL bytes: {p.name}")
    if "\r" in raw:
        raise SystemExit(f"Secret file must not contain CR characters: {p.name}")
    body = raw[:-1] if raw.endswith("\n") else raw
    if len(body.encode("utf-8")) > 256:
        raise SystemExit(f"Secret file must not exceed 256 bytes: {p.name}")
    if "\n" in body or not body:
        raise SystemExit(f"Secret file must contain a single non-empty line: {p.name}")
    if any(ch.isspace() for ch in body):
        raise SystemExit(f"Secret file must not contain whitespace: {p.name}")
    if any(not (0x21 <= ord(ch) <= 0x7E) for ch in body):
        raise SystemExit(f"Secret file must contain only printable ASCII characters (0x21-0x7E): {p.name}")
    if mode == "validate":
        cur_mode = stat.S_IMODE(st.st_mode)
        target_mode = 0o400 if (cur_mode & 0o200) == 0 else 0o600
        if cur_mode not in (0o600, 0o400) or st.st_gid != 0:
            print(
                f"Warning: secret file {p.name} has loose mode ({cur_mode:04o}) or non-root gid ({st.st_gid}); "
                f"hardening to {target_mode:04o} (0:0)",
                file=sys.stderr,
            )
            os.fchown(fd, 0, 0)
            os.fchmod(fd, target_mode)
finally:
    os.close(fd)
if mode == "--hash":
    proc = subprocess.run(
        ["openssl", "passwd", "-6", "-stdin"],
        input=(body + "\n").encode("ascii"),
        capture_output=True,
        check=True,
    )
    hashed = proc.stdout.decode("ascii").rstrip("\r\n")
    if not hashed:
        raise SystemExit(f"Failed to generate password hash for {p.name}")
    print(hashed)
PY
}

active_tmp=""
probe_dir=""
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
  if [[ -n "$active_tmp" ]]; then
    rm -f -- "$active_tmp"
    active_tmp=""
  fi
  if [[ -n "$probe_dir" ]]; then
    rm -rf -- "$probe_dir"
    probe_dir=""
  fi
}

on_signal() {
  local code="$1" i
  trap - EXIT
  trap '' TERM INT HUP
  if [[ -n "$active_pid" ]]; then
    kill -TERM "$active_pid" 2>/dev/null || true
    for (( i=0; i<30; i++ )); do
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

run_tracked() {
  local rc=0
  set +e
  "$@" &
  active_pid=$!
  wait "$active_pid"
  rc=$?
  active_pid=""
  set -e
  return "$rc"
}

begin_atomic_file() {
  local target="$1"
  local dir base
  dir="$(dirname -- "$target")"
  base="$(basename -- "$target")"
  active_tmp="$(mktemp -- "$dir/.${base}.XXXXXX")"
}

commit_atomic_file() {
  local target="$1" mode="$2" owner_group="${3:-}"
  if [[ -n "$owner_group" ]]; then
    chown -- "$owner_group" "$active_tmp"
  fi
  chmod -- "$mode" "$active_tmp"
  mv -fT -- "$active_tmp" "$target"
  active_tmp=""
}

# Generate random per-account passwords once (idempotent on re-runs).
for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  secret_file="$SECRETS_DIR/$account"
  if [[ -L "$secret_file" ]]; then
    echo "Refusing symlink secret file: $secret_file" >&2
    exit 1
  fi
  if [[ -e "$secret_file" && ! -f "$secret_file" ]]; then
    echo "Invalid non-regular secret file: $secret_file" >&2
    exit 1
  fi
  if [[ ! -s "$secret_file" ]]; then
    begin_atomic_file "$secret_file"
    openssl rand -hex 24 > "$active_tmp"
    validate_secret_file "$active_tmp"
    commit_atomic_file "$secret_file" 0600 root:root
  else
    validate_secret_file "$secret_file"
  fi
done

# Build Dovecot passwd-file with SHA512-CRYPT hashes only (no plaintext stored there).
begin_atomic_file /etc/dovecot/mail-accounts
for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  hash="$(validate_secret_file "$SECRETS_DIR/$account" --hash)"
  if [[ -z "$hash" ]]; then
    echo "Failed to generate password hash for $account" >&2
    exit 1
  fi
  printf '%s@%s:{SHA512-CRYPT}%s\n' "$account" "$onion" "$hash"
done > "$active_tmp"
commit_atomic_file /etc/dovecot/mail-accounts 0640 root:dovecot

# Preserve original distribution configs once.
for cfg in /etc/dovecot/dovecot.conf /etc/postfix/main.cf /etc/postfix/master.cf; do
  dist="${cfg}.dist"
  if [[ -L "$dist" ]]; then
    echo "Refusing symlinked backup config file: $dist" >&2
    exit 1
  fi
  if [[ -f "$cfg" && ! -L "$cfg" && ! -e "$dist" && ! -L "$dist" ]]; then
    begin_atomic_file "$dist"
    cp -a -- "$cfg" "$active_tmp"
    mv -nT -- "$active_tmp" "$dist"
    rm -f -- "$active_tmp"
    active_tmp=""
  fi
done

begin_atomic_file /etc/dovecot/dovecot.conf
cat > "$active_tmp" <<EOF
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
protocols = imap
listen = 127.0.0.1
ssl = no
auth_allow_cleartext = yes
auth_mechanisms = plain login
mail_uid = $uid_mail
mail_gid = $gid_mail
mail_home = $VMAIL_DIR/%{user}
mail_driver = maildir
mail_path = ~/Maildir

passdb passwd-file {
  passwd_file_path = /etc/dovecot/mail-accounts
}

userdb static {
}

service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
EOF
commit_atomic_file /etc/dovecot/dovecot.conf 0644

# Detect supported Postfix lookup table type (e.g. hash or lmdb).
# On fresh Debian installs with "No configuration", /etc/postfix/main.cf may not
# exist yet, so probe Postfix defaults via a temporary config directory.
if [[ -f /etc/postfix/main.cf ]]; then
  supported_maps="$(postconf -m 2>/dev/null || true)"
  db_type="$(postconf -h default_database_type 2>/dev/null || true)"
else
  probe_dir="$(mktemp -d)"
  : > "$probe_dir/main.cf"
  : > "$probe_dir/master.cf"
  supported_maps="$(postconf -c "$probe_dir" -m 2>/dev/null || true)"
  db_type="$(postconf -c "$probe_dir" -h default_database_type 2>/dev/null || true)"
  rm -rf -- "$probe_dir"
  probe_dir=""
fi
if [[ -z "$db_type" ]] || ! grep -qxF "$db_type" <<< "$supported_maps"; then
  if grep -qxF "lmdb" <<< "$supported_maps"; then
    db_type="lmdb"
  elif grep -qxF "hash" <<< "$supported_maps"; then
    db_type="hash"
  else
    echo "No supported Postfix lookup table type found (checked default, lmdb, hash)" >&2
    exit 1
  fi
fi

# Configure Postfix: loopback-only submission, no port 25, no external relay.
begin_atomic_file /etc/postfix/main.cf
cat > "$active_tmp" <<EOF
compatibility_level = 3.10
myhostname = $MAIL_HOSTNAME
myorigin = $onion
inet_interfaces = loopback-only
inet_protocols = ipv4
mynetworks =
mydestination =
alias_maps =
alias_database =
relay_domains =
default_transport = error:External delivery disabled
virtual_mailbox_domains = $onion
virtual_mailbox_base = $VMAIL_DIR
virtual_mailbox_maps = ${db_type}:/etc/postfix/virtual_mailboxes
virtual_uid_maps = static:$uid_mail
virtual_gid_maps = static:$gid_mail
virtual_minimum_uid = $uid_mail
recipient_delimiter =
smtpd_sasl_type = dovecot
smtpd_sasl_path = private/auth
smtpd_sasl_auth_enable = yes
smtpd_sasl_security_options = noanonymous
smtpd_tls_security_level = none
smtpd_banner = \$myhostname ESMTP
smtpd_helo_required = yes
smtpd_recipient_limit = 10
message_size_limit = 10485760
smtpd_client_restrictions = permit_sasl_authenticated, reject
smtpd_relay_restrictions = reject_unauth_destination
smtpd_recipient_restrictions = reject_unlisted_recipient, permit_sasl_authenticated, reject
smtpd_sender_login_maps = ${db_type}:/etc/postfix/sender_logins
smtpd_sender_restrictions = reject_authenticated_sender_login_mismatch, check_sender_access ${db_type}:/etc/postfix/sender_access
disable_vrfy_command = yes
EOF
commit_atomic_file /etc/postfix/main.cf 0644

begin_atomic_file /etc/postfix/virtual_mailboxes
for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  printf '%s@%s %s@%s/Maildir/\n' "$account" "$onion" "$account" "$onion"
done > "$active_tmp"
commit_atomic_file /etc/postfix/virtual_mailboxes 0644

begin_atomic_file /etc/postfix/sender_logins
for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  printf '%s@%s %s@%s\n' "$account" "$onion" "$account" "$onion"
done > "$active_tmp"
commit_atomic_file /etc/postfix/sender_logins 0644

begin_atomic_file /etc/postfix/sender_access
printf '<>\tREJECT Null sender not allowed\n' > "$active_tmp"
commit_atomic_file /etc/postfix/sender_access 0644

run_tracked postmap "${db_type}:/etc/postfix/virtual_mailboxes" "${db_type}:/etc/postfix/sender_logins" "${db_type}:/etc/postfix/sender_access"

# Disable port 25 (smtp/inet) and implicit TLS submission services if present,
# and enable authenticated submission on port 587.
for svc in smtp/inet smtps/inet submissions/inet; do
  if postconf -M "$svc" 2>/dev/null | grep -q "^${svc%%/*}[[:space:]]"; then
    postconf -MX "$svc"
  fi
done
postconf -M 'submission/inet=submission inet n - n - - smtpd'

# Validate configurations before starting/restarting services.
run_tracked postfix check
run_tracked doveconf -n >/dev/null

# Write non-secret metadata for diagnostics and scripts.
begin_atomic_file "$SECRETS_DIR/active-onion"
printf '%s\n' "$onion" > "$active_tmp"
commit_atomic_file "$SECRETS_DIR/active-onion" 0600

if [[ "$SKIP_SYSTEMCTL" != "true" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl unmask --runtime postfix.service postfix@-.service dovecot.service 2>/dev/null || true
  run_tracked systemctl enable postfix.service dovecot.service
  run_tracked systemctl restart dovecot.service postfix.service
fi

echo "Mail configuration complete (2 accounts provisioned; active onion stored in $SECRETS_DIR/active-onion)"
echo "Per-account passwords stored privately under: $SECRETS_DIR"
