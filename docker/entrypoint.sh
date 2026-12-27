#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 077

TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
SECRETS_DIR="${TORMAIL_SECRETS_DIR:-/var/lib/tormail-secrets}"
VMAIL_DIR="${TORMAIL_VMAIL_DIR:-/var/vmail}"
BACKUP_DIR="${TORMAIL_BACKUP_DIR:-/backup}"
ENABLE_TOR="${TORMAIL_ENABLE_TOR:-true}"
ENABLE_SOCKS="${TORMAIL_ENABLE_SOCKS:-true}"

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
validate_abs_path TORMAIL_VMAIL_DIR "$VMAIL_DIR"
if [[ "$VMAIL_DIR" == *%* ]]; then
  echo "Invalid TORMAIL_VMAIL_DIR: must not contain '%'" >&2
  exit 1
fi
validate_abs_path TORMAIL_BACKUP_DIR "$BACKUP_DIR"
require_bool TORMAIL_ENABLE_TOR "$ENABLE_TOR"
require_bool TORMAIL_ENABLE_SOCKS "$ENABLE_SOCKS"

paths_overlap() {
  local a="$1" b="$2"
  [[ "$a" == "$b" || "$a" == "$b"/* || "$b" == "$a"/* ]]
}

tor_real="$(realpath -m -- "$TOR_DIR")"
var_lib_tor_real="$(realpath -m -- /var/lib/tor)"
run_tor_real="$(realpath -m -- /run/tor)"
secrets_real="$(realpath -m -- "$SECRETS_DIR")"
vmail_real="$(realpath -m -- "$VMAIL_DIR")"
backup_real="$(realpath -m -- "$BACKUP_DIR")"

dirs=(
  "TORMAIL_TOR_DIR|$tor_real"
  "TORMAIL_SECRETS_DIR|$secrets_real"
  "TORMAIL_VMAIL_DIR|$vmail_real"
  "TORMAIL_BACKUP_DIR|$backup_real"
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
assert_no_symlink_path TORMAIL_BACKUP_DIR "$BACKUP_DIR" "$backup_real"

if [[ "$ENABLE_TOR" == "true" ]]; then
  if [[ -n "${TORMAIL_ONION_DOMAIN:-}" ]]; then
    echo "TORMAIL_ONION_DOMAIN must not be set when TORMAIL_ENABLE_TOR=true (would split onion identity)" >&2
    exit 1
  fi
  unset TORMAIL_ONION_DOMAIN
else
  if [[ -z "${TORMAIL_ONION_DOMAIN:-}" ]]; then
    echo "TORMAIL_ENABLE_TOR=false requires TORMAIL_ONION_DOMAIN to be set (56 base32 chars + '.onion')" >&2
    exit 1
  fi
fi

read_numeric_pid() {
  local pid_file="$1" raw=""
  if [[ ! -L "$pid_file" && -f "$pid_file" ]]; then
    raw="$(cat -- "$pid_file" 2>/dev/null || true)"
    if [[ "$raw" =~ ^[[:space:]]*([1-9][0-9]*)[[:space:]]*$ ]]; then
      printf '%s' "${BASH_REMATCH[1]}"
    fi
  fi
}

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

tor_pid=""
cfg_pid=""
services_stopped=0

stop_services() {
  if (( services_stopped != 0 )); then
    return 0
  fi
  services_stopped=1
  if [[ -n "$cfg_pid" ]]; then
    if is_pid_alive "$cfg_pid"; then
      kill -TERM "$cfg_pid" >/dev/null 2>&1 || true
      for _ in $(seq 1 16); do
        if ! is_pid_alive "$cfg_pid"; then
          break
        fi
        sleep 0.25
      done
      if is_pid_alive "$cfg_pid"; then
        kill -KILL "$cfg_pid" >/dev/null 2>&1 || true
        for _ in $(seq 1 4); do
          if ! is_pid_alive "$cfg_pid"; then
            break
          fi
          sleep 0.25
        done
      fi
    fi
    wait "$cfg_pid" >/dev/null 2>&1 || true
    cfg_pid=""
  fi
  local dovecot_pid="" pid=""
  local -a stop_pids=()
  postfix stop >/dev/null 2>&1 || true
  dovecot_pid="$(read_numeric_pid /run/dovecot/master.pid)"
  if [[ -n "$dovecot_pid" ]] && is_pid_alive "$dovecot_pid"; then
    stop_pids+=("$dovecot_pid")
  fi
  if [[ -n "$tor_pid" ]] && is_pid_alive "$tor_pid"; then
    stop_pids+=("$tor_pid")
  fi
  if (( ${#stop_pids[@]} > 0 )); then
    for pid in "${stop_pids[@]}"; do
      kill -TERM "$pid" >/dev/null 2>&1 || true
    done
    local any_alive=0
    for _ in $(seq 1 24); do
      any_alive=0
      for pid in "${stop_pids[@]}"; do
        if is_pid_alive "$pid"; then
          any_alive=1
          break
        fi
      done
      if (( any_alive == 0 )); then
        break
      fi
      sleep 0.25
    done
    any_alive=0
    for pid in "${stop_pids[@]}"; do
      if is_pid_alive "$pid"; then
        kill -KILL "$pid" >/dev/null 2>&1 || true
        any_alive=1
      fi
    done
    if (( any_alive != 0 )); then
      for _ in $(seq 1 8); do
        any_alive=0
        for pid in "${stop_pids[@]}"; do
          if is_pid_alive "$pid"; then
            any_alive=1
            break
          fi
        done
        if (( any_alive == 0 )); then
          break
        fi
        sleep 0.25
      done
    fi
  fi
  if [[ -n "$tor_pid" ]]; then
    wait "$tor_pid" >/dev/null 2>&1 || true
  fi
}

shutdown() {
  trap '' SIGTERM SIGINT SIGHUP
  echo "Stopping Tormail services..."
  stop_services
  exit 0
}

cleanup() {
  local rc=$?
  trap '' SIGTERM SIGINT SIGHUP
  stop_services
  exit "$rc"
}

trap shutdown SIGTERM SIGINT SIGHUP
trap cleanup EXIT

ensure_dir_with_parents "$SECRETS_DIR" root root 0700
ensure_dir_with_parents "$VMAIL_DIR" root root 0700
ensure_dir_with_parents "$BACKUP_DIR" root root 0700

assert_no_symlink_path TORMAIL_TOR_DIR "$TOR_DIR" "$tor_real"
assert_no_symlink_path TORMAIL_SECRETS_DIR "$SECRETS_DIR" "$secrets_real"
assert_no_symlink_path TORMAIL_VMAIL_DIR "$VMAIL_DIR" "$vmail_real"
assert_no_symlink_path TORMAIL_BACKUP_DIR "$BACKUP_DIR" "$backup_real"

if [[ "$ENABLE_TOR" == "true" ]]; then
  ensure_dir_with_parents "$TOR_DIR" debian-tor debian-tor 0700
  mkdir -p /var/lib/tor /run/tor
  chown -R debian-tor:debian-tor "$TOR_DIR" /var/lib/tor /run/tor
  chmod 0700 "$TOR_DIR" /var/lib/tor /run/tor
  if [[ ! -L "$TOR_DIR/hs_ed25519_secret_key" && -f "$TOR_DIR/hs_ed25519_secret_key" ]]; then
    chmod 0600 "$TOR_DIR/hs_ed25519_secret_key"
  fi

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

  setpriv --reuid=debian-tor --regid=debian-tor --init-groups tor -f /etc/tor/torrc &
  tor_pid=$!

  echo "Waiting for Tor v3 onion hostname generation..."
  for _ in $(seq 1 60); do
    if [[ -s "$TOR_DIR/hostname" ]]; then
      break
    fi
    if ! is_pid_alive "$tor_pid"; then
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
  echo "Tor daemon disabled (offline mode); using configured onion domain for local mail testing."
fi

set +e
TORMAIL_SKIP_SYSTEMCTL=true /opt/tormail/scripts/configure-mail.sh &
cfg_pid=$!
wait "$cfg_pid"
cfg_rc=$?
cfg_pid=""
set -e
if (( cfg_rc != 0 )); then
  exit "$cfg_rc"
fi

# Ensure Maildir base directory is owned by vmail.
chown vmail:vmail "$VMAIL_DIR"
chmod 0700 "$VMAIL_DIR"

# Start Dovecot first so Postfix's SASL auth socket exists.
dovecot_pid="$(read_numeric_pid /run/dovecot/master.pid)"
if [[ -z "$dovecot_pid" ]] || ! is_pid_alive "$dovecot_pid"; then
  if [[ -S /var/spool/postfix/private/auth || -L /var/spool/postfix/private/auth ]]; then
    rm -f -- /var/spool/postfix/private/auth
  fi
fi
dovecot
dovecot_pid=""
for _ in $(seq 1 20); do
  dovecot_pid="$(read_numeric_pid /run/dovecot/master.pid)"
  if [[ -S /var/spool/postfix/private/auth && -n "$dovecot_pid" ]] && is_pid_alive "$dovecot_pid"; then
    break
  fi
  sleep 0.25
done
dovecot_pid="$(read_numeric_pid /run/dovecot/master.pid)"
if [[ ! -S /var/spool/postfix/private/auth || -z "$dovecot_pid" ]] || ! is_pid_alive "$dovecot_pid"; then
  echo "Dovecot did not become ready (missing /var/spool/postfix/private/auth or live /run/dovecot/master.pid)" >&2
  exit 1
fi

postfix start
echo "Tormail services started (SMTP 127.0.0.1:587, IMAP 127.0.0.1:143, port 25 disabled)."

# Supervise processes cleanly.
while true; do
  if [[ "$ENABLE_TOR" == "true" ]] && ! is_pid_alive "$tor_pid"; then
    echo "Tor process exited unexpectedly" >&2
    exit 1
  fi
  dovecot_pid="$(read_numeric_pid /run/dovecot/master.pid)"
  if [[ -z "$dovecot_pid" ]] || ! is_pid_alive "$dovecot_pid"; then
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
