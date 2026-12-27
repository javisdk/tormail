#!/usr/bin/env bash
# Configure Postfix (SMTP submission on 127.0.0.1:587) and Dovecot (IMAP on 127.0.0.1:143)
# for a single-server Tor onion mail instance.
#
# Run as root on Debian 13+, Ubuntu 25.10+/26.04+, Fedora/RHEL-family, or Arch Linux
# with Postfix 3.10+ and Dovecot 2.4+ installed (uses Dovecot 2.4 configuration syntax).
set -euo pipefail
umask 077

TOR_DIR="${TORMAIL_TOR_DIR:-/var/lib/tor/tormail}"
SECRETS_DIR="${TORMAIL_SECRETS_DIR:-/var/lib/tormail-secrets}"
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
}

validate_abs_path() {
  local label="$1" value="$2"
  if [[ "$value" != /* || "$value" == *$'\n'* || "$value" == *$'\r'* || "$value" == *"/../"* || "$value" == */.. ]]; then
    echo "Invalid absolute path for $label" >&2
    exit 1
  fi
}

validate_abs_path TORMAIL_TOR_DIR "$TOR_DIR"
validate_abs_path TORMAIL_SECRETS_DIR "$SECRETS_DIR"
validate_abs_path TORMAIL_VMAIL_DIR "$VMAIL_DIR"

if [[ ! $MAIL_HOSTNAME =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; then
  echo "Invalid TORMAIL_HOSTNAME: $MAIL_HOSTNAME" >&2
  exit 1
fi

validate_account "$ACCOUNT_A"
validate_account "$ACCOUNT_B"
if [[ "$ACCOUNT_A" == "$ACCOUNT_B" ]]; then
  echo "TORMAIL_ACCOUNT_A and TORMAIL_ACCOUNT_B must be different" >&2
  exit 1
fi

if [[ -n "${TORMAIL_ONION_DOMAIN:-}" ]]; then
  onion="$TORMAIL_ONION_DOMAIN"
else
  hostname_file="$TOR_DIR/hostname"
  if [[ ! -s "$hostname_file" ]]; then
    echo "Missing onion hostname file: $hostname_file" >&2
    echo "Start Tor first to generate the v3 onion identity, or set TORMAIL_ONION_DOMAIN for offline testing." >&2
    exit 1
  fi
  onion="$(tr -d '[:space:]' < "$hostname_file")"
fi

if [[ ! $onion =~ ^[a-z2-7]{56}\.onion$ ]]; then
  echo "Invalid v3 onion hostname format (expected 56 base32 chars + '.onion')" >&2
  exit 1
fi

# Ensure dedicated virtual mailbox user/group exist.
if ! getent group vmail >/dev/null 2>&1; then
  groupadd --system --gid 5000 vmail
fi
if ! id vmail >/dev/null 2>&1; then
  useradd --system --uid 5000 --gid vmail \
    --home-dir "$VMAIL_DIR" --shell /usr/sbin/nologin vmail
fi
uid_mail="$(id -u vmail)"
gid_mail="$(id -g vmail)"

install -d -o vmail -g vmail -m 0700 "$VMAIL_DIR"
install -d -o root -g root -m 0700 "$SECRETS_DIR"

# Generate random per-account passwords once (idempotent on re-runs).
for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  secret_file="$SECRETS_DIR/$account"
  if [[ ! -s "$secret_file" ]]; then
    openssl rand -hex 24 > "$secret_file"
    chmod 0600 "$secret_file"
  fi
done

# Build Dovecot passwd-file with SHA512-CRYPT hashes only (no plaintext stored there).
accounts_tmp="$(mktemp /etc/dovecot/.mail-accounts.XXXXXX)"
trap 'rm -f -- "$accounts_tmp"' EXIT
for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  hash="$(openssl passwd -6 -stdin < "$SECRETS_DIR/$account")"
  printf '%s@%s:{SHA512-CRYPT}%s\n' "$account" "$onion" "$hash"
done > "$accounts_tmp"
install -o root -g dovecot -m 0640 "$accounts_tmp" /etc/dovecot/mail-accounts

# Preserve original distribution config once.
if [[ -f /etc/dovecot/dovecot.conf && ! -e /etc/dovecot/dovecot.conf.dist ]]; then
  cp -a /etc/dovecot/dovecot.conf /etc/dovecot/dovecot.conf.dist
fi

cat > /etc/dovecot/dovecot.conf <<EOF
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
chmod 0644 /etc/dovecot/dovecot.conf

# Configure Postfix: loopback-only submission, no port 25, no external relay.
cat > /etc/postfix/main.cf <<EOF
compatibility_level = 3.10
myhostname = $MAIL_HOSTNAME
myorigin = $onion
inet_interfaces = loopback-only
inet_protocols = ipv4
mydestination =
alias_maps =
alias_database =
relay_domains =
default_transport = error:External delivery disabled
virtual_mailbox_domains = $onion
virtual_mailbox_base = $VMAIL_DIR
virtual_mailbox_maps = hash:/etc/postfix/virtual_mailboxes
virtual_uid_maps = static:$uid_mail
virtual_gid_maps = static:$gid_mail
virtual_minimum_uid = 1000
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
smtpd_relay_restrictions = reject_unauth_destination
smtpd_recipient_restrictions = reject_unlisted_recipient, permit_sasl_authenticated, reject
smtpd_sender_login_maps = hash:/etc/postfix/sender_logins
smtpd_sender_restrictions = reject_authenticated_sender_login_mismatch, check_sender_access hash:/etc/postfix/sender_access
disable_vrfy_command = yes
EOF
chmod 0644 /etc/postfix/main.cf

for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  printf '%s@%s %s@%s/Maildir/\n' "$account" "$onion" "$account" "$onion"
done > /etc/postfix/virtual_mailboxes

for account in "$ACCOUNT_A" "$ACCOUNT_B"; do
  printf '%s@%s %s@%s\n' "$account" "$onion" "$account" "$onion"
done > /etc/postfix/sender_logins

printf '<>\tREJECT Null sender not allowed\n' > /etc/postfix/sender_access

chmod 0644 /etc/postfix/virtual_mailboxes /etc/postfix/sender_logins /etc/postfix/sender_access
postmap /etc/postfix/virtual_mailboxes /etc/postfix/sender_logins /etc/postfix/sender_access

# Disable port 25 (smtp/inet) and enable authenticated submission on port 587.
if postconf -M smtp/inet 2>/dev/null | grep -q '^smtp'; then
  postconf -MX smtp/inet
fi
postconf -M 'submission/inet=submission inet n - n - - smtpd'

# Validate configurations before starting/restarting services.
postfix check
doveconf -n >/dev/null

# Write non-secret metadata for diagnostics and scripts.
printf '%s\n' "$onion" > "$SECRETS_DIR/active-onion"
chmod 0600 "$SECRETS_DIR/active-onion"

if [[ "$SKIP_SYSTEMCTL" != "true" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl unmask --runtime postfix.service postfix@-.service dovecot.service 2>/dev/null || true
  systemctl enable postfix.service dovecot.service
  systemctl restart dovecot.service postfix.service
fi

echo "Configured Postfix and Dovecot for onion domain: $onion"
echo "Accounts: ${ACCOUNT_A}@${onion}, ${ACCOUNT_B}@${onion}"
echo "Per-account passwords stored privately under: $SECRETS_DIR"
