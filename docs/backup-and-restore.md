# Backup and Restore Verification

Tormail provides two scripts for symmetric AES-256 GPG backups and non-destructive restore checks:

- `scripts/backup-encrypted.sh`: archives Tor configuration and onion keys (when present), Postfix config and source lookup map files, Dovecot config and hashed account database, and `/var/vmail`, encrypts the tarball with `gpg --symmetric --cipher-algo AES256`, and writes atomically using `flock` and `mktemp`.
- `scripts/verify-restore.sh`: decrypts an archive into an isolated temporary directory (preferring `/dev/shm` when sufficient free space is available, otherwise falling back to `${TMPDIR:-/tmp}`), compares critical files byte-for-byte with `cmp`, verifies Maildir messages when present (or requires at least one with `--require-message`, tolerating `new/` -> `cur/` flag moves), and removes the temporary directory on exit without touching live services.

## Create a Passphrase

```bash
openssl rand -base64 32 > /var/lib/tormail-secrets/backup-passphrase
chmod 0600 /var/lib/tormail-secrets/backup-passphrase
```

The passphrase file must contain a **single non-empty LF-terminated line** (no CR bytes or extra lines) and have restrictive permissions (`0600` or `0400`). Both `backup-encrypted.sh` and `verify-restore.sh` reject multi-line or world/group-readable passphrase files.

Store a separate copy of the passphrase **outside** the server. Without it, encrypted archives cannot be recovered.

## Bare-Metal / VM with Dedicated Mount (e.g., RAID 1)

By default `TORMAIL_REQUIRE_BACKUP_MOUNT=true`, so `backup-encrypted.sh` refuses to write unless `/backup` is a mounted filesystem (for example, an ext4 RAID 1 array `/dev/md0` managed with `mdadm`, or a dedicated backup volume).

```bash
# From a repository checkout on the host:
sudo bash scripts/backup-encrypted.sh
sudo bash scripts/verify-restore.sh /backup/tormail-<timestamp>-<rand>.tar.gz.gpg

# Or, if installed under /opt/tormail (as in the container image):
sudo /opt/tormail/scripts/backup-encrypted.sh
sudo /opt/tormail/scripts/verify-restore.sh /backup/tormail-<timestamp>-<rand>.tar.gz.gpg
```

## Docker Compose

```bash
docker compose exec -T tormail sh -c 'openssl rand -base64 32 > /var/lib/tormail-secrets/backup-passphrase && chmod 0600 /var/lib/tormail-secrets/backup-passphrase'
ARCHIVE="$(docker compose exec -T tormail /opt/tormail/scripts/backup-encrypted.sh)"
docker compose exec -T tormail /opt/tormail/scripts/verify-restore.sh --require-message "$ARCHIVE"
```

## Restoring from Backup

After decrypting and restoring backed-up files to their target paths (preserving ownership such as `vmail:vmail` on `/var/vmail` and the distro Tor user on `/var/lib/tor/tormail`), rebuild the Postfix lookup maps using the configured database type:

```bash
db_type="$(postconf -h virtual_mailbox_maps | cut -d: -f1)"
sudo postmap "${db_type}:/etc/postfix/virtual_mailboxes" \
  "${db_type}:/etc/postfix/sender_logins"
if [[ -f /etc/postfix/sender_access ]]; then
  sudo postmap "${db_type}:/etc/postfix/sender_access"
fi
```

> **Important:** Do **not** re-run `scripts/configure-mail.sh` after restoring unless you have also preserved `/etc/dovecot/mail-accounts` and `$TORMAIL_SECRETS_DIR`. If per-account password files are missing, `configure-mail.sh` will generate new passwords and overwrite `/etc/dovecot/mail-accounts`, breaking existing client logins.

## Operational Caveat

RAID 1 protects against a single disk failure, not host loss or deletion. Always copy encrypted backup archives off-host and retain the decryption passphrase separately.
