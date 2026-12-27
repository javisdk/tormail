# Backup and Restore Verification

Tormail provides two scripts for symmetric AES-256 GPG backups and non-destructive restore checks:

- `scripts/backup-encrypted.sh`: archives Tor configuration and onion keys (when present), Postfix config and source lookup map files, Dovecot config and hashed account database, and `/var/vmail`, encrypts the tarball with `gpg --symmetric --cipher-algo AES256`, and writes atomically using `flock` and `mktemp`.
- `scripts/verify-restore.sh`: decrypts an archive into an isolated temporary directory (preferring `/dev/shm` when sufficient free space is available, otherwise warning and falling back to `${TMPDIR:-/tmp}`), compares critical files byte-for-byte with `cmp`, verifies a single sampled Maildir message when present (or requires at least one with `--require-message`, tolerating `new/` -> `cur/` flag moves), and removes the temporary directory on exit without touching live services.

## Create a Passphrase

```bash
umask 077
openssl rand -base64 32 > /var/lib/tormail-secrets/backup-passphrase
chmod 0600 /var/lib/tormail-secrets/backup-passphrase
```

The passphrase file must be a regular, non-hardlinked (`st_nlink == 1`) file owned by **root (`uid 0`)**, contain a **single non-empty valid UTF-8 LF-terminated line** (no CR/NUL bytes, no C0/DEL/C1 control characters, not whitespace-only, no extra lines, max 1024 bytes), and have restrictive permissions (`0600` or `0400`). Both `backup-encrypted.sh` and `verify-restore.sh` reject symlinks, hardlinks, non-root ownership, invalid UTF-8/control characters, whitespace-only or oversized/multi-line content, or world/group-readable passphrase files.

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
docker compose exec -T tormail sh -c 'umask 077 && openssl rand -base64 32 > /var/lib/tormail-secrets/backup-passphrase && chmod 0600 /var/lib/tormail-secrets/backup-passphrase'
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

## Operational Caveats

- **Off-host copies:** RAID 1 protects against a single disk failure, not host loss or deletion. Always copy encrypted backup archives off-host and retain the decryption passphrase separately.
- **`/dev/shm` sizing and `TMPDIR`:** `verify-restore.sh` prefers `/dev/shm` for decrypted temporary extraction to keep plaintext in memory. Docker defaults `/dev/shm` to 64 MB; for larger mailboxes, increase `shm_size` in Compose (otherwise the script warns on stderr and falls back to `${TMPDIR:-/tmp}`). Whenever `TMPDIR` is set, `backup-encrypted.sh`, `verify-restore.sh`, and `configure-mail.sh` require it to be a canonical absolute path (no relative paths, trailing slashes, `..`, or symlinked parents).
- **Single-message sampling:** `verify-restore.sh` byte-compares one sampled Maildir message from `new/` (falling back to `cur/`). It does not compare every message in the mailbox.
