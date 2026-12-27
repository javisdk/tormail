# Backup and Restore Verification

Tormail provides two scripts for symmetric AES-256 GPG backups and non-destructive restore checks:

- `scripts/backup-encrypted.sh`: archives Tor configuration and onion keys (when present), Postfix config and lookup maps, Dovecot config and hashed account database, and `/var/vmail`, encrypts the tarball with `gpg --symmetric --cipher-algo AES256`, and writes atomically using `flock` and `mktemp`.
- `scripts/verify-restore.sh`: decrypts an archive into an isolated temporary directory (preferring `/dev/shm`), compares critical files byte-for-byte with `cmp`, verifies at least one Maildir message matches, and removes the temporary directory on exit without touching live services.

## Create a Passphrase

```bash
openssl rand -base64 32 > /var/lib/tormail-secrets/backup-passphrase
chmod 0600 /var/lib/tormail-secrets/backup-passphrase
```

Store a separate copy of the passphrase **outside** the server. Without it, encrypted archives cannot be recovered.

## Bare-Metal / VM with Dedicated Mount (e.g., RAID 1)

By default `TORMAIL_REQUIRE_BACKUP_MOUNT=true`, so `backup-encrypted.sh` refuses to write unless `/backup` is a mounted filesystem (for example, an ext4 RAID 1 array `/dev/md0` managed with `mdadm`, or a dedicated backup volume).

```bash
sudo /opt/tormail/scripts/backup-encrypted.sh
sudo /opt/tormail/scripts/verify-restore.sh /backup/tormail-<timestamp>.tar.gz.gpg
```

## Docker Compose

```bash
docker compose exec -T tormail sh -c 'openssl rand -base64 32 > /var/lib/tormail-secrets/backup-passphrase && chmod 0600 /var/lib/tormail-secrets/backup-passphrase'
ARCHIVE="$(docker compose exec -T tormail /opt/tormail/scripts/backup-encrypted.sh)"
docker compose exec -T tormail /opt/tormail/scripts/verify-restore.sh "$ARCHIVE"
```

## Operational Caveat

RAID 1 protects against a single disk failure, not host loss or deletion. Always copy encrypted backup archives off-host and retain the decryption passphrase separately.
