# Tormail

Tormail is an academic prototype for a single-server internal email service (Postfix + Dovecot) published exclusively as a Tor v3 onion service, with no public IP, no port 25 relay, and encrypted backup/restore scripts.

## Architecture

```mermaid
flowchart LR
    ClientA["Desktop Client (Thunderbird + Tor SOCKS5)"]
    ClientB["Mobile Client (K-9 Mail + Orbot)"]
    TorNet["Tor Network (v3 Onion Service)"]
    TorDaemon["Tor Daemon (HiddenServicePort 587, 143)"]
    Postfix["Postfix 127.0.0.1:587 (SMTP)"]
    Dovecot["Dovecot 127.0.0.1:143 (IMAP + SASL)"]
    Maildir[("Maildir Storage (/var/vmail)")]
    Backup[("AES-256 GPG Backups (/backup)")]

    ClientA -->|SMTP 587| TorNet
    ClientB <-->|IMAP 143 / SMTP 587| TorNet
    TorNet <--> TorDaemon
    TorDaemon -->|127.0.0.1:587| Postfix
    TorDaemon -->|127.0.0.1:143| Dovecot
    Postfix -->|SASL unix socket| Dovecot
    Postfix --> Maildir
    Dovecot --> Maildir
    Maildir -.->|backup-encrypted.sh| Backup
```

See [docs/architecture.md](docs/architecture.md) for protocol choices and security boundaries.

## Verified Features

- Single-server internal mail delivery between provisioned accounts (`user-a@<onion>`, `user-b@<onion>`) using Postfix 3.10 and Dovecot 2.4 with Maildir storage.
- Tor v3 (`Ed25519`) hidden service publishing only authenticated SMTP submission (`587`) and IMAP (`143`); port `25` and external relay are disabled.
- Postfix access controls verified via `scripts/verify-mail.py`:
  - unauthenticated send rejected with `554`
  - authenticated SASL login accepted with `235`
  - external domain relay rejected with `554`
  - unknown local recipient rejected with `550`
  - sender/login mismatch rejected with `553`
  - accepted local delivery readable over IMAP `143`
- Idempotent provisioning with random per-account passwords (`openssl rand -hex 24`) stored privately and `{SHA512-CRYPT}` hashes in Dovecot's `passwd-file`.
- Symmetric AES-256 GPG backup (`scripts/backup-encrypted.sh`) and non-destructive byte-for-byte restore check (`scripts/verify-restore.sh`).
- Docker Compose packaging on `debian:trixie-slim` with no host ports published, dropped Linux capabilities, persistent named volumes, and a health check.
- Zero external Python dependencies (standard library only).

## Quick Install

### Option A: Docker Compose (Recommended)

Requirements: Docker Engine 24+ and Docker Compose v2.

```bash
cp .env.example .env
docker compose build
docker compose up -d
```

For offline or CI environments where outbound Tor connectivity is unavailable, run with a synthetic v3 onion domain for loopback protocol testing only:

```bash
TORMAIL_ENABLE_TOR=false \
TORMAIL_ONION_DOMAIN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion \
docker compose up -d
```

### Option B: Manual Installation (Debian 13 / Ubuntu 26.04+)

Requires root privileges and packages shipping Postfix 3.10+, Dovecot 2.4+, and Tor.

```bash
sudo apt-get update
sudo systemctl mask --runtime postfix.service postfix@-.service dovecot.service
printf 'postfix postfix/main_mailer_type select No configuration\n' | sudo debconf-set-selections
sudo apt-get install --no-install-recommends postfix dovecot-imapd tor openssl gnupg python3 util-linux

# 1. Add the onion service block from config/torrc.example to /etc/tor/torrc
# 2. Restart Tor so /var/lib/tor/tormail/hostname is created
sudo systemctl restart tor@default

# 3. Provision Postfix and Dovecot (idempotent)
sudo bash scripts/configure-mail.sh
```

Note: `scripts/verify-mail.py` uses only the Python standard library; no `pip install` or virtual environment is required.

## Configuration

Copy `.env.example` to `.env` before running Docker Compose. Key variables:

| Variable | Default | Description |
|---|---|---|
| `TORMAIL_ACCOUNT_A` | `user-a` | Local part of first mailbox account |
| `TORMAIL_ACCOUNT_B` | `user-b` | Local part of second mailbox account |
| `TORMAIL_HOSTNAME` | `tormail.internal` | Internal Postfix `myhostname` |
| `TORMAIL_ENABLE_TOR` | `true` | Start Tor inside container (`false` requires `TORMAIL_ONION_DOMAIN`) |
| `TORMAIL_ENABLE_SOCKS` | `true` | Enable Tor SOCKS5 proxy on `127.0.0.1:9050` inside container |
| `TORMAIL_ONION_DOMAIN` | unset | Synthetic `.onion` override for offline testing only |
| `TORMAIL_TOR_DIR` | `/var/lib/tor/tormail` | Tor hidden service directory (created at runtime) |
| `TORMAIL_SECRETS_DIR` | `/var/lib/tormail-secrets` | Private (`0700`) generated account passwords |
| `TORMAIL_VMAIL_DIR` | `/var/vmail` | Maildir storage root |
| `TORMAIL_BACKUP_DIR` | `/backup` | Backup destination |
| `TORMAIL_BACKUP_PASSPHRASE_FILE` | `/var/lib/tormail-secrets/backup-passphrase` | Path to passphrase file (`0600`) for symmetric GPG backups |
| `TORMAIL_REQUIRE_BACKUP_MOUNT` | `false` (Docker) / `true` (script default) | Require `/backup` to be a mount point |

Never commit `.env`, generated passwords, Tor keys (`hs_ed25519_*`), or backup archives.

## Basic Usage

### Start and inspect

```bash
docker compose up -d
docker compose ps
docker compose logs --tail=50
```

Print the runtime-generated onion hostname (keep private if operating a real instance):

```bash
docker compose exec -T tormail cat /var/lib/tor/tormail/hostname
```

### Run verification checks

Direct loopback mode (works offline):

```bash
docker compose exec -T tormail python3 /opt/tormail/scripts/verify-mail.py send --mode direct --tag smoke1
docker compose exec -T tormail python3 /opt/tormail/scripts/verify-mail.py read --mode direct --tag smoke1
```

Over live Tor network (requires outbound Tor connectivity and completed bootstrap):

```bash
docker compose exec -T tormail python3 /opt/tormail/scripts/verify-mail.py send --mode tor --tag tor1
```

### Backup and restore check

See [docs/backup-and-restore.md](docs/backup-and-restore.md). Quick flow inside Docker:

```bash
docker compose exec -T tormail sh -c 'openssl rand -base64 32 > /var/lib/tormail-secrets/backup-passphrase && chmod 0600 /var/lib/tormail-secrets/backup-passphrase'
ARCHIVE="$(docker compose exec -T tormail /opt/tormail/scripts/backup-encrypted.sh)"
docker compose exec -T tormail /opt/tormail/scripts/verify-restore.sh "$ARCHIVE"
```

### Diagnostics

```bash
docker compose exec -T tormail /opt/tormail/docker/healthcheck.sh
docker compose exec -T tormail ss -H -ltn 'sport = :25 or sport = :143 or sport = :587 or sport = :9050'
docker compose exec -T tormail postfix check
docker compose exec -T tormail doveconf -n
```

### Stop and cleanup

```bash
# Stop containers (preserves Tor identity, mailboxes, secrets, and backups)
docker compose down

# Stop and permanently delete all named volumes
docker compose down -v
```

Client configuration notes for Thunderbird and K-9 Mail + Orbot are in [docs/client-setup.md](docs/client-setup.md).

## Components

```
config/torrc.example        Tor v3 onion service template
docker/entrypoint.sh        Container service startup and shutdown handler
docker/healthcheck.sh       SMTP/IMAP banner, port-25-closed, and Tor checks
scripts/configure-mail.sh   Idempotent Postfix 3.10 + Dovecot 2.4 setup
scripts/verify-mail.py      Stdlib SMTP/IMAP policy and delivery verifier
scripts/backup-encrypted.sh Symmetric AES-256 GPG backup creator
scripts/verify-restore.sh   Isolated non-destructive restore verifier
tests/test_verify_mail.py   Unit tests for verify-mail.py helpers
docs/                       Architecture, backup, and client setup notes
```

## Tests and Verification Status

Executed from a clean staging checkout on Linux with Docker Engine 29.1.3, Docker Compose 2.40.3, and Python 3.12.3 (container image built from `debian:trixie-slim` with `postfix 3.10.13`, `dovecot-imapd 2.4.1`, `tor 0.4.9.15`):

| Check | Command | Result |
|---|---|---|
| Shell syntax | `bash -n scripts/*.sh docker/*.sh` | Passed |
| Python syntax | `python3 -m py_compile scripts/verify-mail.py tests/test_verify_mail.py` | Passed |
| Unit tests | `python3 -m unittest discover -s tests -v` | Passed (5/5 tests) |
| Compose validation | `docker compose config -q` | Passed |
| Docker image build | `docker compose build` | Passed (16.9s) |
| Offline loopback smoke test | `TORMAIL_ENABLE_TOR=false ... docker compose up -d` + `verify-mail.py send --mode direct` + `healthcheck.sh` | Passed (`127.0.0.1:143` and `127.0.0.1:587` only; `554`/`235`/`554`/`550`/`553`/IMAP verified) |
| Restart persistence | `docker compose restart` + `verify-mail.py read --mode direct` | Passed (message persisted in Maildir volume) |
| Encrypted backup & restore check | `backup-encrypted.sh` + `verify-restore.sh` | Passed (`cmp OK` for onion key, Tor, Postfix, Dovecot, accounts DB, and Maildir message) |
| Live Tor onion end-to-end | `docker compose up -d` + `verify-mail.py send --mode tor` | Passed (Tor bootstrapped to 100%; SMTP `587` and IMAP `143` verified via `127.0.0.1:9050` SOCKS5) |
| Manual bare-metal/VM systemd install | Documented commands in Option B | Not re-run during containerization (previously verified on Ubuntu Server 26.04.1 LTS VM) |
| Thunderbird GUI send action | Clicking Send in compose window | Not yet separately recorded |

GitHub Actions CI (`.github/workflows/ci.yml`) has not yet been executed on GitHub.

## Known Limits

- **Academic prototype**: designed for learning and local demonstrations, not production email hosting.
- **No external mail federation**: port 25 and outbound relay are intentionally disabled; mail works only between local accounts on the same onion server.
- **Manual two-account provisioning**: `configure-mail.sh` provisions two accounts (`TORMAIL_ACCOUNT_A` and `TORMAIL_ACCOUNT_B`). There is no web UI, signup flow, or admin CLI.
- **Client UI send gap**: in the original lab records, the PC-to-mobile message was sent from a command-line SMTP client over Tor and read in K-9 Mail, and the reply from K-9 Mail was read in Thunderbird; sending directly from Thunderbird's compose button was not separately recorded.
- **No automated backup retention or off-host sync**: `backup-encrypted.sh` creates single timestamped archives on demand.
- **Loopback-only Tor dependency**: full end-to-end `.onion` reachability depends on outbound Tor network connectivity and healthy clock synchronization (UTC/NTP).
- **No formal security audit**: lacks rate limiting, quotas, MFA, and intrusion detection.

## Privacy and Security

This project should **not** be described or relied on as anonymous, audited, or production-secure.

- Tor onion services encrypt traffic across the Tor network, but Postfix and Dovecot disable TLS on local loopback hops (`127.0.0.1:587` and `127.0.0.1:143`).
- Stored messages in Maildir are unencrypted on disk; root access reveals all mail contents.
- Initial account passwords are kept in plaintext files inside `TORMAIL_SECRETS_DIR` (`0700`) so automated verification scripts can run; Dovecot stores only `{SHA512-CRYPT}` hashes.
- See [SECURITY.md](SECURITY.md) for the full list of limitations and vulnerability reporting notes.

## License and Contributing

Licensed under the MIT License (see [`LICENSE`](LICENSE)).

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and local checks.

## Contribution and Development Notes

This repository is a cleaned, containerized packaging of an academic systems-administration prototype originally developed and tested on a VirtualBox Ubuntu Server VM with Postfix, Dovecot, Tor, RAID 1 (`mdadm`), Thunderbird, and K-9 Mail + Orbot. The maintainer (`javisdk`) is the sole author of the scripts and documentation; the original workspace did not contain a `.git` repository, so git history starts with this packaged release.

Development notes: AI-assisted tooling was used during development, containerization, and documentation; configurations, scripts, and runtime checks were reviewed and verified as part of the project workflow.
