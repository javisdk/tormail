<div align="center">

# Tormail

**Self-hosted internal mail server over Tor v3 onion services** — Postfix 3.10 + Dovecot 2.4, zero public ports, port 25 disabled, and AES-256 GPG backup verification.

<p>
  <a href="#quick-start"><img src="assets/buttons/quick-start.svg" alt="Quick Start" width="124" height="36"></a>
  <a href="#option-a-docker-compose-recommended"><img src="assets/buttons/docker.svg" alt="Docker Setup" width="134" height="36"></a>
  <a href="#one-command-verification"><img src="assets/buttons/verify.svg" alt="Verify E2E" width="118" height="36"></a>
  <a href="SECURITY.md"><img src="assets/buttons/security.svg" alt="Security Policy" width="104" height="36"></a>
  <a href="#documentation"><img src="assets/buttons/docs.svg" alt="Documentation" width="84" height="36"></a>
</p>

</div>

---

Tormail packages a single-server internal email stack (Postfix + Dovecot + Maildir) exposed exclusively as a Tor v3 (`Ed25519`) onion service. It binds SMTP submission (`587`) and IMAP (`143`) strictly to loopback (`127.0.0.1`), disables port `25` and external mail relay, and ships zero-dependency verification and encrypted backup/restore tooling.

## Architecture

![Tormail mail flow: Thunderbird and K-9 Mail connect through Tor SOCKS to the Tor v3 onion service, which forwards SMTP 587 to loopback Postfix and IMAP 143 to loopback Dovecot; both use Maildir, with a separate AES-256 GPG backup path.](assets/mail-flow.png)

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

See [docs/architecture.md](docs/architecture.md) for protocol design, message flow, and explicit security boundaries.

## Key Capabilities

- **Tor v3 onion-only exposure**: publishes authenticated SMTP submission (`587`) and IMAP (`143`) over an `Ed25519` hidden service; port `25` and outbound relay are disabled.
- **Single-server internal delivery**: Postfix `3.10` + Dovecot `2.4` with Maildir storage under `/var/vmail` and Dovecot SASL over `/var/spool/postfix/private/auth`.
- **Enforced SMTP/IMAP policies** (automated via `scripts/verify-mail.py`):
  - unauthenticated send rejected before recipient lookup (`554 Access denied`, preventing recipient enumeration)
  - authenticated SASL login accepted (`235 authenticated`)
  - external domain relay rejected (`554 Relay access denied`)
  - unknown local recipient rejected for authenticated users (`550 User unknown in virtual mailbox table`)
  - null sender (`MAIL FROM:<>`) rejected (`554 Null sender not allowed`)
  - SMTP envelope sender (`MAIL FROM`) mismatch rejected (`553 rejected`; header-level `From:` spoofing is not checked separately)
  - accepted local delivery retrieved over IMAP `143` with exact `Subject` header verification
- **Idempotent provisioning**: generates random per-account passwords (`openssl rand -hex 24`) stored in a `0700` secrets directory and writes `{SHA512-CRYPT}` hashes only to Dovecot's `passwd-file`.
- **Encrypted backup and restore checks**: symmetric AES-256 GPG archives (`scripts/backup-encrypted.sh`) with atomic writes (`flock` + `mktemp`) and non-destructive byte-for-byte validation (`scripts/verify-restore.sh`).
- **Hardened container defaults**: `debian:trixie-slim`, no published host ports, `cap_drop: [ALL]` with minimal `cap_add`, `no-new-privileges:true`, named persistent volumes, and a built-in health check.
- **Zero external Python dependencies**: `scripts/verify-mail.py` and unit tests use the Python standard library only.

## Quick Start

### Option A: Docker Compose (Recommended)

Requirements: Docker Engine 24+ and Docker Compose v2.

```bash
cp .env.example .env
docker compose build
docker compose up -d
```

For offline or CI environments without outbound Tor connectivity, run loopback-only protocol verification with a synthetic v3 onion domain:

```bash
TORMAIL_ENABLE_TOR=false \
TORMAIL_ONION_DOMAIN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion \
docker compose up -d
```

### Option B: Manual Linux Installation

Required packages and versions:

- `Postfix 3.10+`
- `Dovecot 2.4+`
- `Tor`
- `openssl`, `gnupg`, `python3`, `util-linux`

> **Version compatibility note:** Automated container builds and CI smoke tests target Debian 13 (`debian:trixie-slim`) with Postfix `3.10.13` and Dovecot `2.4.1`. Older distribution releases shipping Dovecot `2.3` (such as Debian 12, Ubuntu 24.04 LTS, or RHEL 9) must use **Option A (Docker Compose)** because `scripts/configure-mail.sh` generates Dovecot `2.4` configuration syntax.

#### Debian 13+ / Ubuntu 25.10+ / 26.04+ (APT)

```bash
sudo apt-get update
sudo systemctl mask --runtime postfix.service postfix@-.service dovecot.service
printf 'postfix postfix/main_mailer_type select No configuration\n' | sudo debconf-set-selections
sudo apt-get install --no-install-recommends postfix dovecot-imapd tor openssl gnupg python3 util-linux
```

#### Fedora / RHEL-family (DNF)

```bash
sudo dnf install postfix dovecot tor openssl gnupg2 python3 util-linux

# Confirm Postfix 3.10+ and Dovecot 2.4+ before provisioning
postconf mail_version
dovecot --version
```

#### Arch Linux (pacman)

```bash
sudo pacman -S --needed postfix dovecot tor openssl gnupg python util-linux

# Confirm Postfix 3.10+ and Dovecot 2.4+ before provisioning
postconf mail_version
dovecot --version
```

#### Common post-install steps

1. Copy the `HiddenServiceDir` / `HiddenServicePort` block from [config/torrc.example](config/torrc.example) into `/etc/tor/torrc`. Ensure `/var/lib/tor/tormail` is owned by your distribution's Tor user (`debian-tor` on Debian/Ubuntu, `toranon` on Fedora/RHEL, `tor` on Arch).
2. Restart Tor so `/var/lib/tor/tormail/hostname` is created:
   - Debian/Ubuntu: `sudo systemctl restart tor@default`
   - Fedora/RHEL/Arch: `sudo systemctl restart tor`
3. Provision Postfix and Dovecot (idempotent; auto-detects `default_database_type` such as `hash` or `lmdb` on Arch):

```bash
sudo bash scripts/configure-mail.sh
```

Note: on Fedora/RHEL-family hosts, review SELinux contexts and unit names if services are denied access to `/var/spool/postfix/private/auth` or `/var/vmail`. On Fedora/RHEL and Arch, stop/mask any pre-existing `postfix`/`dovecot` units if they conflict during initial setup.

## One-Command Verification

With the container running (either live Tor or offline loopback mode), verify service health, SMTP/IMAP policy enforcement, port isolation, and AES-256 backup/restore integrity in one command:

```bash
docker compose exec -T tormail sh -ec '
  /opt/tormail/docker/healthcheck.sh
  ss -H -ltn "sport = :25 or sport = :143 or sport = :587 or sport = :9050"
  python3 /opt/tormail/scripts/verify-mail.py send --mode direct --tag smoke1
  python3 /opt/tormail/scripts/verify-mail.py read --mode direct --tag smoke1
  test -s /var/lib/tormail-secrets/backup-passphrase || (umask 077 && openssl rand -base64 32 > /var/lib/tormail-secrets/backup-passphrase && chmod 0600 /var/lib/tormail-secrets/backup-passphrase)
  archive="$(/opt/tormail/scripts/backup-encrypted.sh)"
  /opt/tormail/scripts/verify-restore.sh --require-message "$archive"
'
```

To verify end-to-end reachability over the live Tor network (requires `TORMAIL_ENABLE_TOR=true` and `Bootstrapped 100%`):

```bash
docker compose exec -T tormail python3 /opt/tormail/scripts/verify-mail.py send --mode tor --tag tor-e2e --timeout 90
```

## Configuration

Copy `.env.example` to `.env` before running Docker Compose.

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
| `TORMAIL_BACKUP_PASSPHRASE_FILE` | `${TORMAIL_SECRETS_DIR}/backup-passphrase` | Path to passphrase file (regular, `st_nlink == 1`, owned by `root` / `uid 0`, mode `0600` or `0400`, single valid UTF-8 LF line, no C0/DEL/C1 control chars or whitespace-only, max `1024` bytes) for symmetric GPG backups |
| `TORMAIL_REQUIRE_BACKUP_MOUNT` | `false` (Docker) / `true` (script default) | Require `/backup` to be a mount point |
| `TMPDIR` | `/tmp` (when unset) | Optional temporary directory override; when set, must be a canonical absolute path without trailing slashes or symlinked parents (`backup-encrypted.sh`, `verify-restore.sh`, `configure-mail.sh`) |

Never commit `.env`, generated passwords, Tor keys (`hs_ed25519_*`), or backup archives.

## Operations Reference

```bash
# Start, inspect, and view logs
docker compose up -d
docker compose ps
docker compose logs --tail=50

# Print the runtime-generated onion hostname (keep private on live instances)
docker compose exec -T tormail cat /var/lib/tor/tormail/hostname

# Service diagnostics
docker compose exec -T tormail /opt/tormail/docker/healthcheck.sh
docker compose exec -T tormail postfix check
docker compose exec -T tormail doveconf -n

# Stop (preserves volumes) / stop and wipe all volumes
docker compose down
docker compose down -v
```

## Verification Proof

Executed on Linux with Docker Engine, Docker Compose v2, and Python 3.12 (`debian:trixie-slim` image with `postfix 3.10.13`, `dovecot 2.4.1-4`, `tor 0.4.9.15`):

| Check | Command | Observed Result |
|---|---|---|
| SVG button XML | `python3` (`xml.etree.ElementTree.parse`) | Passed (`5/5` SVGs valid XML) |
| Shell syntax | `bash -n scripts/*.sh docker/*.sh` | Passed |
| Python syntax | `python3 -m py_compile scripts/verify-mail.py tests/test_verify_mail.py` | Passed |
| Unit tests | `python3 -m unittest discover -s tests -v` | Passed (`50/50` tests) |
| Compose validation | `docker compose config -q` | Passed |
| Docker image build | `docker compose build` | Passed |
| Health check & port isolation | `healthcheck.sh` + `ss -H -ltn ...` | `healthy`; only `127.0.0.1:143`, `127.0.0.1:587` (and `127.0.0.1:9050` with Tor enabled); port `25` closed |
| Offline SMTP/IMAP policy check | `verify-mail.py send --mode direct --tag smoke1` | `554 Access denied` (unauth + unknown recipient), `235 authenticated`, `554 Relay access denied`, `550 User unknown`, `554 Null sender not allowed`, `553 rejected`, exact IMAP `Subject` verified |
| Offline IMAP read check | `verify-mail.py read --mode direct --tag smoke1` | Passed (`Tormail SMTP/IMAP verification smoke1`) |
| Encrypted backup & restore | `backup-encrypted.sh` + `verify-restore.sh` | Passed (`AES256.CFB`, `cmp OK` on Onion hostname, Onion public key, Onion private key, Tor config, Postfix config, Dovecot config, mail accounts DB, and Maildir message) |
| Live Tor onion end-to-end | `TORMAIL_ENABLE_TOR=true` + `verify-mail.py send --mode tor --tag tor-e2e --timeout 90` | Passed (`Bootstrapped 100%`, SMTP `587` and IMAP `143` verified via `127.0.0.1:9050` SOCKS5) |
| Host-level systemd install | Option B manual commands | Verified previously on Ubuntu Server 26.04.1 LTS; not re-run during container packaging |

GitHub Actions CI runs the syntax checks, unit tests, compose validation, and offline Docker smoke/backup test automatically via [.github/workflows/ci.yml](.github/workflows/ci.yml).

## Repository Layout

```text
assets/buttons/             Self-hosted SVG navigation buttons
config/torrc.example        Tor v3 onion service template
docker/entrypoint.sh        Container service startup and shutdown handler
docker/healthcheck.sh       SMTP/IMAP banner, port-25-closed, and Tor checks
scripts/configure-mail.sh   Idempotent Postfix 3.10 + Dovecot 2.4 setup
scripts/verify-mail.py      Stdlib SMTP/IMAP policy and delivery verifier
scripts/backup-encrypted.sh Symmetric AES-256 GPG backup creator
scripts/verify-restore.sh   Isolated non-destructive restore verifier
tests/test_verify_mail.py   Unit and shell/security regression tests
docs/                       Architecture, backup, and client setup guides
```

## Documentation

- [Architecture & Security Boundaries](docs/architecture.md)
- [Backup & Restore Verification](docs/backup-and-restore.md)
- [Client Setup (Thunderbird & K-9 Mail + Orbot)](docs/client-setup.md)
- [Security Policy](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)

## Known Limits and Security Boundaries

- **Single-server internal mail only**: port `25` and external relay are disabled by design; federation with external domains is not supported.
- **Loopback plaintext hops**: Tor v3 encrypts traffic across the Tor network, but Postfix (`127.0.0.1:587`) and Dovecot (`127.0.0.1:143`) disable TLS (`smtpd_tls_security_level = none`, `ssl = no`), so local IPC hops on server and client hosts are plaintext.
- **Maildir unencrypted at rest**: stored messages in `/var/vmail` are readable by anyone with `root` access on the server. Use client-side OpenPGP if message confidentiality against the server host is required.
- **No formal third-party audit**: there is no rate limiting, Fail2ban, quota enforcement, MFA, or automated key rotation.
- **Two-account default provisioning**: `scripts/configure-mail.sh` provisions `TORMAIL_ACCOUNT_A` and `TORMAIL_ACCOUNT_B`; there is no web UI, signup flow, or admin CLI.
- **Initial password files**: generated passwords are stored in `TORMAIL_SECRETS_DIR` (`0700`) so automated verification scripts can run; Dovecot itself stores only `{SHA512-CRYPT}` hashes.
- **No automated backup retention or off-host sync**: `scripts/backup-encrypted.sh` produces single timestamped archives on demand.
- **Tor network and clock dependency**: live `.onion` reachability depends on outbound Tor connectivity and accurate UTC/NTP system time.

See [SECURITY.md](SECURITY.md) for vulnerability reporting notes.

## License

MIT License — see [LICENSE](LICENSE). Maintained by `javisdk`.
