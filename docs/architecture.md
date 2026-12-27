# Architecture

Tormail runs three services on a single host (bare-metal/VM or container):

- **Tor** publishes a v3 onion service (`Ed25519`) forwarding only ports `587` and `143` to loopback (`127.0.0.1`).
- **Postfix** accepts authenticated SMTP submission on `127.0.0.1:587` and delivers messages locally into Maildir mailboxes. Port `25` and external relay are disabled.
- **Dovecot** serves IMAP on `127.0.0.1:143` and provides SASL authentication to Postfix via `/var/spool/postfix/private/auth`.

## Protocol Design

| Port | Protocol | Published via Tor | Auth Required | Purpose |
|---|---|---|---|---|
| 587 | SMTP submission (RFC 6409) | Yes | Yes (SASL via Dovecot) | Client message submission |
| 143 | IMAP (RFC 9051) | Yes | Yes | Mailbox sync and reading |
| 25 | SMTP relay (RFC 5321) | No | N/A | Disabled (single-server scope) |

## Message Flow

1. Client A connects to `<service>.onion:587` through its local Tor SOCKS5 proxy (or Orbot on Android).
2. Tor on the server forwards the stream to `127.0.0.1:587` (Postfix).
3. Postfix verifies credentials against Dovecot over the Unix socket `/var/spool/postfix/private/auth`.
4. Postfix enforces:
   - unauthenticated submission rejected before recipient lookup (`554`, preventing recipient enumeration)
   - external domains rejected (`554`)
   - unknown local recipients rejected for authenticated users (`550`)
   - null sender (`MAIL FROM:<>`) rejected (`554`)
   - SMTP envelope sender (`MAIL FROM`) differing from the authenticated login rejected (`553`; header-level `From:` spoofing is not separately enforced)
5. Accepted mail is delivered into `/var/vmail/<user>@<onion>/Maildir/`.
6. Client B connects to `<service>.onion:143` via Tor and reads the message over IMAP from Dovecot.

## Security Boundaries

- **Transport encryption**: Provided across the Tor network by the v3 onion service protocol. Postfix and Dovecot do not add TLS on loopback (`smtpd_tls_security_level = none`, `ssl = no`), so local IPC hops on both server and client hosts are plaintext.
- **At-rest storage**: Maildir files are not encrypted by Tormail. Root access on the server allows reading all messages. Use client-side OpenPGP if message confidentiality against the server operator is required.
- **Network exposure**: Neither a host-level loopback installation nor `docker-compose.yml` publishes ports `143`, `587`, or `25` to the host interface or public internet.
