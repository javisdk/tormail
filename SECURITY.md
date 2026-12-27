# Security Policy

Tormail is a self-hosted, single-server internal email stack (Postfix + Dovecot) published exclusively as a Tor v3 onion service. It has **not** undergone a formal third-party security audit and should be operated with a clear understanding of the boundaries listed below.

## Known Design Limitations

- **No TLS inside the local hops.** Postfix (`127.0.0.1:587`) and Dovecot (`127.0.0.1:143`) disable SMTP/IMAP TLS (`smtpd_tls_security_level = none`, `ssl = no`). Traffic across the Tor network benefits from Tor onion-service encryption, but traffic on loopback inside the server and client hosts travels in plaintext.
- **No encryption at rest for Maildir.** Messages stored in `/var/vmail` can be read by any user with `root` privileges on the server. End-to-end content confidentiality requires client-side encryption such as OpenPGP.
- **Plaintext password files for initial provisioning.** `scripts/configure-mail.sh` writes generated initial account passwords to `TORMAIL_SECRETS_DIR` (`0700`) so verification scripts can read them. Dovecot itself stores only `{SHA512-CRYPT}` hashes.
- **No abuse controls or hardening for multi-user deployments.** There is no rate limiting, Fail2ban, quota enforcement, MFA, or automated key rotation.
- **No external mail federation.** Port 25 and outbound relay are intentionally disabled.

## Reporting Vulnerabilities

If you discover a bug or security issue in this repository:

1. Do **not** publish real onion addresses, private keys, credentials, or personal data in public issues.
2. Open a private security advisory (if enabled on the hosting platform) or contact the repository maintainer privately with reproduction steps using synthetic values.
3. Wait for confirmation before publicly disclosing details that could affect other users.
