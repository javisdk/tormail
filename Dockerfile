FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN printf 'postfix postfix/main_mailer_type select No configuration\n' | debconf-set-selections \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        dovecot-imapd \
        gnupg \
        iproute2 \
        openssl \
        postfix \
        procps \
        python3 \
        tor \
        util-linux \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/tormail
COPY scripts/ /opt/tormail/scripts/
COPY docker/ /opt/tormail/docker/

RUN chmod 0755 \
        /opt/tormail/scripts/configure-mail.sh \
        /opt/tormail/scripts/backup-encrypted.sh \
        /opt/tormail/scripts/verify-restore.sh \
        /opt/tormail/scripts/verify-mail.py \
        /opt/tormail/docker/entrypoint.sh \
        /opt/tormail/docker/healthcheck.sh

# No host ports are published by design: SMTP (587) and IMAP (143) bind to
# 127.0.0.1 only and are exposed exclusively via the Tor onion service.
VOLUME ["/var/lib/tor/tormail", "/var/vmail", "/var/lib/tormail-secrets", "/backup"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/opt/tormail/docker/healthcheck.sh"]

ENTRYPOINT ["/opt/tormail/docker/entrypoint.sh"]
