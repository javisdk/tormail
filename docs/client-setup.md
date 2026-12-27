# Client Setup Guide

These notes describe how clients connect to a live Tormail `.onion` service. Substitute your runtime-generated address (`<your-service>.onion`) and account names (`user-a`, `user-b`).

## Desktop (Thunderbird + Local Tor SOCKS5 Proxy)

1. Run a local Tor client listening on `127.0.0.1:9050`.
2. In Thunderbird: **Settings -> General -> Network & Disk Space -> Connection -> Settings**:
   - Select **Manual proxy configuration**.
   - **SOCKS Host**: `127.0.0.1`, **Port**: `9050`, select **SOCKS v5**.
   - Enable **Proxy DNS when using SOCKS v5**.
   - Leave HTTP/HTTPS proxy fields blank.
3. Add an account manually:
   - **Email address / Username**: `user-a@<your-service>.onion`
   - **Incoming (IMAP)**: server `<your-service>.onion`, port `143`, connection security `None`, authentication `Normal password`.
   - **Outgoing (SMTP)**: server `<your-service>.onion`, port `587`, connection security `None`, authentication `Normal password`.

Thunderbird warns when connection security is set to `None`. In this design, Tor provides encryption over the network to the onion service, while the local hop between Thunderbird and the local Tor proxy has no extra TLS layer.

## Android (K-9 Mail + Orbot)

1. Install Orbot and K-9 Mail.
2. In Orbot, enable VPN mode and select **K-9 Mail** to route its traffic through Tor. Connect and wait until Orbot reports connected.
3. Disable strict custom Private DNS if Android prevents `.onion` resolution through Orbot.
4. Configure K-9 Mail manually:
   - **Incoming (IMAP)**: server `<your-service>.onion`, port `143`, security `None`, auth `Normal password`, username `user-b@<your-service>.onion`.
   - **Outgoing (SMTP)**: server `<your-service>.onion`, port `587`, security `None`, auth `Normal password`, username `user-b@<your-service>.onion`.

## Verification Note

End-to-end SMTP submission (`587`) and IMAP retrieval (`143`) are verified automatically over both direct loopback and live Tor SOCKS5 via `scripts/verify-mail.py`. Manual interoperability has been validated with K-9 Mail over Orbot and Thunderbird reading over local Tor SOCKS5; sending directly from Thunderbird's compose dialog has not yet been recorded as a separate automated check.
