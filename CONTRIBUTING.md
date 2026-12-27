# Contributing

Contributions that improve portability, documentation accuracy, automated tests, or security hygiene are welcome.

## Guidelines

1. Never commit real `.onion` addresses, Tor private keys (`hs_ed25519_*`), passwords, `.env` files, backup archives, or screenshots containing personal or host information.
2. Keep changes focused and match the existing shell/Python style (`set -euo pipefail` in Bash, standard library only in Python).
3. Test changes locally before opening a pull request:

```bash
# Shell syntax
bash -n scripts/*.sh docker/*.sh

# Python syntax & unit tests
python3 -m py_compile scripts/verify-mail.py tests/test_verify_mail.py
python3 -m unittest discover -s tests -v

# Docker Compose validation & build
docker compose config -q
docker compose build
```

4. If you change configuration templates or runtime behavior, update `README.md` and the relevant file under `docs/` in the same change.
5. Keep technical claims accurate and verifiable: document known limitations explicitly and never claim formal audits, certifications, or federation support that do not exist.
