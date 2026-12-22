# Security Policy

## Reporting a vulnerability

If you find a detection bypass, a false-negative pattern, or a vulnerability in `scripts/preflight_audit.py`:

1. **Preferred:** open a private report via GitHub → **Security** → **Report a vulnerability** on this repository.
2. Alternatively email **kangyou04@naver.com** with the subject `[ai-preflight-audit-skill] security`.

Please include a minimal, harmless reproduction (fragments instead of live payloads) and the version (`python scripts/preflight_audit.py --version`).

Do not publish working bypasses before a fix is released. Valid reports are credited in `CHANGELOG.md` unless you prefer to stay anonymous.

## Supported versions

Only the latest release receives fixes.

## Scope

This project is a read-only, signature- and structure-based preflight. It is not an antivirus or sandbox. Reports that a novel, previously unknown obfuscation technique is not detected are welcome as improvement requests.
