# Changelog

## v3.2.0 — 2026-12-22

### Security fixes (detection bypasses found in internal red-team review)
- `.git/config` is now parsed as INI. Previously real settings such as `fsmonitor = ./evil.sh` under `[core]` were missed because the scanner searched for the literal text `core.fsmonitor`.
- Removed the name/path-based "skip own documentation" logic. A malicious `SKILL.md` containing this tool's name, or a file named `scripts/preflight_audit.py`, could bypass scanning. Now only byte-identical copies of the genuine tool (SHA-256 verified) are skipped.
- npm lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`) are now checked.
- A single BiDi/Tag control character (Trojan Source) is now flagged; emoji ZWJ sequences no longer cause false positives.
- Executables are detected by magic bytes (PE/ELF/Mach-O), including disguised files such as a PE named `model.dat`.
- Files that cannot be read (locked or quarantined by antivirus) are now reported as `WARN unreadable_file` instead of being skipped silently.

### Detection improvements
- Active `.git/hooks/*` shipped in archives, custom git filter drivers, shell credential helpers.
- `.vscode/tasks.json` `folderOpen` and agent settings `hooks` are parsed structurally.
- `trust_remote_code=True`, pickle/`torch.load` without `weights_only=True`, droppers inside code.
- Non-PyPI `--index-url` / `--extra-index-url`, non-npmjs `.npmrc` registries.
- `--github` now fetches high-risk files in memory (tasks, MCP, devcontainer, agent settings/instructions, package.json, workflows, README) and inspects their contents; handles truncated trees and more URL forms.

### Fewer false positives
- `--fail-on WARN|HIGH|CRITICAL` (default `HIGH`). Documentation mentions are `WARN`; normal `.github/` workflows and README files no longer block.
- Hugging Face pickle files are `WARN` when safetensors/gguf alternatives exist (`HIGH` only if pickle is the only option).
- Findings in `tests/` fixtures are reported one level lower (never hidden).
- `devcontainer` container-side lifecycle commands are `WARN` unless they contain droppers; `initializeCommand` (runs on the host) stays `CRITICAL`.

### Distribution & trust
- License changed to **MIT** so anyone can use, modify, and redistribute it.
- Tagged releases with `SHA256SUMS.txt`; install instructions pin a release version and verify hashes.
- CI runs unit tests on Ubuntu, Windows, and macOS (plus Python 3.10) and self-audits the repository, alongside Trivy.
- `SKILL.md` is now in English with Korean trigger words, and instructs agents to call the script by absolute path.
- Added `SECURITY.md` and this changelog.

## v3.1.0
- Cross-platform CLI `scripts/preflight_audit.py`, `.devcontainer` and `.mcp.json` checks, unit tests, Trivy CI.

## v3.0.0
- Source-code stealer/obfuscation scan, unofficial dependency URLs, Hugging Face preflight.
