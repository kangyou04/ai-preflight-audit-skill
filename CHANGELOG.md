# Changelog

## v3.3.0 — 2026-12-22

### Security fixes (second cross-model red-team pass — 14 bypasses closed)
- **PowerShell & shell dropper evasion fixes:** detects `Net.WebClient` / `DownloadString` cradles, pipe-less `iex (...)` subexpressions (`iex (iwr -useb ...)`), short PowerShell encoded flags (`-e`, `-en`, `-enc`, `-enco*`, `/enc`) and `pwsh`, multi-line backslash-continued `curl`/`wget` pipes, pipes to `python`/`python3`/`node`/`perl`/`ruby`, and `base64 -d | sh`.
- **Closed `tests/` downgrade bypass:** active execution (`os.system`/`subprocess`/`eval`/`exec`), obfuscation (`eval(Buffer.from...)`), and active credential-file reads inside `tests/` or `test_*` files are no longer downgraded to `WARN`, while inert string fixtures remain `WARN`.
- **Closed `dist/` & `build/` blind spot:** removed `dist` and `build` from `SKIP_DIRS` so pre-built binaries and obfuscated bundles shipped inside untrusted repos or ZIPs are scanned.
- **Remote `--github` hook-script chasing & slash-branch fix:** `--github` now automatically fetches and inspects repo-local scripts invoked by `package.json` lifecycle hooks, `.vscode/tasks.json`, `.devcontainer`, and agent hooks in memory, flags committed `.pyc`/`.pyo` bytecode, and preserves `/` in multi-segment default branch names (`release/v1`).
- **Copilot `.github/instructions/*.md` & `.github/prompts/*.md` classification fix:** treated as `agent_instruction` instead of `doc`, preventing `CRITICAL` prompt injections from being downgraded to `WARN`.
- **`.vscode/settings.json` & `.gitmodules` structural inspection:** flags `task.allowAutomaticTasks: "on"`, `terminal.integrated.env.*` code-injection variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `BASH_ENV`), workspace binary hijacks, and `.gitmodules` `update = !...` command execution, option-injection URLs, and path traversal.
- **Symlink boundary protection:** `scan_local_path` inspects symlinks via `os.readlink` before opening any file or directory, flagging symlinks pointing outside the target root as `CRITICAL` (`symlink_escape`) without reading host files.
- **Hugging Face coverage expansion:** inspects standalone `chat_template.jinja` / `chat_template.json` for Jinja2 SSTI, `preprocessor_config.json` / `processor_config.json` for `auto_map`, and `.keras` / `.h5` weights for Keras `Lambda` arbitrary code execution risk (CVE-2024-3660).

### False-positive & CI supply-chain improvements
- Standalone `FromBase64String` used purely for UTF-8 text decoding (without `iex` / `Invoke-Expression` / `Assembly::Load` / `Start-Process`) no longer causes false `HIGH` blocks.
- All GitHub Actions in `security-scan.yml` and `release.yml` are now pinned to immutable 40-character commit SHAs on native Node 24 versions, with `concurrency` cancellation enabled to prevent `macos-latest` runner queue buildup.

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
