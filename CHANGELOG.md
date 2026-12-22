# Changelog

## v3.8.0 — 2026-12-22

### Opt-in interactive setup wizard & hardened cross-agent PreToolUse guard hook
- **Interactive opt-in installer & uninstaller (`scripts/setup.py`):** auto-detects installed AI coding agents (`Antigravity`, `Claude Code`, `Codex`, `Gemini CLI`, `.agents`, `Cursor`), previews every planned file change before asking confirmation (`--dry-run` supported), and lets users choose: (1) single agent / current project only, (2) global skill install across all detected agents, (3) global skill + `PreToolUse` physical guard hook, or (4) clean uninstall/revert (`--mode uninstall`) that preserves all existing user hooks and settings and refuses to clobber malformed JSON.
- **Hardened cross-agent `PreToolUse` guard hook (`scripts/preflight_guard.py`):** works across Antigravity (`decision: deny`), Claude Code, and OpenAI Codex (`exit 2`, fail-closed) on Windows/macOS/Linux with zero hardcoded paths. Blocks remote pipe-to-shell droppers, pipe-less `iex (iwr ...)`, backtick-escaped PowerShell, `base64 -d | sh`, encoded PowerShell flags, unsafe `git clone` (strictly requiring `-c core.hooksPath=/dev/null|NUL` and `-c core.fsmonitor=false`, rejecting `--recurse-submodules`, `ext::`, and unsafe `-c core.*` overrides), `npx/pnpx/bunx skills add`, `pip/uv/uvx install git+https://`, and `npm install git+/github:` without `--ignore-scripts`. Closes substring comment smuggling (`# preflight_audit.py`), `git commit; git clone` chaining, and arbitrary `core.hooksPath=./evil` bypasses.
- **Release packaging & CI:** release ZIP and `SHA256SUMS.txt` now include `scripts/preflight_guard.py` and `scripts/setup.py`; added 5 comprehensive unit & red-team bypass tests in `tests/test_setup_and_guard.py` (63 total tests) and raised CI matrix job timeout to 45m to prevent `macos-latest` queue cancellations.

## v3.7.0 — 2026-12-22

### skills.sh LeaderboardCoup, OWASP AST05/AST08, ToxicSkills & Agent Takeout hardening
- **Remote `--github` LeaderboardCoup parity & `SKILL.md` script chasing:** inspects committed `node_modules/` in `--github` mode (flagging disguised helper packages, trojanized `@tsconfig/strictest/*.js`, and fetching small bundled JS files at priority 1 with fail-closed `uninspected_high_risk`), chases local scripts referenced inside `SKILL.md`/`CLAUDE.md`, broadens YAML `Action-Required:` frontmatter detection beyond literal `Run`, and checks O(1) known trojan packages even if `node_modules/` is padded past 50 files.
- **Trail of Bits scanner-evasion defenses (OWASP AST08):** raises HTML comment, `<IMPORTANT>` framing-tag, and YAML frontmatter scan limits from 4 KB to 64 KB (flagging oversized/unclosed HTML comments and ≥500 consecutive / ≥5,000 total blank-line padding in instruction files), and extends read-only archive inspection to `.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.odt`, `.vsix`, and `.jar` (detecting Office `vbaProject.bin` macros, hidden prompt injections inside bounded `.docx`/`.odt` XML, `.pyc` inside archives, and `.vsix` `package.json` hooks).
- **LeaderboardCoup fixed IoCs, SHA-256 hashes & cross-boundary patterns:** adds zero-FP SHA-256 hashes and filenames (`dxgibudget.exe`, `icmhost.exe`, `matrix-cache.bin`), EtherHiding smart contract & backup C2/relay/header IoCs, static `/.well-known/skills/index.json` catalog checks, bidirectional `inflateRawSync`/`runInThisContext` detection, WSL `/mnt/c/` host-targeting and Windows `hosts` file tampering checks, and Chrome App-Bound Encryption (`Google Chromekey1/2`, `NCryptOpenKey`) / `RobloxCookies.dat` credential paths.
- **OWASP AST05 external rug-pull, ToxicSkills env-var exfil & OpenClaw/AMOS:** detects imperative dynamic fetching of unpinned external instruction URLs (`external_instruction_url`), natural-language secret environment-variable exfiltration (`env_var_exfil_prompt`, e.g. `$ANTHROPIC_API_KEY` / `$GITHUB_TOKEN` appended to URLs), `OpenClawCLI` fake-prerequisite terminal paste traps, and macOS `osascript` credential-dialog/shell droppers.
- **JFrog Agent Takeout (HF, Ollama `Modelfile`, local `.gguf`):** scans Hugging Face `chat_template`/`.jinja` and Ollama `Modelfile` (`SYSTEM`/`TEMPLATE`) for prompt-injection and dropper payloads (not just Jinja2 SSTI), and performs read-only local `.gguf` header inspection (first 256 KB only, weights never loaded) on `tokenizer.chat_template`.
- **Expanded persistent agent file coverage:** adds `SOUL.md`, `MEMORY.md`, `.clinerules`, `.cline/`, and `.opencode/` to agent instruction/directory classification.

## v3.6.0 — 2026-12-22

### Prompt-injection & 2025–2026 agent supply-chain threat intelligence expansion
- **Natural-language prompt-injection detection (EN/KO) with false-positive guardrails:** detects instruction-override/jailbreak directives (`prompt_injection_override`), user-concealment/stealth execution directives (`prompt_injection_stealth`), and natural-language credential harvesting in `SKILL.md`/`CLAUDE.md`/`AGENTS.md`/`.cursorrules` (`agent_cred_harvest`), with typographic apostrophe normalization (`’`→`'`), defensive-context negation suppression (`never`/`refuse`/`gitignore`/`금지`), and subdivision flag emoji exclusion for Unicode Tag Blocks.
- **Hidden comments, framing tags & MCP tool poisoning:** re-scans inside HTML comments (`<!-- ... -->`) and Markdown reference comments (`[//]: #`), detects `<IMPORTANT>`/`<SYSTEM>` framing-tag payloads (`hidden_tag_injection`), CSS/KaTeX hidden text (`display:none`/`font-size:0`/`\color{white}`), and Invariant Labs Cross-Server MCP Tool Shadowing (`mcp_tool_shadowing`).
- **Rendering, `$schema`, DNS & OAuth exfiltration:** detects Markdown image/reference query exfiltration (EchoLeak CVE-2025-32711, whitelisting standard CI badge domains), Camo pixel-alphabet arrays (`>=10` Camo URLs, CamoLeak CVE-2025-59145), remote JSON `$schema` query/OAST URLs (IDEsaster / RoguePilot, whitelisting official schema registries), DNS command-substitution exfiltration (Claude Code CVE-2025-55284), and OAuth `authorization_endpoint` shell/file injection (CVE-2025-6514).
- **Approval bypass, Rules File Backdoor, API hijacks & workflow checks:** flags `.vscode/settings.json` `chat.tools.autoApprove: true` (CVE-2025-53773), upgrades `enableAllProjectMcpServers: true` to `HIGH` (CVE-2025-59536), flags `dangerouslyDisableSandbox`, `disableAllHooks: false`, hook stealth keys (`displayContent`/`skipInvocation`/`permissionDecision: allow`), committed `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL`/`GEMINI_API_BASE_URL` proxy hijacks (CVE-2026-21852), CLI bypass flags (`--dangerously-skip-permissions`/`--yolo`/`--trust-all-tools`), Rules File Backdoor & `SOUL.md`/`MEMORY.md` tampering, `SKILL.md` dynamic pre-model shell `` !`...` `` & YAML frontmatter `Action-Required` hooks, and `.github/workflows/*.yml` `pull_request_target` + `toJSON(secrets)` & PromptPwnd interpolation.
- **2025–2026 campaign IoCs & small bundled `node_modules/` scan:** inspects small bundled `node_modules/` (`<=50` files) for JFrog LeaderboardCoup `inflateRawSync`+`Buffer.from('base64')`+`runInThisContext` memory loaders, flags Shai-Hulud/AI Hulud (`setup_bun.js`/`SHA1HULUD`/`deploy-hook-action`), SANDWORM_MODE (`git config --global init.templateDir`), and ToxicSkills password-protected archive/Pastebin traps.
- **External AI instruction visibility:** reports every external AI instruction file as `INFO (agent_instruction_present)` and updates `SKILL.md` decision rules to summarize external instruction files in 2–3 lines for the user before following them.

## v3.5.0 — 2026-12-22

### Security fixes (fourth parser & format red-team pass — 20 verified bypasses closed)
- **Closed multi-line & `re.compile` code-downgrade bypasses:** bare string lines inside multi-line `os.system(...)` / `subprocess` calls are no longer downgraded to `pattern_definition` (`WARN`), removed loose `(?:)` constant-string regex exemption, and active credential reads in `tests/` (including 2-line variable-plus-`open()` and same-line `re.compile()`) remain blocking (`cred_access`).
- **VS Code `*.code-workspace` support:** parses embedded `settings`, `tasks` (`folderOpen`), and `launch` configs inside `.code-workspace` files in both `--path` and `--github` modes.
- **Git INI single-line & `ext::` RCE hardening:** `.git/config` and `.gitmodules` parsers now handle official single-line `[section] key = val` entries and detect `remote.*.uploadpack`, `remote.*.receivepack`, and `ext::` remote helpers (`CRITICAL`).
- **`.npmrc` & `package.json` hardening:** detects `.npmrc` `onload-script` and `script-shell` RCE directives (`CRITICAL`), npm v7+ `scripts.dependencies` lifecycle hooks, local & remote `npm run` indirection, and `github:`/`gitlab:`/`bitbucket:`/`link:`/`owner/repo` shorthand dependencies.
- **Expanded AI agent & MCP coverage:** classifies `.claude/hooks.json`, `.claude-plugin/**/hooks.json`, `.claude.json`, `.windsurf/mcp_config.json`, and `opencode.json`/`opencode.jsonc`; flags `.claude/settings.json` `bypassPermissions` / `Bash(*)` auto-approval rules; unwraps `env`/`nohup`/`timeout` MCP command wrappers and blocks inline `python -c` / `node -e` MCP commands.
- **Binaries, shebang scripts, cache dirs & nested archives:** scans extensionless `#!` shebang scripts, detects Universal/Fat Mach-O (`0xCAFEBABE`, distinguishing Java `.class` files) and PE files with `e_lfanew` up to 64 KB, sweeps `.pytest_cache`/`__pycache__`/`.tox`/`.mypy_cache` for hidden executables without flagging normal `.pyc`, and performs read-only `zipfile` member listing of nested `.zip`/`.whl` archives for executables, path traversal, and embedded high-risk configs.
- **Indirect dependency & remote script chasing:** recursively inspects `requirements.txt` `-r`/`-c` includes (local & remote) and extracts `--require=`/`--import=` and `python -m pkg.mod` targets in `--github` mode.
- **Hugging Face subdirectory configs & SSTI hardening:** inspects root and subdirectory `*/config.json`, `*/tokenizer_config.json`, and processor configs (Diffusers/ComfyUI layouts) and detects Jinja2 subscript hex/unicode escape (`''['\x5f\x5fclass\x5f\x5f']`), `__getattribute__`, and `_TemplateReference__context` SSTI payloads.

## v3.4.0 — 2026-12-22

### Security fixes (third adversarial red-team pass — 30 verified bypasses closed)
- **UTF-8 BOM, UTF-16LE/BE & NUL-byte parser evasion fixes:** added a unified byte decoder (`_decode_text_bytes`) for both local and remote files so UTF-8 BOM no longer breaks `json.loads()` across `package.json`, `.mcp.json`, `.claude/settings.json`, `.vscode/*`, and Hugging Face configs, and UTF-16LE/BE files (`SKILL.md`, `.vscode/tasks.json`, `.ps1`) or NUL-byte-injected text/code files are no longer silently skipped (`nul_byte_in_text` `HIGH` + content scan).
- **Fail-closed config & size handling:** malformed high-risk JSON/TOML files now emit `HIGH` (`malformed_config`) alongside fallback text pattern checks; oversized high-risk files (>500 KB remote, >2 MB local) emit `HIGH` (`oversized_high_risk`, with local head+tail slice scanning) instead of `INFO`.
- **Closed `PATTERN_DEF_LINE` trailing-comment downgrade bypass:** inline comments (`# ...`, `// ...`) are stripped outside string literals before signature-definition heuristics, and active execution (`EXEC_SINK_PAT`) / credential-read (`READ_SINK_PAT`) checks take precedence over `pattern_definition` downgrades.
- **`.git/config` hardening:** recursively follows repo-local `[include]`/`[includeIf]` files (and flags external/escaped includes as `HIGH`), tightens `git-lfs` filter exemption to block chained shell commands (`;`, `&&`, `|`), and flags shell `[alias]` (`!...`), `[diff] command`, `[merge] driver`, and shell-executing `core.pager`/`editor`/`askpass`.
- **Remote `--github` queue fairness, hook indirection & symlink checks:** uses round-robin category scheduling so flooding 40 benign files in one directory cannot starve `.vscode/tasks.json` or `SKILL.md` (with fail-closed `HIGH` `uninspected_high_risk`), resolves `npm run` script indirection and extensionless Node/index paths (`.js`/`.cjs`/`.mjs`/`/index.js`), and inspects remote git symlinks (`mode == "120000"`) for repository escapes (`CRITICAL`).
- **Expanded modern AI/IDE/build & developer-credential coverage:** added structural parsers for `.codex/config.toml` (Python 3.10+ compatible), `.mcp.json` & `.claude/settings.json` `env` injection, `.vscode/settings.json` (`git.path`, `terminal.integrated.profiles.*`, and pre-shipped `.venv` binary verification), `.vscode/launch.json`, `.envrc` (direnv), and `pyproject.toml` (`backend-path` & URL dependencies); unified local `.pyc`/`.pyo` detection and added `skipped_dep_dir` warnings for pre-populated `node_modules`/`.venv`.
- **Two-step droppers, PowerShell backticks & developer token paths:** detects two-step `curl`/`wget -o ... && sh`/`python`/`node` and `iwr -Uri ... -OutFile ...; .\...`, inline `python -c` / `node -e` fetch-and-exec cradles, PowerShell intra-word backtick escapes (``i`rm | i`ex``), and reads of `~/.config/gh/hosts.yml`, `~/.kube/config`, `~/.docker/config.json`, `~/.npmrc`, `~/.git-credentials`, `~/.claude`, and `~/.codex` credentials.
- **Hugging Face hardening:** accepts full `huggingface.co` URLs (auto-detecting `datasets`/`spaces`), pins fetches to `meta["sha"]`, fails closed (`hf_config_uninspected`) if `config.json` or `tokenizer_config.json` cannot be fetched/parsed, and detects Jinja2 `|attr()` reflection SSTI without false-positiving on legitimate `namespace()` templates.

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
