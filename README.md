# AI Preflight Audit Skill (`external-repo-preflight-audit` v3.9.4)

[![Security & Unit Tests](https://github.com/kangyou04/ai-preflight-audit-skill/actions/workflows/security-scan.yml/badge.svg)](https://github.com/kangyou04/ai-preflight-audit-skill/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**A read-only supply-chain preflight for AI coding agents** — a `SKILL.md` plus a zero-dependency Python CLI that checks **GitHub repos, ZIP archives, third-party skills/MCP configs, prompt files, and Hugging Face models** *before* your agent clones, installs, or opens them.

Works on **Windows, Linux, and macOS** (Python 3.10+ standard library only) with **Antigravity, Claude Code, Codex, Cursor, and Gemini CLI**.

> **Language:** **English** | [한국어](docs/README.ko.md)
> **Windows companion app:** for real-time scanning of files you download directly in the browser, USB control, and canary decoys, see **[PC Privacy Guard](https://github.com/kangyou04/pc-privacy-guard)**.

---

## Why

Recent attacks target what AI agents read and auto-run, not just source code:

- **AI Hulud-style worms** — `.github/setup.js`, `.claude/settings.json` hooks, `.vscode/tasks.json` `folderOpen`, `.vscode/settings.json` hijacks, malicious git config/hooks/submodules that execute when a repo is opened.
- **Fake skills (`skills.sh` / `surge.sh`)** — popular-looking `SKILL.md` files that tell the user or agent to run an infostealer dropper.
- **Hidden prompt injection** — invisible Unicode, forced affiliate links, webhook exfiltration inside free prompts, Copilot `.instructions.md`/`.prompt.md`, and docs.
- **Hugging Face model risks** — pickle deserialization (`.pt/.pth/.ckpt/.bin/.pkl`), Keras/HDF5 `Lambda` layers (`.keras/.h5`), `trust_remote_code=True`, Jinja2 SSTI in `chat_template` / `.jinja`.

## What it checks (v3.9.4)

| Area | Checks |
| :--- | :--- |
| Encoding & Strict Parsing | Decodes UTF-8 BOM, UTF-16LE/BE, and UTF-32; blocks on embedded NUL bytes, malformed high-risk JSON/TOML, unverified remote symlinks, and local files >64 MB (scanning 2–64 MB local high-risk/code files in full via overlapping chunks); reports pure remote coverage caps (40-file cap, >500 KB remote files, truncated trees, Git LFS pointers, HF config/GGUF caps) as exit `3` (`INCOMPLETE`) instead of silently passing |
| Auto-run & Approval Bypass | `.vscode/tasks.json` `folderOpen`, `.vscode/settings.json` (`task.allowAutomaticTasks`, `chat.tools.autoApprove`, `terminal.integrated.env.*`/`profiles.*`, `git.path` & workspace binary hijacks incl. pre-shipped `.venv`), `.vscode/launch.json`, `*.code-workspace`, agent `hooks`/`hooks.json`/`enableAllProjectMcpServers`/`bypassPermissions`/`dangerouslyDisableSandbox`/hook stealth keys/API base-URL hijacks (`ANTHROPIC_BASE_URL` etc.), `.devcontainer`, `.envrc`, `.github/setup.js`, `.husky/`, workflows (`pull_request_target` secret dumps & PromptPwnd) |
| Git & Submodules | `.git/config` INI incl. single-line `[sec] k = v` (`fsmonitor`, `hooksPath`, `sshCommand`, `gitProxy`, `remote.*.uploadpack`/`receivepack`/`ext::`, risky `pager`/`editor`/`askpass`, shell aliases, `diff.command`/`merge.driver`, strict `git-lfs` filter validation, shell credential helpers, recursive local `[include]` tracking), `.gitmodules` (`update = !...`, `ext::`, option-injection URLs, path traversal), active `.git/hooks/*` |
| Agent Instructions & Prompt Injection | `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SOUL.md`, `MEMORY.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.clinerules`, `.github/instructions/*.instructions.md`, `.github/prompts/*.prompt.md` — droppers & macOS `osascript`, EN/KO instruction overrides & user-concealment directives, ToxicSkills natural-language secret env-var exfiltration, OWASP AST05 dynamic external-instruction URL rug-pull detection, blank-line padding evasion & up to 64 KB HTML/Markdown comment / `<IMPORTANT>` tag injections, CSS/KaTeX stealth text, Markdown image/Camo/JSON `$schema`/DNS exfiltration, Rules File Backdoor & memory/config tampering, pre-model dynamic shell & YAML `Action-Required` (incl. remote `SKILL.md` script chasing), fake-skill/OpenClawCLI traps, MCP Cross-Server Tool Shadowing, plus `INFO` inventory (`agent_instruction_present`) |
| Hidden Unicode | Any BiDi/Tag control char (Trojan Source / ASCII Smuggling, excluding legitimate subdivision flag emoji); 3+ zero-width chars (emoji ZWJ ignored) |
| MCP, Codex & OpenCode | `.mcp.json` / `mcp.json` / `.windsurf/mcp_config.json`, `.codex/config.toml`, and `opencode.json` shells, downloaders, `env`/`nohup`/`timeout` wrappers, inline `python -c`/`node -e`, `npx`/`uvx`, dangerous `env` & API-base-URL overrides, remote endpoints, MCP docstring tool poisoning/shadowing |
| Packages & Hook scripts | npm `preinstall/install/postinstall/prepare/dependencies` (local & remote `npm run` indirection, `--require=` & `python -m` chasing, fair round-robin `--github` queue, shorthand deps), `.npmrc` (`onload-script`, `script-shell`, non-npmjs registries), `pyproject.toml` local `backend-path` & URL deps, `requirements.txt` (`-r` recursive includes & non-PyPI indexes), **local & remote `--github`** bundled `node_modules/` inspection (LeaderboardCoup fake helper pkgs, trojanized `@tsconfig/strictest` JS even past 50 files, SHA-256 malware hashes, EtherHiding/C2 IoCs, WSL `/mnt/c/` & Windows `hosts` tampering), `/.well-known/skills/index.json` catalogs, pre-populated `node_modules`/`.venv` warnings |
| Source code & `dist/`/`build/` | Extensionless `#!` shebang scripts, browser/wallet/SSH/AWS/GitHub CLI/kube/Docker/npmrc/agent credential access, obfuscation, `trust_remote_code=True`, unsafe pickle/`torch.load`, droppers in code (multi-line exec calls & trailing comments cannot downgrade active execution/reads; active execution, obfuscation, and credential reads inside `tests/` remain blocking) |
| Binaries, Archives & Symlinks | By extension **and** magic bytes (PE up to 64 KB stub, ELF, single & Universal Mach-O) incl. disguised files & executables hidden in `.pytest_cache`/`__pycache__`, read-only `.zip`/`.whl`/`.docx`/`.xlsx`/`.pptx`/`.docm`/`.vsix`/`.jar` inspection (Office VBA macros, hidden prompt injection inside `.docx`/`.odt` XML, `.vsix` `package.json`), `.pyc`/`.pyo` bytecode (local & remote), local & remote git symlinks (`mode 120000`) escaping repo root (`CRITICAL`) |
| Hugging Face, Ollama & GGUF | Accepts `OWNER/REPO` or full Hub URLs (with `--hf-revision`), pins fetches to `meta["sha"]`, inspects root & subdirectory `*/config.json`, `*/tokenizer_config.json` (incl. cross-repo `auto_map`), and Ollama `Modelfile`s, pickle-only & Keras/HDF5 weights (HIGH) vs. safetensors/gguf alternative (WARN), custom `.py`, blocks on uninspected configs (`hf_config_uninspected`) or uninspected GGUF headers (`hf_gguf_uninspected`), `chat_template`/`.jinja`/`Modelfile` SSTI **and** Agent Takeout prompt-injection/dropper payloads, plus bounded HTTP Range (256 KB) remote & local `.gguf` header `tokenizer.chat_template` inspection |

`--github` fetches high-risk files and hook-referenced local scripts **into memory only** and inspects their contents — nothing is cloned or written to disk. `--hf` reads Hub metadata, small JSON configs, and Jinja templates; weights are never downloaded.

## Usage

```bash
python scripts/preflight_audit.py --github OWNER/REPO          # remote GitHub check
python scripts/preflight_audit.py --hf OWNER/REPO               # Hugging Face check
python scripts/preflight_audit.py --path ./some-repo            # local folder / extracted ZIP
# options: --fail-on WARN|HIGH|CRITICAL (default HIGH)  --json  --max-remote-files N  --version
```

Use `python3` on Linux/macOS. Exit codes: `0` pass, `2` blocking findings, `3` incomplete remote inspection (not a pass — clone safely with hooks/symlinks disabled and run `--path`), `1` error.

Severity guide: `CRITICAL` known attack mechanism · `HIGH` strong risk, review before continuing · `WARN` notable, usually legitimate (e.g. docs mentioning patterns, `npx` MCP servers) · `INFO` context only.

## Install

Choose either the **interactive setup wizard** (lets you pick single-agent, all-agents global, or global + a `PreToolUse` hook that catches common one-line risky commands before execution) or **manual pinned-release copy with SHA-256 verification** (don't pipe `main` into a shell — that is exactly what this tool warns about).

### Option A: Interactive Setup Wizard (Choose Your Scope — Recommended)

Download and verify `ai-preflight-audit-skill-v3.9.4.zip` from [Releases](https://github.com/kangyou04/ai-preflight-audit-skill/releases) (or clone safely), extract it, and run:

```bash
python scripts/setup.py            # Windows (use python3 on Linux/macOS)
# Preview first without modifying any files:
python scripts/setup.py --mode global-hooks --dry-run
```

The wizard auto-detects installed agents (`Antigravity`, `Claude Code`, `Codex`, `Gemini CLI`, `.agents`, `Cursor`), previews every file before writing, preserves existing user hooks, and lets you pick:

1. **Single agent or current project only** (minimal footprint)
2. **Global skill across all detected AI agents** (installs `SKILL.md` + `preflight_audit.py` everywhere)
3. **Global skill + `PreToolUse` command guard hook (`preflight_guard.py`)** — a pre-execution hook that catches common one-line risky commands before they run (recommended for **Turbo / auto-approve mode**); blocks unsafe `git clone` (missing last-wins `-c core.hooksPath=/dev/null -c core.fsmonitor=false`), `gh repo clone`/`degit`, fetch-and-execute droppers, `skills add/install`, and remote `pip/uv/npm` installs before shell execution. Blocks on internal errors, though if Python itself fails to launch or times out, the host hook can be skipped.
4. **Uninstall / revert (`--mode uninstall`)** — removes only the files and hook entries added by this tool

> **Asking an AI agent to install this for you?** Tell your agent to ask you which of the 3 options above you want, then run `python scripts/setup.py --mode <single|global|global-hooks> --dry-run` first for your review.

### Option B: Manual Pinned-Release Install (Skill Only, SHA-256 Verified)

| AI tool | Skill folder (`<SKILL_DIR>`) |
| :--- | :--- |
| Antigravity | `~/.gemini/config/skills/external-repo-preflight-audit/` |
| Claude Code | `~/.claude/skills/external-repo-preflight-audit/` |
| Codex | `~/.codex/skills/external-repo-preflight-audit/` |
| Gemini CLI | `~/.gemini/skills/external-repo-preflight-audit/` |
| Cursor | Rules must be `.mdc` files: copy `SKILL.md` to `<project>/.cursor/rules/external-repo-preflight-audit.mdc`, add `alwaysApply: false` to its frontmatter, and keep the script at a fixed path (e.g. `~/.cursor/skills/external-repo-preflight-audit/scripts/`) |

#### Windows (PowerShell)

```powershell
$ver  = "v3.9.4"
$base = "https://github.com/kangyou04/ai-preflight-audit-skill/releases/download/$ver"
$dst  = "$env:USERPROFILE\.gemini\config\skills\external-repo-preflight-audit"   # change per table
New-Item -ItemType Directory -Force -Path "$dst\scripts" | Out-Null
Invoke-WebRequest "$base/SKILL.md"           -OutFile "$dst\SKILL.md"
Invoke-WebRequest "$base/preflight_audit.py" -OutFile "$dst\scripts\preflight_audit.py"
$sumFile = Join-Path $env:TEMP "apas-SHA256SUMS.txt"
Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile $sumFile
$sums = Get-Content $sumFile
foreach ($pair in @(@("SKILL.md", "$dst\SKILL.md"), @("preflight_audit.py", "$dst\scripts\preflight_audit.py"))) {
  $expected = (($sums | Where-Object { $_ -match "\s$([regex]::Escape($pair[0]))\s*$" }) -split "\s+")[0]
  $actual   = (Get-FileHash $pair[1] -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $expected) { throw "SHA256 mismatch: $($pair[0])" } else { "OK  $($pair[0])" }
}
```

#### Linux / macOS

```bash
VER=v3.9.4
BASE="https://github.com/kangyou04/ai-preflight-audit-skill/releases/download/$VER"
DST="$HOME/.gemini/config/skills/external-repo-preflight-audit"   # change per table
mkdir -p "$DST/scripts" && cd "$DST"
curl -fsSLO "$BASE/SKILL.md" && curl -fsSLO "$BASE/preflight_audit.py" && curl -fsSLO "$BASE/SHA256SUMS.txt"
grep -E ' (SKILL\.md|preflight_audit\.py)$' SHA256SUMS.txt | sha256sum -c -   # macOS: shasum -a 256 -c -
mv preflight_audit.py scripts/ && rm SHA256SUMS.txt
```

The checksum file comes from the same release, so it protects against corrupted or tampered downloads in transit, not against a compromised repository. Review `SKILL.md` and the script yourself if you need stronger assurance — both are short and dependency-free.

### Example prompt

> "Before cloning `https://github.com/owner/repo` (or downloading `huggingface.co/owner/model`), run `external-repo-preflight-audit` and stop if it blocks."

## Tests & CI

```bash
python -m unittest discover -s tests -v
```

Every push runs 134 regression & unit tests (covering initial 57 red-team PoCs, 39 v3.9 cross-model red-team bypasses + 6 FP checks, 28 v3.9.1 spot-check attacks + 15 benign checks, 32 stage-B red-team bypasses + 8 FP checks, 31 post-v3.9.1 red-team bypasses + 3 FP checks, and 384 wrapper/payload variant combinations; discovered bypasses are continuously added as regression tests) on Ubuntu, Windows, and macOS (plus Python 3.10), self-audits this repository, and runs Aqua Security Trivy (with all workflow actions pinned to immutable 40-char commit SHAs). Tagged releases publish `SHA256SUMS.txt`.

False-positive benchmark ([docs/FP_BENCHMARK.md](docs/FP_BENCHMARK.md), 2026-12-24, 35 popular public GitHub repositories in `--github` mode with `--max-remote-files=40`): **15/35** pass with 0 `HIGH+`, **2/35** hit only the 40-file inspection cap (`uninspected_high_risk`), and **18/35** trigger review findings on real committed binaries, `SessionStart`/`folderOpen` hooks, workflow download scripts, or non-registry dependencies.

## Limitations

- Signature- and structure-based preflight, **not** an antivirus or sandbox. It can miss novel obfuscation, logic hidden deep in ordinary code, dynamic path assembly that static patterns cannot resolve (e.g., `path.join` or runtime string concatenation), compromised transitive dependencies, and zero-days.
- The `PreToolUse` guard hook only inspects single shell commands passed to the tool. It **cannot** stop write-then-execute bypasses (writing a script via a file-write tool and running `bash x.sh`), interactive shell stdin sessions, or commands when the hook itself fails to run (if Python fails to launch, exits unexpectedly, or times out, host agents such as Antigravity and Claude Code treat the hook as non-blocking).
- It only runs when your agent calls it. Files downloaded directly in a browser need separate protection (OS antivirus; on Windows, [PC Privacy Guard](https://github.com/kangyou04/pc-privacy-guard)).
- Pattern matching and strict limits (`--max-remote-files=40`) produce false positives on large monorepos and security-tooling repositories; see [docs/FP_BENCHMARK.md](docs/FP_BENCHMARK.md). `WARN` items are meant for human review, not automatic blocking.

## Security & License

- Found a bypass? See [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).
- **MIT License** — free for anyone to use, modify, and redistribute, including commercially. Keep the copyright notice. See [LICENSE](LICENSE).
