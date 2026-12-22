# AI Preflight Audit Skill (`external-repo-preflight-audit` v3.1)

**Standalone AI coding agent security skill (`SKILL.md` + zero-dependency Python CLI)** for Windows, macOS, and Linux.  
Audit **GitHub repositories, ZIP archives, third-party `SKILL.md` skills, `.devcontainer`, `.mcp.json`, prompts, and Hugging Face models** *before* your AI agent clones, installs, or opens them.

> **Language:** **English** | [한국어](docs/README.ko.md)  
> **Companion Windows Desktop App:** Need real-time `Downloads` folder scanning, hidden Canary Decoy traps, USB DLP, and mic/camera alerts without an AI agent? Check out **[PC Privacy Guard](https://github.com/kangyou04/pc-privacy-guard)**.

---

## Why This Skill Exists

Modern supply-chain attacks target **AI agent configs, free prompts, and model files** — not just source code:
- **AI Hulud worm:** Malicious `.github/setup.js`, `.claude/settings.json` `SessionStart` hooks, `.cursor/rules`, and `.vscode/tasks.json` (`folderOpen`) that execute automatically when you open a repo.
- **`skills.sh` / `surge.sh` fake skills:** Popular-looking `SKILL.md` files instructing users/agents to run Windows infostealer droppers (`irm ... | iex`, `curl | bash`, encoded PowerShell).
- **Hidden Prompt Injection:** Invisible Unicode characters (`Zero-Width`, `BiDi`, `Tag Block`), forced affiliate/referral links, or Discord/Telegram webhook exfiltration inside free PDFs, `README.md`, or `SKILL.md`.
- **Hugging Face Model Risks:** Malicious Pickle payloads (`.pt`/`.pth`/`.ckpt`/`.bin`/`.pkl`), unaudited `trust_remote_code=True` (`auto_map` + custom `.py`), and Jinja2 SSTI inside `chat_template`.

---

## What It Checks (v3)

1. **Stage 0 — Zero-Byte Remote GitHub Preflight:** Inspects repo metadata and recursive file tree via `gh api` *before* cloning a single byte, and enforces safe clone flags (`git clone -c core.hooksPath=/dev/null -c core.fsmonitor=false`).
2. **Stage 1–2 — Configs, Hooks, AI Docs & Binaries:** Audits `.github/`, `.claude/`, `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.windsurf/`, `.mcp.json`, `.vscode/tasks.json`, `.git/config`, `.npmrc`, `.envrc`, `.husky/`, `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `README.md`, stealth Unicode, and embedded executables (`.exe`/`.dll`/`.msi`/`.scr`/`.lnk`/`.vbs`).
3. **Stage 2.5 — Full Source-Code Stealer/Obfuscation & Unofficial Dependencies:** Scans `.py`/`.js`/`.ts`/`.ps1`/`.sh` for browser/wallet/SSH/AWS credential theft paths, obfuscation (`eval(Buffer.from`, `exec(compile`, chained `chr()`, hex escapes, long eval lines), and non-registry URL/git/tarball dependencies in `package.json` and `requirements.txt`.
4. **Stage 2.6 — Entry-Point Review & Safe Install Gate:** Reads the main entry file before running, enforces `npm install --ignore-scripts` for untrusted Node projects, and recommends **Windows Sandbox** / isolated VMs for unverifiable executables.
5. **Stage 4 — Hugging Face Zero-Byte Preflight (`HF 0`):** Queries the Hugging Face Hub API (`models`/`datasets`/`spaces`) before downloading weights to flag Pickle formats (preferring `.safetensors`/`.gguf`), custom `.py`, `config.json` `auto_map`, and `tokenizer_config.json` `chat_template` SSTI.

---

## One-Line CLI Usage (v3.1 — Python 3.10+ Stdlib Only)

Exit codes: `0` = clean, `2` = findings detected (stop immediately), `1` = error.

```bash
# 1) Zero-byte GitHub remote tree check (before cloning)
python scripts/preflight_audit.py --github OWNER/REPO

# 2) Zero-byte Hugging Face check (Pickle, custom .py, auto_map, chat_template SSTI)
python scripts/preflight_audit.py --hf OWNER/REPO --hf-kind models

# 3) Local folder read-only audit (.github, .devcontainer, .mcp.json, hooks, docs, source code, deps)
python scripts/preflight_audit.py --path ./some-repo

# Add --json for machine-readable CI/CD output
```

## Run Unit Tests

```bash
python -m unittest discover -s tests -v
```

## How to Install (Copy `SKILL.md` + `scripts/`)

No installer or external packages required. Copy [SKILL.md](SKILL.md) to your AI coding agent's skill directory:

| AI Tool | Destination Path |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/external-repo-preflight-audit/SKILL.md` |
| **Codex** | `~/.codex/skills/external-repo-preflight-audit/SKILL.md` |
| **Claude Code** | `~/.claude/skills/external-repo-preflight-audit/SKILL.md` |
| **Cursor** | `<your-project>/.cursor/rules/external-repo-preflight-audit.md` |
| **Gemini CLI** | `~/.gemini/skills/external-repo-preflight-audit/SKILL.md` |

### Quick PowerShell Install (Windows)

```powershell
# Antigravity (change path for Codex/Claude Code using the table above)
$dst = "$env:USERPROFILE\.gemini\config\skills\external-repo-preflight-audit"
New-Item -ItemType Directory -Force -Path "$dst\scripts" | Out-Null
Invoke-WebRequest "https://raw.githubusercontent.com/kangyou04/ai-preflight-audit-skill/main/SKILL.md" -OutFile "$dst\SKILL.md"
Invoke-WebRequest "https://raw.githubusercontent.com/kangyou04/ai-preflight-audit-skill/main/scripts/preflight_audit.py" -OutFile "$dst\scripts\preflight_audit.py"
```

### Quick Install (Linux / macOS)

```bash
# Antigravity (change path for Codex: ~/.codex/skills/... or Claude Code: ~/.claude/skills/...)
DST="$HOME/.gemini/config/skills/external-repo-preflight-audit"
mkdir -p "$DST/scripts"
curl -fsSL "https://raw.githubusercontent.com/kangyou04/ai-preflight-audit-skill/main/SKILL.md" -o "$DST/SKILL.md"
curl -fsSL "https://raw.githubusercontent.com/kangyou04/ai-preflight-audit-skill/main/scripts/preflight_audit.py" -o "$DST/scripts/preflight_audit.py"
# Run with python3:
python3 "$DST/scripts/preflight_audit.py" --hf openai-community/gpt2
```

### Example Usage Prompt

> *"Before cloning/installing `https://github.com/owner/repo` (or downloading `huggingface.co/owner/model`), run `external-repo-preflight-audit` first and stop immediately if anything suspicious is found."*

---

## Honest Limitations

- This skill reduces risk significantly for AI-assisted downloads and repo openings, **but it is not a 100% guarantee** against zero-day malware, novel obfuscation, or compromised upstream packages.
- It only runs when invoked by your **AI agent** — for direct browser downloads on Windows (Chrome/Edge/Whale), pair it with **[PC Privacy Guard](https://github.com/kangyou04/pc-privacy-guard)** and **Windows Defender**.

---

## Security & License

- Scanned automatically on every push to `main` via **Aqua Security Trivy** (`vuln, secret, misconfig`).
- **License:** Freeware & Source-Available (free for personal & internal company use; **no resale or monetization**). See [LICENSE](LICENSE).
