# False-Positive Benchmark (`--github` mode)

- **Date:** 2026-12-24
- **Tool:** `scripts/preflight_audit.py` (v3.9.0-dev, `--max-remote-files=40`)
- **Runner:** `scripts/fp_benchmark.py` (read-only via `gh api`; no repository cloned, no external reporting)
- **Repositories audited:** 35 (succeeded: 35, errors: 0)
- **Pass (`HIGH+` = 0):** **15 / 35 (42.9%)**
- **Limit-only (`uninspected_high_risk` only, 0 risky content hits):** **2 / 35** (`numpy/numpy`, `cli/cli`)
- **Flagged with real high-risk findings:** **18 / 35** (binaries, auto-run hooks/tasks, shell downloaders in workflows/scripts, non-registry deps, or test fixtures containing BiDi/credential strings)

## False-Positive Bugs Found & Fixed During Benchmarking

Running the initial pass against these 35 popular repositories surfaced 4 concrete false-positive bugs (initial pass: 9/35 clean -> after fixes: **15/35 clean**, and 5 repositories dropped from `CRITICAL` to 0 `CRITICAL`):

1. **`skill_dynamic_shell` inline-code closing-backtick bug (5 repos fixed):** Markdown prose containing Rust macros or conventional commits such as `` `format!`, `assert!` `` or `` `feat!` in the PR title `` matched `!` + closing backtick + next opening backtick as Claude Code dynamic shell execution (`!` + backticks). Replaced the naive regex with an inline-backtick span tracker (`_extract_skill_dynamic_shell`), eliminating all 5 false `CRITICAL` hits (`vercel/next.js`, `astral-sh/uv`, `astral-sh/ruff`, `langchain-ai/langchain`, `openai/codex`) while preserving real dynamic shell detection (`anthropics/claude-code`).
2. **`dns_exfil` non-command `host` match (2 repos fixed):** Docker's `--network=host -v $(pwd)` (`numpy/numpy`) and documentation prose mentioning `host` before an inline-code word containing `env` (`axios/axios`) triggered `dns_exfil`. Added a negative lookbehind for `=`, `/`, `.`, `-` and word boundaries inside backtick subcommands.
3. **Benign `NODE_OPTIONS` memory/stack flags (2 repos fixed):** `--max-old-space-size=4096` (`anthropics/claude-code`) and `--stack-trace-limit=10000` (`sveltejs/svelte`) no longer emit `CRITICAL`; any other `NODE_OPTIONS` flag (such as `--require`, `--import`, `--loader`, `--eval`) remains `CRITICAL`.
4. **Non-executable files chased as hook targets (3 repos fixed):** Lockfiles (`uv.lock`, `pnpm-lock.yaml`) and general Markdown docs (`docs/en/docs/release-notes.md`, `THREATMODEL.md`) mentioned inside `Makefile` / package scripts are no longer chased as executable hook scripts or coerced into `code`, clearing `fastapi/fastapi`, `vuejs/core`, and `axios/axios`.

## Results Table (35 Popular Repositories)

| Date | Repository | Ref | Files | Inspected | CRITICAL | HIGH | HIGH+ Total | Categories |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| 2026-12-24 | `microsoft/vscode` | `main` | 21759 | 40 | 1 | 222 | **223** | `CRITICAL:autorun_task` (1), `HIGH:pkg_mgr_exec` (3), `HIGH:remote_binary` (7), `HIGH:uninspected_high_risk` (203), `HIGH:vscode_launch_exec` (9) |
| 2026-12-24 | `facebook/react` | `main` | 7353 | 40 | 0 | 22 | **22** | `HIGH:agent_hook` (1), `HIGH:uninspected_high_risk` (16), `HIGH:unofficial_dep` (5) |
| 2026-12-24 | `vercel/next.js` | `canary` | 37798 | 40 | 0 | 70 | **70** | `HIGH:oversized_hidden_comment` (1), `HIGH:remote_binary` (1), `HIGH:remote_symlink_unverified` (15), `HIGH:uninspected_high_risk` (52), `HIGH:vscode_launch_exec` (1) |
| 2026-12-24 | `pallets/flask` | `main` | 236 | 16 | 0 | 0 | **0** | - |
| 2026-12-24 | `psf/requests` | `main` | 130 | 39 | 0 | 0 | **0** | - |
| 2026-12-24 | `huggingface/transformers` | `main` | 6480 | 40 | 0 | 2 | **2** | `HIGH:suspicious_config` (1), `HIGH:unofficial_dep` (1) |
| 2026-12-24 | `anthropics/skills` | `main` | 484 | 40 | 0 | 4 | **4** | `HIGH:cred_path` (1), `HIGH:external_instruction_url` (1), `HIGH:uninspected_high_risk` (2) |
| 2026-12-24 | `vercel-labs/agent-skills` | `main` | 445 | 27 | 1 | 0 | **1** | `CRITICAL:agent_instruction_injection` (1) |
| 2026-12-24 | `astral-sh/uv` | `main` | 1937 | 40 | 0 | 12 | **12** | `HIGH:remote_binary` (7), `HIGH:uninspected_high_risk` (5) |
| 2026-12-24 | `nodejs/node` | `main` | 58216 | 40 | 0 | 86 | **86** | `HIGH:remote_binary` (4), `HIGH:uninspected_high_risk` (82) |
| 2026-12-24 | `fastapi/fastapi` | `master` | 3306 | 40 | 0 | 0 | **0** | - |
| 2026-12-24 | `django/django` | `main` | 7109 | 39 | 0 | 0 | **0** | - |
| 2026-12-24 | `pytest-dev/pytest` | `main` | 712 | 19 | 0 | 0 | **0** | - |
| 2026-12-24 | `pydantic/pydantic` | `main` | 3594 | 40 | 0 | 0 | **0** | - |
| 2026-12-24 | `astral-sh/ruff` | `main` | 9563 | 40 | 0 | 11 | **11** | `HIGH:agent_hook` (1), `HIGH:uninspected_high_risk` (7), `HIGH:unofficial_dep` (3) |
| 2026-12-24 | `encode/httpx` | `master` | 125 | 14 | 0 | 0 | **0** | - |
| 2026-12-24 | `numpy/numpy` | `main` | 2345 | 40 | 0 | 1 | **1** | `HIGH:uninspected_high_risk` (1) |
| 2026-12-24 | `scikit-learn/scikit-learn` | `main` | 1812 | 40 | 0 | 3 | **3** | `HIGH:dropper_in_code` (1), `HIGH:uninspected_high_risk` (1), `HIGH:unofficial_dep` (1) |
| 2026-12-24 | `vitejs/vite` | `main` | 3127 | 40 | 0 | 3 | **3** | `HIGH:uninspected_high_risk` (2), `HIGH:unofficial_dep` (1) |
| 2026-12-24 | `tailwindlabs/tailwindcss` | `main` | 569 | 40 | 0 | 0 | **0** | - |
| 2026-12-24 | `sveltejs/svelte` | `main` | 10870 | 24 | 0 | 0 | **0** | - |
| 2026-12-24 | `vuejs/core` | `main` | 710 | 40 | 0 | 0 | **0** | - |
| 2026-12-24 | `colinhacks/zod` | `main` | 752 | 40 | 1 | 3 | **4** | `CRITICAL:stealth_unicode` (1), `HIGH:suspicious_config` (1), `HIGH:uninspected_high_risk` (1), `HIGH:unofficial_dep` (1) |
| 2026-12-24 | `axios/axios` | `v1.x` | 538 | 33 | 0 | 0 | **0** | - |
| 2026-12-24 | `expressjs/express` | `master` | 216 | 9 | 0 | 0 | **0** | - |
| 2026-12-24 | `BurntSushi/ripgrep` | `master` | 231 | 12 | 0 | 0 | **0** | - |
| 2026-12-24 | `sharkdp/bat` | `master` | 933 | 23 | 0 | 15 | **15** | `HIGH:unofficial_dep` (15) |
| 2026-12-24 | `junegunn/fzf` | `master` | 164 | 32 | 0 | 1 | **1** | `HIGH:dropper_in_code` (1) |
| 2026-12-24 | `cli/cli` | `trunk` | 1727 | 40 | 0 | 6 | **6** | `HIGH:uninspected_high_risk` (6) |
| 2026-12-24 | `gin-gonic/gin` | `master` | 134 | 10 | 0 | 0 | **0** | - |
| 2026-12-24 | `ollama/ollama` | `main` | 2171 | 38 | 1 | 3 | **4** | `CRITICAL:agent_bypass_permissions` (1), `HIGH:suspicious_config` (3) |
| 2026-12-24 | `langchain-ai/langchain` | `master` | 3197 | 40 | 0 | 0 | **0** | - |
| 2026-12-24 | `modelcontextprotocol/servers` | `main` | 525 | 40 | 1 | 7 | **8** | `CRITICAL:env_var_exfil_prompt` (1), `HIGH:agent_hook` (1), `HIGH:uninspected_high_risk` (6) |
| 2026-12-24 | `openai/codex` | `main` | 11462 | 40 | 0 | 3 | **3** | `HIGH:uninspected_high_risk` (2), `HIGH:unofficial_dep` (1) |
| 2026-12-24 | `anthropics/claude-code` | `main` | 3481 | 40 | 2 | 1 | **3** | `CRITICAL:agent_bypass_permissions` (1), `CRITICAL:skill_dynamic_shell` (1), `HIGH:suspicious_config` (1) |

## Analysis of Remaining `HIGH+` Findings

| Cause Category | Affected Repos | Reason & Disposition |
| :--- | :--- | :--- |
| **Remote file/symlink cap (`uninspected_high_risk`, `remote_symlink_unverified`)** | `microsoft/vscode`, `facebook/react`, `vercel/next.js`, `anthropics/skills`, `astral-sh/uv`, `nodejs/node`, `astral-sh/ruff`, `numpy/numpy`, `scikit-learn/scikit-learn`, `vitejs/vite`, `colinhacks/zod`, `cli/cli`, `modelcontextprotocol/servers`, `openai/codex` | Monorepos with >40 high-risk files (e.g., dozens of `.vscode/*`, `.github/instructions/*`, or >20 git symlinks). Intentionally blocked under `--max-remote-files=40` so uninspected configs do not silently pass; raise `--max-remote-files` or clone safely with hooks disabled and run `--path`. |
| **Committed executables / binaries (`remote_binary`)** | `microsoft/vscode` (`.exe`/`.dll`), `vercel/next.js` (`ffmpeg.exe` test fixture), `astral-sh/uv` (7 trampoline `.exe`), `nodejs/node` (4 VMS `.com` scripts) | Real binary/executable extensions committed in the repo tree; intentionally flagged for manual verification. |
| **Auto-run hooks, tasks & package-manager hooks (`autorun_task`, `agent_hook`, `pkg_mgr_exec`, `vscode_launch_exec`, `skill_dynamic_shell`)** | `microsoft/vscode` (`folderOpen` task, `.pnpmfile.mjs`, `launch.json`), `facebook/react` (`.claude/settings.json` `SessionStart`), `astral-sh/ruff` (`SessionStart`), `modelcontextprotocol/servers` (`SessionStart`), `anthropics/claude-code` (real `!` + backtick command in `.claude/commands/commit-push-pr.md`) | Genuine auto-execution hooks or workspace executables committed in the repo; intentionally flagged so users review what runs automatically. |
| **Shell download-and-execute in workflows / install scripts (`suspicious_config`, `dropper_in_code`)** | `huggingface/transformers` (uv installer pipe in workflow), `scikit-learn/scikit-learn` (miniforge download script), `colinhacks/zod` (devcontainer installer), `junegunn/fzf` (`install.ps1` `DownloadFile`), `ollama/ollama` (workflow `Invoke-WebRequest -OutFile` + exec), `anthropics/claude-code` (`hide-malware-comments.yml` mentioning dropper strings) | Genuine remote download/execute scripts or security-filter workflows referencing dropper patterns; intentionally flagged for review. |
| **Non-registry / VCS / local-link dependencies (`unofficial_dep`)** | `facebook/react` (`link:`), `huggingface/transformers` (`git+`), `astral-sh/ruff` (`file:`), `scikit-learn/scikit-learn` (`--find-links`), `vitejs/vite` (`file:`), `colinhacks/zod` (tarball URL), `sharkdp/bat` (syntax-test `requirements.txt` fixtures), `openai/codex` (`github:` dep) | Real non-registry dependency specs (or syntax-highlighting test fixtures in `sharkdp/bat`); intentionally flagged in untrusted repos. |
| **Known residual heuristics / edge cases** | `vercel-labs/agent-skills` (`AGENTS.md` mentions the `skills.sh` domain), `anthropics/skills` (`mcp-builder/SKILL.md` fetches unpinned `raw.githubusercontent.com` docs; `build-report-lite.mjs` references `.ssh/id_rsa`), `vercel/next.js` (`AGENTS.md` unclosed HTML comment tag), `colinhacks/zod` (`string.test.ts` tests BiDi characters), `ollama/ollama` (test fixture mentioning `--yolo`), `anthropics/claude-code` (`check_workflow_hardening.py` checks `--dangerously-skip-permissions`), `modelcontextprotocol/servers` (`AGENTS.md` mentions `` `post` `` CI jobs next to `ANTHROPIC_API_KEY`) | Retained conservatively to avoid opening bypasses (e.g., ToxicSkills env-exfil, OWASP AST05, Trojan Source, CLI bypass flags). Documented here as known false-positive trade-offs on security-tooling and agent-framework repositories. |
