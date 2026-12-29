# AI Preflight Audit Skill (`external-repo-preflight-audit` v3.9.2)

[![Security & Unit Tests](https://github.com/kangyou04/ai-preflight-audit-skill/actions/workflows/security-scan.yml/badge.svg)](https://github.com/kangyou04/ai-preflight-audit-skill/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](../LICENSE)

**AI 코딩 에이전트용 읽기 전용 사전 보안 점검 도구**입니다. `SKILL.md` 하나와 외부 패키지가 필요 없는 Python CLI로 구성되어 있고, 에이전트가 **GitHub 저장소 · ZIP · 남이 만든 스킬/MCP 설정 · 프롬프트 파일 · Hugging Face 모델**을 클론하거나 설치하거나 열기 **전에** 먼저 확인합니다.

**Windows · Linux · macOS**에서 동작하며(Python 3.10+ 표준 라이브러리만 사용) **Antigravity · Claude Code · Codex · Cursor · Gemini CLI**에서 쓸 수 있습니다.

> **언어:** [English](../README.md) | **한국어**
> **함께 쓰면 좋은 Windows 앱:** 브라우저로 직접 받은 파일 실시간 검사, USB 반출 제어, 숨김 미끼 파일이 필요하면 **[PC Privacy Guard](https://github.com/kangyou04/pc-privacy-guard)**를 보세요.

---

## 왜 만들었나

요즘 공격은 소스코드보다 **AI 에이전트가 읽고 자동 실행하는 파일**을 노립니다.

- **AI Hulud 계열 웜:** 저장소를 열기만 해도 실행되는 `.github/setup.js`, `.claude/settings.json` 훅, `.vscode/tasks.json` `folderOpen`, `.vscode/settings.json` 변조, 악성 git 설정·훅·서브모듈
- **가짜 스킬(`skills.sh` / `surge.sh`):** 인기 있어 보이는 `SKILL.md`가 사용자나 에이전트에게 정보 탈취 악성코드 설치 명령을 실행하게 유도
- **숨은 프롬프트 인젝션:** 무료 프롬프트·Copilot 지침(`.instructions.md`/`.prompt.md`)·문서 속 보이지 않는 유니코드, 제휴 링크 강제 삽입, 웹훅으로 정보 유출
- **Hugging Face 모델 위험:** pickle 역직렬화(`.pt/.pth/.ckpt/.bin/.pkl`), Keras/HDF5 `Lambda` 레이어(`.keras/.h5`), `trust_remote_code=True`, `chat_template`/`.jinja` Jinja2 SSTI

## 점검 범위 (v3.9.2)

| 영역 | 점검 내용 |
| :--- | :--- |
| 인코딩 & 엄격 파싱 | UTF-8 BOM·UTF-16LE/BE·UTF-32 자동 디코딩, 텍스트/설정 내 NUL 바이트·손상된 고위험 JSON/TOML·미검증 원격 심볼릭 링크·64 MB 초과 로컬 파일을 차단하고(2~64 MB 로컬 고위험/코드 파일은 중첩 청크로 전체 스캔), 원격 조회 한도 초과(40파일 상한·500 KB 초과 원격 파일·잘린 트리·Git LFS 포인터·HF 설정/GGUF 상한)만 있을 때는 종료 코드 `3`(`INCOMPLETE`)으로 분리 |
| 열기·클론 시 자동 실행 & 승인 우회 | `.vscode/tasks.json` `folderOpen`, `.vscode/settings.json`(`task.allowAutomaticTasks`, `chat.tools.autoApprove`, `terminal.integrated.env.*`/`profiles.*`, `git.path`·사전 포함된 `.venv` 바이너리 가로채기), `.vscode/launch.json`, `*.code-workspace`, 에이전트 `hooks`/`hooks.json`/`enableAllProjectMcpServers`/`bypassPermissions`/`dangerouslyDisableSandbox`/훅 은폐 키/API Base URL 변조(`ANTHROPIC_BASE_URL` 등), `.devcontainer`, `.envrc`, `.github/setup.js`, `.husky/`, 워크플로(`pull_request_target` 시크릿 유출·PromptPwnd) |
| Git & 서브모듈 | `.git/config` INI(한 줄 `[sec] k = v` 구문 포함: `fsmonitor`, `hooksPath`, `sshCommand`, `gitProxy`, `remote.*.uploadpack`/`receivepack`/`ext::`, 위험 `pager`/`editor`/`askpass`, 셸 alias, `diff.command`/`merge.driver`, 엄격한 `git-lfs` 검증, 셸 credential helper, 저장소 내 `[include]` 재귀 추적), `.gitmodules`(`update = !명령`, `ext::`, 옵션 인젝션 URL, 경로 이탈), 압축파일 속 활성 `.git/hooks/*` |
| 에이전트 지침 & 프롬프트 인젝션 | `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SOUL.md`, `MEMORY.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.clinerules`, `.github/instructions/*.instructions.md`, `.github/prompts/*.prompt.md` — 드로퍼·macOS `osascript`, 영/한 지시 무시·사용자 은폐 지시, ToxicSkills 순수 자연어 비밀 환경변수 유출, OWASP AST05 외부 문서 URL 러그풀, 빈줄 패딩 우회 및 최대 64 KB HTML/마크다운 주석·`<IMPORTANT>` 태그 인젝션, CSS/KaTeX 숨김 텍스트, 마크다운 이미지·Camo·JSON `$schema`·DNS 렌더링 유출, Rules File Backdoor·메모리/설정 변조, 동적 선실행·YAML `Action-Required`(`--github` 원격 `SKILL.md` 스크립트 추적 포함), 가짜 스킬/OpenClawCLI 트랩, MCP Tool Shadowing, 외부 AI 지침 파일 목록 상시 안내(`agent_instruction_present`) |
| 숨은 유니코드 | BiDi/Tag 제어 문자 1개라도 즉시 경보(Trojan Source / ASCII Smuggling, 정상 국기 이모지 제외), 폭 0 문자 3개 이상(이모지 연결 문자는 제외) |
| MCP · Codex · OpenCode | `.mcp.json` / `mcp.json` / `.windsurf/mcp_config.json`, `.codex/config.toml`, `opencode.json`의 셸·다운로더·`env`/`nohup`/`timeout` 래퍼·인라인 `python -c`/`node -e` 실행, `npx`/`uvx`, 위험 `env`·API Base URL 변조, 외부 엔드포인트, MCP 독스트링 툴 포이즈닝·가로채기 |
| 패키지 & 훅 참조 스크립트 | npm `preinstall/install/postinstall/prepare/dependencies`(로컬·원격 `npm run` 간접 참조, `--require=`·`python -m` 추적, `--github` 라운드로빈 공정 큐, 단축 의존성), `.npmrc`(`onload-script`, `script-shell`, 비공식 레지스트리), `pyproject.toml` 로컬 `backend-path`·URL 의존성, `requirements.txt`(`-r` 재귀 추적·비공식 인덱스), **로컬 및 원격 `--github`** 번들 `node_modules/` 검사(LeaderboardCoup 위장 패키지·50파일 초과 패딩에도 `@tsconfig/strictest` 실행 JS 탐지·SHA-256 악성 해시·EtherHiding/C2 IoC·WSL `/mnt/c/`·Windows `hosts` 변조), `/.well-known/skills/index.json` 카탈로그, 사전 포함된 `node_modules`/`.venv` 경고 |
| 소스코드 & `dist/`·`build/` | 확장자 없는 `#!` 셔뱅 스크립트, 브라우저·지갑·SSH/AWS·GitHub CLI·kube·Docker·npmrc·에이전트 자격증명 접근, 난독화, `trust_remote_code=True`, 안전하지 않은 pickle/`torch.load`, 코드 속 드로퍼(다중 줄 호출·줄 끝 주석으로 활성 실행·읽기 강등 불가; `tests/` 내 활성 실행·난독화·자격증명 읽기는 차단 유지) |
| 실행 파일 · 아카이브 · 심볼릭 링크 | 확장자 **와** 매직 바이트(64 KB PE 스텁·ELF·단일/Universal Mach-O) 위장 실행 파일 및 `.pytest_cache`/`__pycache__` 은닉 실행 파일 판별, 중첩 `.zip`/`.whl`/`.docx`/`.xlsx`/`.pptx`/`.docm`/`.vsix`/`.jar` 읽기 전용 검사(Office VBA 매크로·`.docx`/`.odt` XML 숨김 프롬프트 인젝션·`.vsix` `package.json`), 로컬·원격 `.pyc`/`.pyo` 바이트코드, 로컬·원격 Git 심볼릭 링크(`mode 120000`) 저장소 이탈 차단(`CRITICAL`) |
| Hugging Face · Ollama · GGUF | `OWNER/REPO` 및 전체 Hub URL 지원, `meta["sha"]` 커밋 고정 조회, 루트·하위 폴더 `*/config.json`·`*/tokenizer_config.json` 및 Ollama `Modelfile` 검사, pickle·Keras/HDF5 단독 가중치(HIGH) vs safetensors/gguf 대체본 존재(WARN), 커스텀 `.py`, `auto_map`, 설정 조회 실패 시 `hf_config_uninspected` 차단, `chat_template`/`.jinja`/`Modelfile` SSTI **및** Agent Takeout 프롬프트 인젝션·드로퍼 탐지, 로컬 `.gguf` 헤더 `tokenizer.chat_template` 읽기 전용 검사 |

`--github`는 위험 파일과 설치 훅이 호출하는 로컬 스크립트를 **메모리로만** 받아 내용까지 확인하며 클론하거나 디스크에 저장하지 않습니다. `--hf`는 Hub 메타데이터와 작은 JSON·Jinja 템플릿만 읽고 가중치는 받지 않습니다.

## 사용법

```bash
python scripts/preflight_audit.py --github OWNER/REPO          # GitHub 원격 점검
python scripts/preflight_audit.py --hf OWNER/REPO               # Hugging Face 점검
python scripts/preflight_audit.py --path ./some-repo            # 로컬 폴더 / 압축 푼 ZIP
# 옵션: --fail-on WARN|HIGH|CRITICAL (기본 HIGH)  --json  --max-remote-files N  --version
```

Linux/macOS는 `python3`로 실행하세요. 종료 코드: `0` 통과, `2` 차단할 항목 발견, `3` 원격 일부 미검사(통과 아님 — 훅·심볼릭 링크 비활성 플래그로 안전 클론 후 `--path` 재검사), `1` 오류.

심각도: `CRITICAL` 알려진 공격 방식 · `HIGH` 위험성이 커서 진행 전 확인 필요 · `WARN` 눈여겨볼 항목이지만 대개 정상(문서 속 패턴 설명, `npx` MCP 등) · `INFO` 참고용

## 설치

사용 환경에 따라 **선택형 대화식 설치 마법사(`setup.py`)** 또는 **수동 릴리스 복사 + SHA-256 검증** 중 편한 방법을 고르세요. (`main` 브랜치를 바로 셸로 파이프 실행하는 방식은 이 도구가 경고하는 바로 그 패턴입니다.)

### 방법 A: 선택형 대화식 설치 마법사 (권장 — 직접 범위 선택)

[Releases](https://github.com/kangyou04/ai-preflight-audit-skill/releases)에서 `ai-preflight-audit-skill-v3.9.2.zip`을 받아 SHA-256을 확인하고 압축을 푼 뒤 실행하세요.

```bash
python scripts/setup.py            # Windows (Linux/macOS는 python3)
# 파일을 건드리지 않고 먼저 변경 목록만 미리보기:
python scripts/setup.py --mode global-hooks --dry-run
```

PC에 설치된 AI 에이전트(`Antigravity`, `Claude Code`, `Codex`, `Gemini CLI`, `.agents`, `Cursor`)를 자동 감지한 뒤, 변경될 파일 목록을 먼저 보여주고 사용자가 직접 4가지 중 선택하게 합니다(기존 사용자 훅·설정은 100% 보존).

1. **단일 에이전트 또는 현재 프로젝트에만 설치** *(최소 변경)*
2. **감지된 모든 AI 에이전트에 전역 스킬 일괄 설치** *(권장 — `SKILL.md` + `preflight_audit.py` 동시 배치)*
3. **전역 스킬 일괄 설치 + `PreToolUse` 가드 훅(`preflight_guard.py`) 적용** *(Turbo/자동 승인 모드 권장 — 흔한 한 줄 위험 명령(안전 플래그 없는 `git clone`, `gh repo clone`/`degit`, 내려받아 바로 실행하는 드로퍼, `skills add/install`, 원격 `pip/uv/npm` 설치)을 실행 전에 한 번 더 걸러주는 훅. 내부 오류 시 차단하며, 단 Python 실행 자체가 실패하거나 시간 초과가 나면 훅이 꺼질 수 있음)*
4. **깔끔한 제거/원복 (`--mode uninstall`)** *(이 도구가 추가한 스킬·훅 항목만 삭제)*

> **AI 에이전트에게 설치를 맡길 때:** 에이전트가 임의로 전역 설정을 바꾸지 않고 위 1~3번 선택지를 먼저 물어본 뒤 `python scripts/setup.py --mode <single|global|global-hooks> --dry-run`으로 미리보기를 확인하고 실행하도록 요청하세요.

### 방법 B: 수동 버전 고정 설치 (스킬만 복사 · SHA-256 검증)

| AI 도구 | 스킬 폴더 (`<SKILL_DIR>`) |
| :--- | :--- |
| Antigravity | `~/.gemini/config/skills/external-repo-preflight-audit/` |
| Claude Code | `~/.claude/skills/external-repo-preflight-audit/` |
| Codex | `~/.codex/skills/external-repo-preflight-audit/` |
| Gemini CLI | `~/.gemini/skills/external-repo-preflight-audit/` |
| Cursor | 규칙은 `.mdc` 파일이어야 합니다. `SKILL.md`를 `<프로젝트>/.cursor/rules/external-repo-preflight-audit.mdc`로 복사하고 frontmatter에 `alwaysApply: false`를 추가한 뒤, 스크립트는 고정 경로(예: `~/.cursor/skills/external-repo-preflight-audit/scripts/`)에 두세요 |

#### Windows (PowerShell)

```powershell
$ver  = "v3.9.2"
$base = "https://github.com/kangyou04/ai-preflight-audit-skill/releases/download/$ver"
$dst  = "$env:USERPROFILE\.gemini\config\skills\external-repo-preflight-audit"   # 위 표에 맞게 변경
New-Item -ItemType Directory -Force -Path "$dst\scripts" | Out-Null
Invoke-WebRequest "$base/SKILL.md"           -OutFile "$dst\SKILL.md"
Invoke-WebRequest "$base/preflight_audit.py" -OutFile "$dst\scripts\preflight_audit.py"
$sumFile = Join-Path $env:TEMP "apas-SHA256SUMS.txt"
Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile $sumFile
$sums = Get-Content $sumFile
foreach ($pair in @(@("SKILL.md", "$dst\SKILL.md"), @("preflight_audit.py", "$dst\scripts\preflight_audit.py"))) {
  $expected = (($sums | Where-Object { $_ -match "\s$([regex]::Escape($pair[0]))\s*$" }) -split "\s+")[0]
  $actual   = (Get-FileHash $pair[1] -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $expected) { throw "SHA256 불일치: $($pair[0])" } else { "OK  $($pair[0])" }
}
```

#### Linux / macOS

```bash
VER=v3.9.2
BASE="https://github.com/kangyou04/ai-preflight-audit-skill/releases/download/$VER"
DST="$HOME/.gemini/config/skills/external-repo-preflight-audit"   # 위 표에 맞게 변경
mkdir -p "$DST/scripts" && cd "$DST"
curl -fsSLO "$BASE/SKILL.md" && curl -fsSLO "$BASE/preflight_audit.py" && curl -fsSLO "$BASE/SHA256SUMS.txt"
grep -E ' (SKILL\.md|preflight_audit\.py)$' SHA256SUMS.txt | sha256sum -c -   # macOS: shasum -a 256 -c -
mv preflight_audit.py scripts/ && rm SHA256SUMS.txt
```

체크섬 파일도 같은 릴리스에서 받기 때문에, 전송 중 손상·변조는 막지만 저장소 자체가 털린 경우까지 막지는 못합니다. 더 확실히 하고 싶다면 `SKILL.md`와 스크립트를 직접 읽어 보세요. 둘 다 짧고 외부 의존성이 없습니다.

### 사용 예시

> "이 저장소(`https://github.com/owner/repo`)나 Hugging Face 모델 받기 전에 `external-repo-preflight-audit`부터 돌려 줘. 차단되면 바로 멈추고 알려 줘."

## 테스트 · CI

```bash
python -m unittest discover -s tests -v
```

푸시할 때마다 Ubuntu · Windows · macOS(+ Python 3.10)에서 **134개** 단위·회귀 테스트(1차 레드팀 PoC 57건 + v3.9 교차 모델 레드팀 우회 39건·오탐 6건 + v3.9.1 스폿 체크 28건·정상 15건 + B단계 레드팀 우회 32건·오탐 8건 + 사후 레드팀 우회 31건·오탐 3건 + 래퍼·페이로드 변형 조합 384건 포함, 발견된 우회 사례를 테스트로 계속 추가 중)를 돌리고, 이 저장소 자체를 점검하고, Aqua Security Trivy 스캔을 실행합니다(모든 GitHub Actions는 40자 커밋 SHA로 고정). 태그 릴리스에는 `SHA256SUMS.txt`가 함께 올라갑니다.

오탐률 측정([docs/FP_BENCHMARK.md](FP_BENCHMARK.md), 2026-12-24 기준 인기 GitHub 저장소 **35개**, `--github` 기본 `--max-remote-files=40`): **15/35** 통과(`HIGH+` 0건), **2/35**는 40파일 상한 초과(`uninspected_high_risk`)만 발생, **18/35**는 실제 커밋된 실행 파일·`SessionStart`/`folderOpen` 훅·워크플로 다운로드 스크립트·비공식 의존성 등 검토 대상 항목이 탐지되었습니다.

## 한계

- 패턴과 구조로 판단하는 사전 점검이며 **백신이나 샌드박스가 아닙니다.** 새로운 난독화, 평범한 코드 깊숙이 숨긴 로직, 정적 분석으로 못 보는 경로 조합(`path.join`이나 런타임 문자열 조립 등), 하위 의존성 감염, 제로데이는 놓칠 수 있습니다.
- `PreToolUse` 가드 훅은 도구로 전달된 한 줄 셸 명령만 검사합니다. **파일을 쓰고 실행하는 우회**(파일 쓰기 도구로 스크립트를 만든 뒤 `bash x.sh`만 실행), **대화형 셸 입력**(백그라운드 셸 세션으로 전달되는 입력)은 막지 못합니다.
- 가드 훅은 내부 오류 시 차단하지만, **Python 실행 자체가 실패하거나 시간 초과가 나면 호스트 에이전트가 훅을 건너뛰어(실행 실패 시 훅 비활성) 차단 없이 넘어갈 수 있습니다.**
- 에이전트가 호출할 때만 작동합니다. 브라우저로 직접 받은 파일은 별도 보호가 필요합니다(OS 백신, Windows라면 [PC Privacy Guard](https://github.com/kangyou04/pc-privacy-guard)).
- 패턴 검사 및 원격 파일 상한(`--max-remote-files=40`) 때문에 대형 모노레포나 보안 도구 저장소에서는 오탐이 발생할 수 있습니다([FP_BENCHMARK.md](FP_BENCHMARK.md) 참고). `WARN`은 자동 차단용이 아니라 사람이 확인하라는 표시입니다.

## 보안 제보 · 라이선스

- 우회 방법을 찾으셨다면 [SECURITY.md](../SECURITY.md)를 참고해 주세요. 변경 내역: [CHANGELOG.md](../CHANGELOG.md)
- **MIT 라이선스** — 상업적 이용을 포함해 누구나 자유롭게 사용·수정·재배포할 수 있습니다. 저작권 표시만 유지하면 됩니다. [LICENSE](../LICENSE)
