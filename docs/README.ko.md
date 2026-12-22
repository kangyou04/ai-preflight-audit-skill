# AI Preflight Audit Skill (`external-repo-preflight-audit` v3.1)

**AI 코딩 에이전트 전용 사전 보안 감사 스킬 (`SKILL.md` + 외부 패키지 0개 Python CLI · Windows / macOS / Linux 공통)**  
외부 GitHub 저장소·ZIP·`SKILL.md`·`.devcontainer`·`.mcp.json`·프롬프트·Hugging Face 모델을 **클론·다운로드·설치·IDE 오픈하기 전에** 먼저 읽기 전용으로 점검해 줍니다.

> **언어:** [English](../README.md) | **한국어**  
> **함께 쓰면 좋은 Windows 앱:** AI를 거치지 않고 크롬·웨일·엣지에서 **직접 받은 파일(`Downloads` 폴더) 실시간 스캔**, 숨김 카나리 미끼, USB 반출 제어, 마이크·카메라 감시까지 필요하시면 **[PC Privacy Guard](https://github.com/kangyou04/pc-privacy-guard)**를 함께 사용해 보세요.

---

## 왜 만들었나요?

최근 공급망 공격은 소스코드뿐만 아니라 **AI 에이전트 설정, 무료 프롬프트, AI 모델 파일**을 직접 노립니다.
- **AI Hulud 웜:** 저장소를 열기만 해도 자동 실행되는 `.github/setup.js`, `.claude/settings.json`(`SessionStart`), `.cursor/rules`, `.vscode/tasks.json`(`folderOpen`)
- **`skills.sh` / `surge.sh` 가짜 스킬:** 인기 순위를 조작해 `SKILL.md` 내부의 필수 셋업 스크립트(`irm | iex`, `curl | bash`, 인코딩 PowerShell) 실행을 유도하는 인포스틸러
- **은닉 프롬프트 인젝션:** 무료 PDF·`README.md`·`SKILL.md` 안에 숨긴 비가시 유니코드(`Zero-Width`/`BiDi`/`Tag Block`), 무단 제휴·추천인 코드 강제 삽입, Discord/Telegram 웹훅 유출
- **Hugging Face 모델 위협:** Pickle 역직렬화 RCE(`.pt`/`.pth`/`.ckpt`/`.bin`/`.pkl`), `trust_remote_code=True`(`auto_map` + 커스텀 `.py`), `chat_template` Jinja2 SSTI

---

## 주요 점검 범위 (v3)

1. **0단계 — Zero-Byte 원격 사전 조회:** 내 PC에 1바이트도 받기 전에 `gh api`로 파일 트리와 메타데이터를 확인하고, 안전 클론 옵션(`-c core.hooksPath=/dev/null -c core.fsmonitor=false`)을 사용합니다.
2. **1~2단계 — 훅 · MCP · AI 지침 · 바이너리 점검:** `.github/`, `.claude/`, `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.windsurf/`, `.mcp.json`, `.vscode/tasks.json`, `.git/config`, `.npmrc`, `.envrc`, `.husky/`, `SKILL.md`/`CLAUDE.md`/`AGENTS.md`/`GEMINI.md`/`README.md`, 비가시 유니코드, 동봉 실행 파일(`.exe`/`.dll`/`.msi`/`.scr`/`.lnk`/`.vbs`) 점검
3. **2.5단계 — 전체 소스코드 스틸러/난독화 & 비공식 의존성:** `.py`/`.js`/`.ts`/`.ps1`/`.sh` 내 브라우저·지갑·SSH/AWS 탈취 경로, 난독화(`eval(Buffer.from`, `exec(compile`, `chr()` 연쇄, `\x` 다중 이스케이프), `package.json`/`requirements.txt`의 비공식 외부 URL 의존성 탐지
4. **2.6단계 — 진입점 원문 리뷰 & 안전 설치:** 메인 진입 파일 원문 확인, 신뢰 미검증 Node 프로젝트는 **`npm install --ignore-scripts`** 강제, 불확실한 실행 파일은 **Windows Sandbox** 격리 실행 안내
5. **4단계 — Hugging Face 사전 점검 (`HF 0단계`):** 가중치 다운로드 전 Hub API 메타데이터만 조회해 Pickle 위험 포맷(`.safetensors`/`.gguf` 최우선), 커스텀 `.py`, `auto_map`, `chat_template` SSTI 여부 확인

---

## 한 줄 CLI 실행 (v3.1 · Python 3.10+ 표준 라이브러리 전용)

종료 코드: `0` = 안전(통과) / `2` = 위험 항목 발견(즉시 중단) / `1` = 오류.

```bash
# 1) GitHub 저장소 클론 전 Zero-Byte 원격 파일 트리 점검
python scripts/preflight_audit.py --github OWNER/REPO

# 2) Hugging Face 모델 다운로드 전 Zero-Byte 점검 (Pickle / auto_map / chat_template SSTI)
python scripts/preflight_audit.py --hf OWNER/REPO --hf-kind models

# 3) 로컬 폴더 읽기 전용 전수 감사 (.github, .devcontainer, .mcp.json, 훅, 문서, 소스코드, 의존성)
python scripts/preflight_audit.py --path ./some-repo

# CI/CD 연동용 JSON 출력 시 --json 추가
```

## 단위 테스트 실행

```bash
python -m unittest discover -s tests -v
```

## 설치 방법 (`SKILL.md` 파일 하나만 복사)

별도 설치 프로그램이나 외부 패키지가 전혀 필요 없습니다. 아래 경로에 [SKILL.md](../SKILL.md) 파일 하나만 넣으면 됩니다.

| 사용 중인 AI 도구 | 복사할 경로 |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/external-repo-preflight-audit/SKILL.md` |
| **Codex** | `~/.codex/skills/external-repo-preflight-audit/SKILL.md` |
| **Claude Code** | `~/.claude/skills/external-repo-preflight-audit/SKILL.md` |
| **Cursor** | `<프로젝트 폴더>/.cursor/rules/external-repo-preflight-audit.md` |
| **Gemini CLI** | `~/.gemini/skills/external-repo-preflight-audit/SKILL.md` |

### Windows PowerShell 한 줄 설치 (Antigravity 기준)

```powershell
# Codex/Claude Code는 위 표의 경로로 $dst 만 바꿔서 실행하세요
$dst = "$env:USERPROFILE\.gemini\config\skills\external-repo-preflight-audit"
New-Item -ItemType Directory -Force -Path "$dst\scripts" | Out-Null
Invoke-WebRequest "https://raw.githubusercontent.com/kangyou04/ai-preflight-audit-skill/main/SKILL.md" -OutFile "$dst\SKILL.md"
Invoke-WebRequest "https://raw.githubusercontent.com/kangyou04/ai-preflight-audit-skill/main/scripts/preflight_audit.py" -OutFile "$dst\scripts\preflight_audit.py"
```

### Linux / macOS 한 줄 설치 (bash / zsh)

```bash
# Codex: ~/.codex/skills/... | Claude Code: ~/.claude/skills/...
DST="$HOME/.gemini/config/skills/external-repo-preflight-audit"
mkdir -p "$DST/scripts"
curl -fsSL "https://raw.githubusercontent.com/kangyou04/ai-preflight-audit-skill/main/SKILL.md" -o "$DST/SKILL.md"
curl -fsSL "https://raw.githubusercontent.com/kangyou04/ai-preflight-audit-skill/main/scripts/preflight_audit.py" -o "$DST/scripts/preflight_audit.py"
# 실행 예시 (python3 사용):
python3 "$DST/scripts/preflight_audit.py" --hf openai-community/gpt2
```

### 사용 예시

> *"이 저장소(`https://github.com/owner/repo`) 다운받아 설치하기 전에 `external-repo-preflight-audit` 스킬부터 실행해 줘. 이상한 게 있으면 즉시 멈추고 보고해."*

---

## 솔직한 한계

- AI 에이전트가 외부 저장소·모델을 받기 전 걸러주는 사전 방어선이며, **모든 신종 악성코드나 난독화를 100% 차단하지는 못합니다.**
- **AI 에이전트를 통해 받을 때만** 작동합니다. 크롬·웨일·엣지에서 직접 받는 파일은 **[PC Privacy Guard](https://github.com/kangyou04/pc-privacy-guard)**(`Downloads` 실시간 스캔)와 **Windows Defender**를 함께 사용하세요.

---

## 보안 검증 & 라이선스

- `main` 푸시마다 **Aqua Security Trivy** (`vuln, secret, misconfig`) 자동 스캔 통과 검증
- **라이선스:** 개인·소상공인·기업 내부 사용 **100% 무료**, 무단 재판매·유료 번들 수익화 금지 ([LICENSE](../LICENSE))
