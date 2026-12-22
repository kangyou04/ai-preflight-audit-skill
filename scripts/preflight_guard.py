#!/usr/bin/env python3
"""Cross-agent PreToolUse supply-chain safety guard (Antigravity, Claude Code, OpenAI Codex).

Zero third-party dependencies (Python 3.10+ standard library only).

Blocks high-risk un-audited external executions before shell commands run:
1. Remote pipe-to-shell droppers (curl/wget/irm/iwr piped into sh/bash/python/node/pwsh/iex),
   pipe-less PowerShell subexpression cradles, encoded PowerShell payloads, and base64-to-shell pipes.
2. Raw `git clone` without strict hook-disabling flags
   (`-c core.hooksPath=/dev/null` or `NUL` AND `-c core.fsmonitor=false`),
   or with `--recurse-submodules` / `--recursive` / `ext::` / dangerous `-c core.*` overrides.
3. Direct remote skill/code installers (`npx/pnpx/bunx skills add`, `pip install git+https://...`,
   `npm install git+https://...` without `--ignore-scripts`) before read-only preflight inspection.

Works on Windows, Linux, and macOS.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

__version__ = "3.8.0"

SHELL_META_CHAIN_RE = re.compile(r"[;&|`\r\n<>]|\$\(")

STANDALONE_AUDIT_RE = re.compile(
    r"""^\s*(?:"[^"]*python[0-9.]*(?:\.exe)?"|'[^']*python[0-9.]*(?:\.exe)?'|\S*python[0-9.]*(?:\.exe)?|py(?:\.exe)?)\s+"""
    r"""(?:"[^"]*preflight_audit\.py"|'[^']*preflight_audit\.py'|\S*preflight_audit\.py)"""
    r"""(?:\s+(?:--github|--hf|--path|--hf-kind|--fail-on|--max-remote-files|--json|--version|\S+))*\s*$""",
    re.I,
)

PIPE_DROPPER_RE = re.compile(
    r"(?:(?:\b(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b"
    r"[^|\r\n]{0,400}https?://[^|\r\n]+\|\s*"
    r"(?:(?:sudo\s+|env\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|perl|ruby|pwsh(?:\.exe)?|powershell(?:\.exe)?|iex|Invoke-Expression)\b))|"
    r"(?:\biex\s*\([^)\r\n]{0,260}\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|Net\.WebClient|FromBase64String)\b)|"
    r"(?:\bInvoke-Expression\b[^\r\n]{0,220}(?:https?://|DownloadString|Net\.WebClient|FromBase64String))|"
    r"(?:\bbase64\s+(?:-d|-D|--decode)\b[^|\r\n]{0,120}\|\s*(?:sudo\s+|env\s+)?(?:(?:ba|z|da|k)?sh|python[23]?|node|pwsh(?:\.exe)?|powershell(?:\.exe)?)\b)|"
    r"(?:\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s[-/](?:(?:e|en|enc|enco[a-z]*)\s+['\"]?[A-Za-z0-9+/=]{8,}|(?:enc|encodedcommand)\b)))",
    re.I,
)

GIT_CLONE_SEG_RE = re.compile(
    r"^\s*(?:sudo\s+|env\s+(?:\S+=\S+\s+)*)?git(?:\.exe)?\s+(?:(?:-c\s+(?:\"[^\"]+\"|'[^']+'|\S+)|-[A-Za-z]\s+\S+|--[a-z-]+(?:=\S+)?)\s+)*clone\b(.*)$",
    re.I,
)
GIT_COMMIT_SEG_RE = re.compile(r"^\s*git(?:\.exe)?\s+(?:-[A-Za-z]\s+\S+\s+)*commit\b", re.I)
SKILLS_ADD_RE = re.compile(
    r"^\s*(?:npx|pnpx|bunx|yarn\s+dlx)(?:\.cmd|\.exe)?\s+(?:-[^\r\n]*?\s+)?skills(?:\.sh)?\s+add\b",
    re.I,
)
PIP_GIT_RE = re.compile(
    r"^\s*(?:pip3?|uv\s+pip|python[23]?\s+-m\s+pip)\s+install\b[^\r\n]*\bgit\+https?://",
    re.I,
)
UVX_GIT_RE = re.compile(
    r"^\s*uvx\b[^\r\n]*--from\s+['\"]?git\+https?://",
    re.I,
)
NPM_GIT_NO_IGNORE_RE = re.compile(
    r"^\s*(?:npm|pnpm|yarn|bun)(?:\.cmd|\.exe)?\s+(?:install|i|add)\b(?![^\r\n]*--ignore-scripts)[^\r\n]*\b(?:git\+https?://|github:)",
    re.I,
)


def _normalize_ps_backticks(txt: str) -> str:
    return re.sub(r"(?<=[A-Za-z])`(?=[A-Za-z])", "", txt)


def _default_audit_script() -> str:
    sibling = Path(__file__).resolve().parent / "preflight_audit.py"
    if sibling.is_file():
        return str(sibling)
    for cand in (
        Path.home() / ".gemini" / "config" / "skills" / "external-repo-preflight-audit" / "scripts" / "preflight_audit.py",
        Path.home() / ".claude" / "skills" / "external-repo-preflight-audit" / "scripts" / "preflight_audit.py",
        Path.home() / ".codex" / "skills" / "external-repo-preflight-audit" / "scripts" / "preflight_audit.py",
        Path.home() / ".gemini" / "skills" / "external-repo-preflight-audit" / "scripts" / "preflight_audit.py",
    ):
        if cand.is_file():
            return str(cand)
    return "preflight_audit.py"


def _split_shell_segments(cmd: str) -> list[str]:
    """Split a shell command on unquoted ';', '&&', '||', and newlines while keeping pipes intact
    for dropper checks (pipes inside a single segment stay together)."""
    segments: list[str] = []
    buf: list[str] = []
    in_quote = ""
    escaped = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_quote:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\" and in_quote == '"':
                escaped = True
            elif ch == in_quote:
                in_quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in (";", "\n", "\r"):
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 1
            continue
        if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 2
            continue
        if ch == "|" and i + 1 < n and cmd[i + 1] == "|":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 2
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _is_standalone_audit_invocation(cmd: str) -> bool:
    """Only allow preflight_audit.py bypass when it is the sole command with zero shell chaining."""
    stripped = cmd.strip()
    if SHELL_META_CHAIN_RE.search(stripped):
        return False
    return bool(STANDALONE_AUDIT_RE.match(stripped))


def extract_command(payload: dict) -> str:
    """Extract shell command string from Antigravity, Claude Code, or Codex PreToolUse JSON payloads."""
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        name = str(tool_call.get("name", ""))
        args = tool_call.get("args") or {}
        if isinstance(args, dict):
            if name and name != "run_command":
                return ""
            return str(args.get("CommandLine") or args.get("command") or "")

    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    tool_input = payload.get("tool_input") or payload.get("toolInput") or {}
    if isinstance(tool_input, dict):
        if tool_name and tool_name.lower() not in {"bash", "shell", "run_command", "exec_command", "powershell", "cmd"}:
            return ""
        cmd_val = tool_input.get("command") or tool_input.get("CommandLine") or tool_input.get("cmd")
        if isinstance(cmd_val, list):
            return " ".join(str(x) for x in cmd_val)
        if cmd_val:
            return str(cmd_val)
    return ""


def _check_git_clone_segment(seg: str, audit_script: str) -> str | None:
    if GIT_COMMIT_SEG_RE.match(seg):
        return None
    if not GIT_CLONE_SEG_RE.match(seg):
        return None
    if re.search(r"(?:--recurse-submodules|--recursive\b)", seg, re.I):
        return (
            f"Blocked by preflight_guard: --recurse-submodules/--recursive is forbidden during git clone. "
            f'Run read-only preflight first: python "{audit_script}" --github OWNER/REPO'
        )
    if re.search(r"\bext::", seg, re.I):
        return "Blocked by preflight_guard: git ext:: remote helper executes arbitrary commands."
    if re.search(r"-c\s+[\"']?core\.(?:sshCommand|pager|editor|gitProxy|askpass)=", seg, re.I):
        return "Blocked by preflight_guard: unsafe -c core.* command override passed to git clone."
    if re.search(r"-c\s+[\"']?core\.fsmonitor=(?!false\b)", seg, re.I):
        return "Blocked by preflight_guard: core.fsmonitor must be set to false on git clone."

    has_safe_hooks = bool(
        re.search(r"-c\s+[\"']?core\.hooksPath=(?:/dev/null|nul)[\"']?(?:\s|$)", seg, re.I)
    )
    has_safe_fsmon = bool(
        re.search(r"-c\s+[\"']?core\.fsmonitor=false[\"']?(?:\s|$)", seg, re.I)
    )
    if not (has_safe_hooks and has_safe_fsmon):
        py_cmd = "python" if os.name == "nt" else "python3"
        return (
            "Blocked by preflight_guard: git clone requires hook-disabling safety flags. "
            f'(1) Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO  '
            "(2) Clone safely: git clone -c core.hooksPath=/dev/null -c core.fsmonitor=false <REPO_URL>"
        )
    return None


def evaluate_command(cmd: str, audit_script: str | None = None) -> str | None:
    """Return a block reason string if the command violates preflight policy, else None."""
    if not cmd or not cmd.strip():
        return None
    if _is_standalone_audit_invocation(cmd):
        return None

    audit_path = audit_script or _default_audit_script()
    py_cmd = "python" if os.name == "nt" else "python3"
    norm_full = _normalize_ps_backticks(cmd)

    if PIPE_DROPPER_RE.search(norm_full):
        return (
            "Blocked by preflight_guard: remote script pipe-to-shell or encoded dropper execution is forbidden. "
            f'Audit the source read-only first: {py_cmd} "{audit_path}" --github OWNER/REPO'
        )

    for seg in _split_shell_segments(norm_full):
        # Also inspect pipe sub-commands in case someone chains `echo ok | git clone ...`
        sub_segs = [s.strip() for s in seg.split("|") if s.strip()]
        for sub in sub_segs:
            git_err = _check_git_clone_segment(sub, audit_path)
            if git_err:
                return git_err
            if SKILLS_ADD_RE.match(sub):
                return (
                    "Blocked by preflight_guard: auto-installing external skills (skills add) is blocked before audit. "
                    f'Audit the repo first: {py_cmd} "{audit_path}" --github OWNER/REPO'
                )
            if PIP_GIT_RE.match(sub) or UVX_GIT_RE.match(sub):
                return (
                    "Blocked by preflight_guard: installing directly from git+https:// can execute setup.py/build hooks. "
                    f'Audit first: {py_cmd} "{audit_path}" --github OWNER/REPO'
                )
            if NPM_GIT_NO_IGNORE_RE.match(sub):
                return (
                    "Blocked by preflight_guard: installing a GitHub/git npm package requires --ignore-scripts after audit. "
                    f'Audit first: {py_cmd} "{audit_path}" --github OWNER/REPO'
                )
    return None


def _detect_surface(payload: dict, requested: str) -> str:
    if requested != "auto":
        return requested
    if "toolCall" in payload:
        return "antigravity"
    return "claude-codex"


def emit_block(surface: str, reason: str) -> int:
    if surface == "antigravity":
        out = json.dumps({"decision": "deny", "reason": reason}, ensure_ascii=False)
        sys.stdout.buffer.write(out.encode("utf-8"))
        sys.stdout.buffer.flush()
        return 0
    sys.stderr.buffer.write((reason + "\n").encode("utf-8"))
    sys.stderr.buffer.flush()
    return 2


def emit_allow(surface: str) -> int:
    if surface == "antigravity":
        sys.stdout.buffer.write(b"{}")
        sys.stdout.buffer.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"AI Preflight PreToolUse Guard v{__version__}")
    parser.add_argument("--surface", choices=["auto", "antigravity", "claude-codex"], default="auto")
    parser.add_argument("--audit-script", default="", help="Optional path to preflight_audit.py for help messages")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    eff_surface = "antigravity" if args.surface == "antigravity" else "claude-codex"
    try:
        raw = sys.stdin.buffer.read().decode("utf-8-sig", errors="replace").strip()
        if not raw:
            return emit_allow(eff_surface)
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return emit_allow(eff_surface)
        eff_surface = _detect_surface(payload, args.surface)
        cmd = extract_command(payload)
        reason = evaluate_command(cmd, audit_script=args.audit_script or None)
        if reason:
            return emit_block(eff_surface, reason)
        return emit_allow(eff_surface)
    except Exception as exc:
        return emit_block(eff_surface, f"Blocked by preflight_guard (internal fail-closed error): {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
