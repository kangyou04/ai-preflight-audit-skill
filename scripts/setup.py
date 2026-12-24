#!/usr/bin/env python3
"""Interactive opt-in installer & uninstaller for ai-preflight-audit-skill.

Zero third-party dependencies (Python 3.10+ standard library only).

Lets the user explicitly choose:
  1) Single agent or project-local skill install (minimal footprint)
  2) Global skill install across all detected AI coding agents
  3) Global skill install + PreToolUse command guard hook (recommended for auto-approve/Turbo mode)
  4) Uninstall / revert only the files and hook entries added by this tool

Never modifies user config files silently: prints a full preview and asks for confirmation
unless --yes is explicitly passed. Existing hooks and settings are always preserved.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

__version__ = "3.9.0"

SKILL_NAME = "external-repo-preflight-audit"
AGY_HOOK_KEY = "preflight-supply-chain-guard"
GUARD_MARKER = "preflight_guard.py"

AGENT_ORDER = ("antigravity", "claude", "codex", "gemini-cli", "agents", "cursor")


def _repo_root() -> Path:
    here = Path(__file__).resolve()
    parent = here.parent.parent
    if (parent / "SKILL.md").is_file() and (parent / "scripts" / "preflight_audit.py").is_file():
        return parent
    raise FileNotFoundError(f"Could not locate SKILL.md and scripts/preflight_audit.py relative to {here}")


def _agent_specs(home: Path, project_dir: Path) -> dict[str, dict[str, Any]]:
    return {
        "antigravity": {
            "label": "Antigravity",
            "detect_dir": home / ".gemini" / "config",
            "skill_dir": home / ".gemini" / "config" / "skills" / SKILL_NAME,
            "hook_kind": "antigravity",
            "hook_file": home / ".gemini" / "config" / "hooks.json",
            "guard_dir": home / ".gemini" / "config" / "hooks",
        },
        "claude": {
            "label": "Claude Code",
            "detect_dir": home / ".claude",
            "skill_dir": home / ".claude" / "skills" / SKILL_NAME,
            "hook_kind": "claude",
            "hook_file": home / ".claude" / "settings.json",
            "guard_dir": home / ".claude" / "hooks",
        },
        "codex": {
            "label": "OpenAI Codex",
            "detect_dir": home / ".codex",
            "skill_dir": home / ".codex" / "skills" / SKILL_NAME,
            "hook_kind": "codex",
            "hook_file": home / ".codex" / "hooks.json",
            "guard_dir": home / ".codex" / "hooks",
        },
        "gemini-cli": {
            "label": "Gemini CLI",
            "detect_dir": home / ".gemini",
            "skill_dir": home / ".gemini" / "skills" / SKILL_NAME,
            "hook_kind": None,
            "hook_file": None,
            "guard_dir": None,
        },
        "agents": {
            "label": "Shared .agents",
            "detect_dir": home / ".agents",
            "skill_dir": home / ".agents" / "skills" / SKILL_NAME,
            "hook_kind": None,
            "hook_file": None,
            "guard_dir": None,
        },
        "cursor": {
            "label": "Cursor (project .mdc + global script)",
            "detect_dir": home / ".cursor",
            "skill_dir": home / ".cursor" / "skills" / SKILL_NAME,
            "mdc_file": project_dir / ".cursor" / "rules" / f"{SKILL_NAME}.mdc",
            "hook_kind": None,
            "hook_file": None,
            "guard_dir": None,
        },
    }


def detect_installed_agents(home: Path, project_dir: Path) -> list[str]:
    specs = _agent_specs(home, project_dir)
    return [key for key in AGENT_ORDER if specs[key]["detect_dir"].is_dir()]


def _to_cursor_mdc(skill_md: str) -> str:
    """Add alwaysApply: false to SKILL.md YAML frontmatter for Cursor .mdc rules."""
    if skill_md.startswith("---"):
        parts = skill_md.split("---", 2)
        if len(parts) == 3:
            fm = parts[1]
            if "alwaysApply:" not in fm:
                fm = fm.rstrip() + "\nalwaysApply: false\n"
            return f"---{fm}---{parts[2]}"
    return "---\nalwaysApply: false\n---\n\n" + skill_md


def _python_cmd() -> str:
    if sys.executable:
        return f'"{os.path.abspath(sys.executable)}"'
    return "python" if os.name == "nt" else "python3"


def _build_hook_command(guard_path: Path, audit_path: Path, surface: str) -> str:
    py = _python_cmd()
    return f'{py} "{guard_path}" --surface {surface} --audit-script "{audit_path}"'


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _entry_has_guard(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    for h in entry.get("hooks") or []:
        if isinstance(h, dict) and GUARD_MARKER in str(h.get("command") or ""):
            return True
    return False


def merge_antigravity_hooks(existing: dict[str, Any], command: str) -> dict[str, Any]:
    """Idempotently merge Antigravity PreToolUse guard hook without touching other entries."""
    out = dict(existing)
    out[AGY_HOOK_KEY] = {
        "PreToolUse": [
            {
                "matcher": "run_command",
                "hooks": [{"type": "command", "command": command, "timeout": 10}],
            }
        ]
    }
    return out


def remove_antigravity_hooks(existing: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    out = dict(existing)
    changed = False
    if AGY_HOOK_KEY in out:
        del out[AGY_HOOK_KEY]
        changed = True
    return out, changed


def merge_claude_codex_hooks(existing: dict[str, Any], command: str) -> dict[str, Any]:
    """Idempotently merge Claude Code / Codex PreToolUse Bash hook while preserving all existing hooks."""
    out = json.loads(json.dumps(existing))
    hooks = out.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        out["hooks"] = hooks
    pre = hooks.get("PreToolUse")
    if not isinstance(pre, list):
        pre = []
        hooks["PreToolUse"] = pre

    new_entry = {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": command, "timeout": 10}],
    }
    replaced = False
    for idx, item in enumerate(pre):
        if _entry_has_guard(item):
            pre[idx] = new_entry
            replaced = True
            break
    if not replaced:
        pre.append(new_entry)
    return out


def remove_claude_codex_hooks(existing: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    out = json.loads(json.dumps(existing))
    hooks = out.get("hooks")
    if not isinstance(hooks, dict):
        return out, False
    pre = hooks.get("PreToolUse")
    if not isinstance(pre, list):
        return out, False
    kept = [item for item in pre if not _entry_has_guard(item)]
    if len(kept) == len(pre):
        return out, False
    if kept:
        hooks["PreToolUse"] = kept
    else:
        del hooks["PreToolUse"]
    if not hooks:
        del out["hooks"]
    return out, True


def plan_actions(
    *,
    mode: str,
    agents: list[str],
    home: Path,
    project_dir: Path,
    project_local: bool = False,
) -> list[dict[str, Any]]:
    """Build a transparent, ordered list of planned filesystem operations."""
    specs = _agent_specs(home, project_dir)
    actions: list[dict[str, Any]] = []

    if mode == "uninstall":
        if project_local:
            actions.append({"op": "remove_dir", "path": project_dir / ".agents" / "skills" / SKILL_NAME})
        for key in agents:
            sp = specs[key]
            actions.append({"op": "remove_dir", "path": sp["skill_dir"]})
            if key == "cursor" and sp.get("mdc_file"):
                actions.append({"op": "remove_file", "path": sp["mdc_file"]})
            if sp.get("hook_kind") and sp.get("hook_file"):
                actions.append({"op": "remove_hook", "hook_kind": sp["hook_kind"], "path": sp["hook_file"]})
            if sp.get("guard_dir"):
                actions.append({"op": "remove_file", "path": sp["guard_dir"] / GUARD_MARKER})
        return actions

    if project_local:
        actions.append({"op": "install_skill", "agent": "project-local", "skill_dir": project_dir / ".agents" / "skills" / SKILL_NAME})
        return actions

    with_hooks = mode == "global-hooks"
    for key in agents:
        sp = specs[key]
        actions.append({"op": "install_skill", "agent": key, "skill_dir": sp["skill_dir"]})
        if key == "cursor" and sp.get("mdc_file"):
            actions.append({"op": "install_cursor_mdc", "path": sp["mdc_file"]})
        if with_hooks and sp.get("hook_kind") and sp.get("hook_file") and sp.get("guard_dir"):
            guard_dst = sp["guard_dir"] / GUARD_MARKER
            audit_dst = sp["skill_dir"] / "scripts" / "preflight_audit.py"
            actions.append({"op": "install_guard", "path": guard_dst})
            actions.append(
                {
                    "op": "merge_hook",
                    "hook_kind": sp["hook_kind"],
                    "path": sp["hook_file"],
                    "guard_path": guard_dst,
                    "audit_path": audit_dst,
                }
            )
    return actions


def execute_actions(actions: list[dict[str, Any]], repo_root: Path, dry_run: bool = False) -> list[str]:
    """Execute (or preview if dry_run=True) planned actions and return human-readable log lines."""
    src_skill = repo_root / "SKILL.md"
    src_audit = repo_root / "scripts" / "preflight_audit.py"
    src_guard = repo_root / "scripts" / "preflight_guard.py"
    logs: list[str] = []

    for act in actions:
        op = act["op"]
        if op == "install_skill":
            sdir: Path = act["skill_dir"]
            logs.append(f"[INSTALL SKILL] {sdir} (SKILL.md + scripts/preflight_audit.py)")
            if not dry_run:
                (sdir / "scripts").mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_skill, sdir / "SKILL.md")
                shutil.copy2(src_audit, sdir / "scripts" / "preflight_audit.py")
        elif op == "install_cursor_mdc":
            mdc: Path = act["path"]
            logs.append(f"[INSTALL CURSOR RULE] {mdc}")
            if not dry_run:
                mdc.parent.mkdir(parents=True, exist_ok=True)
                mdc.write_text(_to_cursor_mdc(src_skill.read_text(encoding="utf-8")), encoding="utf-8")
        elif op == "install_guard":
            gp: Path = act["path"]
            logs.append(f"[INSTALL GUARD SCRIPT] {gp}")
            if not dry_run:
                gp.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_guard, gp)
        elif op == "merge_hook":
            hfile: Path = act["path"]
            kind = act["hook_kind"]
            surface = "antigravity" if kind == "antigravity" else "claude-codex"
            cmd = _build_hook_command(act["guard_path"], act["audit_path"], surface)
            logs.append(f"[MERGE HOOK ({kind})] {hfile}")
            if not dry_run:
                existing = _load_json_dict(hfile)
                updated = (
                    merge_antigravity_hooks(existing, cmd)
                    if kind == "antigravity"
                    else merge_claude_codex_hooks(existing, cmd)
                )
                hfile.parent.mkdir(parents=True, exist_ok=True)
                hfile.write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        elif op == "remove_dir":
            d: Path = act["path"]
            if d.is_dir():
                logs.append(f"[REMOVE DIR] {d}")
                if not dry_run:
                    shutil.rmtree(d)
        elif op == "remove_file":
            f: Path = act["path"]
            if f.is_file():
                logs.append(f"[REMOVE FILE] {f}")
                if not dry_run:
                    f.unlink()
        elif op == "remove_hook":
            hfile = act["path"]
            kind = act["hook_kind"]
            if not hfile.is_file():
                continue
            existing = _load_json_dict(hfile)
            updated, changed = (
                remove_antigravity_hooks(existing)
                if kind == "antigravity"
                else remove_claude_codex_hooks(existing)
            )
            if changed:
                logs.append(f"[REMOVE HOOK ({kind})] {hfile} (existing user hooks preserved)")
                if not dry_run:
                    hfile.write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return logs


def _interactive_choose(home: Path, project_dir: Path) -> tuple[str, list[str], bool]:
    specs = _agent_specs(home, project_dir)
    detected = detect_installed_agents(home, project_dir)
    print(f"=== AI Preflight Audit Skill Setup v{__version__} ===")
    print("Detected AI agents on this machine:")
    if detected:
        for k in detected:
            print(f"  - {specs[k]['label']} ({k})")
    else:
        print("  (none detected under home directory yet)")
    print()
    print("Choose installation scope:")
    print("  [1] Single agent or current project only (minimal change)")
    print("  [2] Global skill across all detected AI agents (Recommended)")
    print("  [3] Global skill + PreToolUse command guard hook (Recommended for Turbo / auto-approve mode)")
    print("  [4] Uninstall / revert files & hooks added by this tool")
    choice = input("\nSelect [1-4] (default 2): ").strip() or "2"

    if choice == "4":
        return "uninstall", list(AGENT_ORDER), False
    if choice == "1":
        print("\nChoose target:")
        print("  [0] Current project only (.agents/skills/external-repo-preflight-audit)")
        for i, key in enumerate(AGENT_ORDER, start=1):
            mark = " (detected)" if key in detected else ""
            print(f"  [{i}] {specs[key]['label']}{mark}")
        sub = input("\nSelect target [0-6] (default 0): ").strip() or "0"
        if sub == "0":
            return "single", [], True
        try:
            idx = int(sub)
            if 1 <= idx <= len(AGENT_ORDER):
                return "single", [AGENT_ORDER[idx - 1]], False
        except ValueError:
            pass
        raise ValueError(f"Invalid target selection: {sub!r}")

    target_agents = detected if detected else ["antigravity", "claude", "codex"]
    if choice == "3":
        return "global-hooks", target_agents, False
    if choice == "2":
        return "global", target_agents, False
    raise ValueError(f"Invalid menu selection: {choice!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"Interactive setup for ai-preflight-audit-skill v{__version__}")
    parser.add_argument("--mode", choices=["single", "global", "global-hooks", "uninstall"], help="Installation mode (omit for interactive menu)")
    parser.add_argument("--agents", default="detected", help="Comma-separated agent keys (antigravity,claude,codex,gemini-cli,agents,cursor), 'detected', or 'all'")
    parser.add_argument("--project-local", action="store_true", help="Install into <project-dir>/.agents/skills/ only")
    parser.add_argument("--project-dir", default=".", help="Project directory for --project-local or Cursor .mdc")
    parser.add_argument("--home", default="", help="Override user home directory (for testing)")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying any files")
    parser.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    home = Path(args.home).expanduser().resolve() if args.home else Path.home()
    project_dir = Path(args.project_dir).expanduser().resolve()
    repo_root = _repo_root()

    try:
        if args.mode:
            mode = args.mode
            project_local = bool(args.project_local)
            if args.agents == "all":
                agents = list(AGENT_ORDER)
            elif args.agents == "detected":
                agents = detect_installed_agents(home, project_dir)
                if mode == "uninstall":
                    agents = list(AGENT_ORDER)
                elif not agents and not project_local:
                    agents = ["antigravity", "claude", "codex"]
            else:
                agents = [a.strip().lower() for a in args.agents.split(",") if a.strip()]
                unknown = [a for a in agents if a not in AGENT_ORDER]
                if unknown:
                    raise ValueError(f"Unknown agent(s): {unknown}. Expected any of {AGENT_ORDER}")
        else:
            mode, agents, project_local = _interactive_choose(home, project_dir)

        actions = plan_actions(
            mode=mode,
            agents=agents,
            home=home,
            project_dir=project_dir,
            project_local=project_local,
        )
        preview = execute_actions(actions, repo_root, dry_run=True)
        if not preview:
            print("Nothing to change.")
            return 0

        print("\nPlanned changes:")
        for line in preview:
            print(f"  {line}")

        if args.dry_run:
            print("\nDry-run complete (no files were modified).")
            return 0

        if not args.yes:
            ans = input("\nProceed with these changes? [y/N]: ").strip().lower()
            if ans not in ("y", "yes"):
                print("Cancelled (no files were modified).")
                return 0

        execute_actions(actions, repo_root, dry_run=False)
        print("\nDone.")
        if mode == "global-hooks":
            print("Note: If Codex prompts to trust ~/.codex/hooks.json on first run, review and approve the guard hook.")
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
