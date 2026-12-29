#!/usr/bin/env python3
"""Read-only false-positive benchmark for preflight_audit.py (--github mode).

Audits a curated corpus of popular public GitHub repositories via authenticated
`gh api` (read-only, in-memory only; nothing is cloned and no telemetry/results
are sent outside the local repository) and optionally writes a Markdown report.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import preflight_audit as pa  # noqa: E402

DEFAULT_REPOS: tuple[str, ...] = (
    # Core benchmark targets (large & medium OSS + agent skills)
    "microsoft/vscode",
    "facebook/react",
    "vercel/next.js",
    "pallets/flask",
    "psf/requests",
    "huggingface/transformers",
    "anthropics/skills",
    "vercel-labs/agent-skills",
    "astral-sh/uv",
    "nodejs/node",
    # Python ecosystem
    "fastapi/fastapi",
    "django/django",
    "pytest-dev/pytest",
    "pydantic/pydantic",
    "astral-sh/ruff",
    "encode/httpx",
    "numpy/numpy",
    "scikit-learn/scikit-learn",
    # JS / TS ecosystem
    "vitejs/vite",
    "tailwindlabs/tailwindcss",
    "sveltejs/svelte",
    "vuejs/core",
    "colinhacks/zod",
    "axios/axios",
    "expressjs/express",
    # CLI / Systems / Go / Rust
    "BurntSushi/ripgrep",
    "sharkdp/bat",
    "junegunn/fzf",
    "cli/cli",
    "gin-gonic/gin",
    # AI / Agent / MCP ecosystem
    "ollama/ollama",
    "langchain-ai/langchain",
    "modelcontextprotocol/servers",
    "openai/codex",
    "anthropics/claude-code",
)


def _gh_first_fetch_json(orig_fetch_json: Any):
    """Route api.github.com calls through authenticated `gh api` to avoid 60 req/hr anonymous limits."""

    def _wrapper(url: str) -> Any:
        prefix = "https://api.github.com/"
        if url.startswith(prefix):
            endpoint = url[len(prefix) :]
            try:
                return pa._gh_api(endpoint)
            except Exception:
                return orig_fetch_json(url)
        return orig_fetch_json(url)

    return _wrapper


def run_benchmark(repos: list[str], max_remote_files: int = 40, use_gh_auth: bool = True) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    orig_fetch = pa._fetch_json
    patch_ctx = mock.patch.object(pa, "_fetch_json", side_effect=_gh_first_fetch_json(orig_fetch)) if use_gh_auth else mock.MagicMock()

    with patch_ctx:
        for idx, repo in enumerate(repos, 1):
            print(f"[{idx:02d}/{len(repos)}] Auditing {repo} ...", file=sys.stderr, flush=True)
            entry: dict[str, Any] = {
                "repo": repo,
                "status": "ok",
                "files": 0,
                "inspected_files": 0,
                "ref": "",
                "counts": {"CRITICAL": 0, "HIGH": 0, "WARN": 0, "INFO": 0},
                "outcome": "ERROR",
                "exit_code": 1,
                "blocking_count": 0,
                "blocking_findings": [],
                "error": "",
            }
            try:
                rep = pa.audit_github_remote(repo, max_files=max_remote_files)
                counts = pa.severity_counts(rep["findings"])
                outcome, exit_code = pa.classify_audit_outcome(rep["findings"], "HIGH")
                blocking = [
                    {
                        "severity": f["severity"],
                        "category": f["category"],
                        "path": f["path"],
                        "detail": f["detail"][:160],
                    }
                    for f in rep["findings"]
                    if pa.SEVERITY_ORDER[f["severity"]] >= pa.SEVERITY_ORDER["HIGH"]
                ]
                entry.update(
                    {
                        "files": int(rep.get("files") or 0),
                        "inspected_files": int(rep.get("inspected_files") or 0),
                        "ref": str(rep.get("ref") or ""),
                        "counts": counts,
                        "outcome": outcome,
                        "exit_code": exit_code,
                        "blocking_count": len(blocking),
                        "blocking_findings": blocking,
                    }
                )
            except Exception as exc:
                entry["status"] = "error"
                entry["error"] = str(exc)
            results.append(entry)
    return results


def _summarize_categories(blocking_findings: list[dict[str, str]]) -> str:
    if not blocking_findings:
        return "-"
    by_cat: dict[str, int] = {}
    for f in blocking_findings:
        key = f"{f['severity']}:{f['category']}"
        by_cat[key] = by_cat.get(key, 0) + 1
    return ", ".join(f"`{k}` ({v})" for k, v in sorted(by_cat.items()))


def render_markdown(results: list[dict[str, Any]], audit_date: str) -> str:
    ok_rows = [r for r in results if r["status"] == "ok"]
    err_rows = [r for r in results if r["status"] != "ok"]
    pass_rows = [r for r in ok_rows if r.get("outcome") == "PASS"]
    incomplete_rows = [r for r in ok_rows if r.get("outcome") == "INCOMPLETE"]
    block_rows = [r for r in ok_rows if r.get("outcome") == "BLOCK"]

    lines: list[str] = [
        "# False-Positive Benchmark (`--github` mode)",
        "",
        f"- **Date:** {audit_date}",
        f"- **Tool version:** `preflight_audit.py` v{pa.__version__}",
        f"- **Repositories audited:** {len(results)} (succeeded: {len(ok_rows)}, errors: {len(err_rows)})",
        f"- **PASS (exit 0):** {len(pass_rows)} / {len(ok_rows)}",
        f"- **INCOMPLETE (exit 3):** {len(incomplete_rows)} / {len(ok_rows)}",
        f"- **BLOCK (exit 2):** {len(block_rows)} / {len(ok_rows)}",
        "- **Method:** Read-only `scripts/fp_benchmark.py` using `gh api` authentication; no repository cloned, no external reporting.",
        "",
        "## Summary Table",
        "",
        "| Date | Repository | Ref | Files | Inspected | Result | CRITICAL | HIGH | HIGH+ Total | Categories |",
        "| :--- | :--- | :--- | ---: | ---: | :--- | ---: | ---: | ---: | :--- |",
    ]
    for r in results:
        if r["status"] != "ok":
            lines.append(f"| {audit_date} | `{r['repo']}` | - | - | - | ERROR | - | - | ERROR | `{r['error'][:80]}` |")
            continue
        c = r["counts"]
        lines.append(
            f"| {audit_date} | `{r['repo']}` | `{r['ref']}` | {r['files']} | {r['inspected_files']} | "
            f"**{r.get('outcome', 'BLOCK')}** | {c['CRITICAL']} | {c['HIGH']} | **{r['blocking_count']}** | {_summarize_categories(r['blocking_findings'])} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only false-positive benchmark on popular GitHub repos")
    parser.add_argument("--repos", nargs="*", help="Custom OWNER/REPO list (default: 35 popular repos)")
    parser.add_argument("--max-remote-files", type=int, default=40, help="Passed to audit_github_remote")
    parser.add_argument("--no-gh-auth", action="store_true", help="Disable gh api authentication wrapper")
    parser.add_argument("--json-out", help="Optional local path to save detailed JSON findings")
    parser.add_argument("--md-out", help="Optional local path to write Markdown table")
    args = parser.parse_args(argv)

    repos = list(args.repos) if args.repos else list(DEFAULT_REPOS)
    today = datetime.date.today().isoformat()
    results = run_benchmark(repos, max_remote_files=args.max_remote_files, use_gh_auth=not args.no_gh_auth)

    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(json.dumps({"date": today, "results": results}, ensure_ascii=False, indent=2), encoding="utf-8")

    md = render_markdown(results, today)
    if args.md_out:
        Path(args.md_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.md_out).write_text(md, encoding="utf-8")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
