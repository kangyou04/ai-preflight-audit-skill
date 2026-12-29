#!/usr/bin/env python3
"""Cross-agent PreToolUse supply-chain safety guard (Antigravity, Claude Code, OpenAI Codex).

Zero third-party dependencies (Python 3.10+ standard library only).

Decomposes shell commands (quotes, separators, pipelines, subexpressions, wrappers, and
argv lists) before evaluating high-risk un-audited external actions:
1. Remote fetch-and-execute chains loaded from preflight_audit.py (EXEC_DROPPER_PAT),
   with an identical built-in fallback if the audit script cannot be imported.
2. Unsafe `git clone` (last-wins `-c`/`--config` check for `core.hooksPath=/dev/null|NUL`
   and `core.fsmonitor=false`, unconditional block on `--upload-pack`/`-u`/`--template`/
   `--recurse-submodules`/`--recursive`/`ext::`/dangerous config keys), plus `gh repo clone`
   and `degit`.
3. Direct remote skill/package installers (`skills add/install`, Python VCS/archive URL
   installs, and npm/pnpm/yarn/bun remote or GitHub-shorthand installs without
   `--ignore-scripts`).

Works on Windows, Linux, and macOS.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import posixpath
import re
import shlex
import sys
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Sequence

__version__ = "3.9.4"

MAX_UNWRAP_DEPTH = 10
MAX_TRANSPARENT_UNWRAPS = 24

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
PYTHON_BIN_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?|py)$", re.I)
PIP_BIN_RE = re.compile(r"^pip(?:\d+(?:\.\d+)*)?$", re.I)
SH_C_FLAG_RE = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")

PYTHON_SAFE_PRE_FLAGS = frozenset({
    "-u",
    "-b",
    "-e",
    "-i",
    "-s",
    "-o",
    "-oo",
    "-q",
    "-v",
})
PYTHON_VERSION_FLAG_RE = re.compile(r"^-[23](?:\.\d+)?(?:-(?:32|64))?$")

SHELL_WRAPPER_BINS = frozenset({
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "mksh",
    "pdksh",
    "ash",
    "fish",
    "csh",
    "tcsh",
    "nu",
    "nushell",
    "elvish",
    "xonsh",
    "yash",
    "osh",
    "rc",
    "ion",
    "rbash",
    "rksh",
})
NON_SHELL_SH_SUFFIX_BINS = frozenset({
    "ssh",
    "autossh",
    "mosh",
    "trash",
    "hash",
    "stash",
    "flush",
    "push",
    "crash",
    "flash",
    "publish",
    "refresh",
    "finish",
    "polish",
    "squash",
    "dish",
    "wish",
    "gh",
})
PS_WRAPPER_BINS = frozenset({
    "powershell",
    "pwsh",
})
PS_EVAL_BINS = frozenset({
    "iex",
    "invoke-expression",
})
DOWNLOADER_BINS = frozenset({
    "curl",
    "wget",
    "irm",
    "iwr",
    "invoke-restmethod",
    "invoke-webrequest",
    "aria2c",
    "lwp-download",
    "xh",
})
PIPE_TEXT_EMITTER_BINS = frozenset({
    "echo",
    "printf",
    "write-output",
    "write-host",
    "print",
    "cat",
})
INLINE_CODE_EVAL_FLAGS: dict[str, frozenset[str]] = {
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "bun": frozenset({"-e", "--eval", "-p", "--print"}),
    "ruby": frozenset({"-e"}),
    "perl": frozenset({"-e", "-E"}),
    "php": frozenset({"-r"}),
}
XARGS_VALUE_FLAGS = frozenset({
    "-I",
    "-i",
    "-L",
    "-l",
    "-n",
    "-P",
    "-s",
    "-E",
    "-e",
    "-d",
    "-a",
    "--max-args",
    "--max-lines",
    "--max-procs",
    "--max-chars",
    "--eof",
    "--delimiter",
    "--arg-file",
    "--replace",
    "--process-slot-var",
})
PS_START_VALUE_FLAGS = frozenset({
    "-workingdirectory",
    "-verb",
    "-windowstyle",
    "-redirectstandardoutput",
    "-redirectstandarderror",
    "-redirectstandardinput",
    "-credential",
    "-domain",
    "-username",
    "-environment",
})
DANGEROUS_ENV_ASSIGN_KEYS = frozenset({
    "git_ssh_command",
    "git_ssh",
    "git_askpass",
    "git_exec_path",
    "git_template_dir",
    "git_config_parameters",
    "git_config_count",
    "git_config_global",
    "git_config_system",
    "git_config",
    "git_external_diff",
    "git_proxy_command",
    "git_upload_pack",
    "ld_preload",
    "dyld_insert_libraries",
    "pythonstartup",
    "bash_env",
    "prompt_command",
    "perl5opt",
    "rubyopt",
    "npm_config_script_shell",
    "npm_config_onload_script",
})
OFFICIAL_GOPROXY_HOSTS = frozenset({
    "proxy.golang.org",
    "localhost",
    "127.0.0.1",
    "[::1]",
})
_SAFE_NODE_OPTION_TOK_RE = re.compile(
    r"^(?:--max-old-space-size=\d+|--max-semi-space-size=\d+|--stack-trace-limit=\d+|--dns-result-order=(?:ipv4first|verbatim|ipv6first))$"
)
SAFE_CREDENTIAL_HELPERS = frozenset({
    "",
    "cache",
    "store",
    "manager",
    "manager-core",
    "osxkeychain",
    "wincred",
    "libsecret",
    "netrc",
    "gnome-keyring",
})
GIT_REMOTE_SUBCMDS = frozenset({
    "clone",
    "fetch",
    "pull",
    "ls-remote",
    "archive",
    "submodule",
    "remote",
    "push",
})
NON_SHELL_TOOL_NAMES = frozenset({
    "read_file",
    "write_file",
    "edit_file",
    "multi_edit",
    "view_file",
    "list_dir",
    "find_by_name",
    "grep_search",
    "glob",
    "grep",
    "ls",
    "web_fetch",
    "web_search",
    "search_web",
    "read_url_content",
    "notebook_edit",
})
SHELL_TOOL_KEYWORDS = (
    "bash",
    "shell",
    "command",
    "cmd",
    "exec",
    "terminal",
    "powershell",
    "pwsh",
    "sh",
    "zsh",
)
PS_VALUE_FLAGS = frozenset({
    "-executionpolicy",
    "/executionpolicy",
    "-ep",
    "/ep",
    "-ex",
    "/ex",
    "-windowstyle",
    "/windowstyle",
    "-w",
    "/w",
    "-inputformat",
    "/inputformat",
    "-if",
    "/if",
    "-outputformat",
    "/outputformat",
    "-of",
    "/of",
    "-workingdirectory",
    "/workingdirectory",
    "-wd",
    "/wd",
    "-configurationname",
    "/configurationname",
    "-settingsfile",
    "/settingsfile",
    "-custompipename",
    "/custompipename",
})
SUDO_VALUE_FLAGS = frozenset({
    "-u",
    "--user",
    "-g",
    "--group",
    "-h",
    "--host",
    "-p",
    "--prompt",
    "-r",
    "--role",
    "-t",
    "--type",
    "-C",
    "--close-from",
    "-D",
    "--chdir",
    "-T",
    "--command-timeout",
    "-U",
    "--other-user",
    "-R",
    "--chroot",
})
ENV_VALUE_FLAGS = frozenset({
    "-u",
    "--unset",
    "-C",
    "--chdir",
    "-a",
    "--argv0",
    "--block-signal",
    "--default-signal",
    "--ignore-signal",
})
WSL_VALUE_FLAGS = frozenset({
    "-d",
    "--distribution",
    "-u",
    "--user",
    "--cd",
    "--shell-type",
})
CMD_START_VALUE_FLAGS = frozenset({
    "/d",
    "/node",
    "/affinity",
})
GIT_GLOBAL_VALUE_FLAGS = frozenset({
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
})
GIT_CLONE_VALUE_FLAGS = frozenset({
    "-o",
    "--origin",
    "-b",
    "--branch",
    "-j",
    "--jobs",
    "--depth",
    "--shallow-since",
    "--shallow-exclude",
    "--reference",
    "--reference-if-able",
    "--separate-git-dir",
    "--filter",
    "--server-option",
    "--bundle-uri",
})
DANGEROUS_GIT_CONFIG_KEYS = frozenset({
    "core.sshcommand",
    "core.pager",
    "core.editor",
    "core.askpass",
    "core.gitproxy",
    "core.alternaterefscommand",
    "protocol.ext.allow",
    "init.templatedir",
    "gpg.program",
    "gpg.ssh.program",
    "gpg.x509.program",
    "gpg.openpgp.program",
    "sequence.editor",
    "uploadpack.packobjectshook",
    "receive.procreceive",
    "browser.cmd",
})

NPM_FAMILY_BINS = frozenset({"npm", "pnpm", "yarn", "bun"})
SKILLS_PKG_NAMES = frozenset({
    "skills",
    "skills.sh",
})
NPM_INSTALL_SUBCMDS = frozenset({"install", "i", "add", "in", "ins", "inst", "insta", "instal"})
NPM_VALUE_FLAGS = frozenset({
    "--prefix",
    "-C",
    "--cwd",
    "--dir",
    "--filter",
    "-F",
    "--registry",
    "--cache",
    "--cache-folder",
    "--preferred-cache-folder",
    "--custom-cache",
    "--global-folder",
    "--modules-folder",
    "--virtual-store-dir",
    "--lockfile-dir",
    "--logs-dir",
    "--public-hoist-pattern",
    "--hoist-pattern",
    "--network-timeout",
    "--network-concurrency",
    "--mutex",
    "--userconfig",
    "--globalconfig",
    "--tag",
    "--workspace",
    "-w",
    "--loglevel",
    "--os",
    "--cpu",
    "--libc",
    "--config",
    "--store-dir",
    "--script-shell",
    "--onload-script",
})
PIP_VALUE_FLAGS = frozenset({
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-t",
    "--target",
    "-d",
    "--dest",
    "--destination-directory",
    "-w",
    "--wheel-dir",
    "--build-dir",
    "--no-binary",
    "--only-binary",
    "--build-option",
    "--global-option",
    "--config-settings",
    "-C",
    "--cache-dir",
    "--python",
    "-p",
    "--python-version",
    "--platform",
    "--abi",
    "--implementation",
    "--prefix",
    "--root",
    "--src",
    "--log",
    "--proxy",
    "--cert",
    "--client-cert",
    "--trusted-host",
    "--timeout",
    "--retries",
    "--group",
    "--optional",
})
DENO_VALUE_FLAGS = frozenset({
    # Only flags that ALWAYS consume the next token. Optional-value flags (`--inspect[=HOST]`,
    # `--lock[=FILE]`, `--env-file[=FILE]`, `--v8-flags[=...]`) must NOT be listed or they swallow the URL.
    "-c",
    "--config",
    "--import-map",
    "--cert",
    "--ext",
    "--location",
    "--seed",
    "-n",
    "--name",
    "--root",
    "--log-level",
    "-L",
})
UV_RUN_VALUE_FLAGS = frozenset({
    # Note: --with / -w / --with-editable / --with-requirements / --script / index flags are inspected
    # explicitly before generic value-flag skipping so remote specs are never swallowed.
    "--python", "-p", "--directory", "--project",
    "--package", "--env-file",
    "--extra", "--group", "--only-group", "--no-group", "--cache-dir", "--config-file",
    "--from", "--color", "--exclude-newer", "--prerelease", "--resolution", "--index-strategy",
    "--keyring-provider", "--link-mode", "--refresh-package", "--reinstall-package", "--upgrade-package", "-P",
})
OFFICIAL_PYPI_HOSTS = frozenset({
    "pypi.org",
    "files.pythonhosted.org",
    "test.pypi.org",
    "localhost",
    "127.0.0.1",
    "[::1]",
})
OFFICIAL_NPM_REGISTRIES = frozenset({
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "localhost",
    "127.0.0.1",
    "[::1]",
})
CARGO_GLOBAL_VALUE_FLAGS = frozenset({"--color", "--config", "-C", "--manifest-path", "--target-dir", "-Z", "--explain"})
GO_VALUE_FLAGS = frozenset({
    "-C",
    "-o",
    "-p",
    "-asmflags",
    "-buildmode",
    "-buildvcs",
    "-compiler",
    "-gccgoflags",
    "-gcflags",
    "-installsuffix",
    "-ldflags",
    "-mod",
    "-modfile",
    "-overlay",
    "-pgo",
    "-pkgdir",
    "-tags",
    "-toolexec",
    "-exec",
})
GIT_SUBMODULE_ADD_VALUE_FLAGS = frozenset({
    "-b",
    "--branch",
    "--name",
    "--reference",
    "--depth",
})
REMOTE_GIT_URL_RE = re.compile(
    r"^(?:(?:https?|ssh|git|ftps?|file)://|[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:.+|ext::)",
    re.I,
)
REMOTE_GO_MODULE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}/[^\s@]+@[^\s@]+$",
)
_CONFUSABLES_MAP: dict[int, str] = {
    # Cyrillic lowercase homoglyphs
    0x0430: "a", 0x0441: "c", 0x0435: "e", 0x0456: "i", 0x0458: "j",
    0x043E: "o", 0x0440: "p", 0x0455: "s", 0x0445: "x", 0x0443: "y",
    0x04BB: "h", 0x04CF: "l", 0x0501: "d", 0x051B: "q", 0x051D: "w",
    0x0475: "v",
    # Cyrillic uppercase homoglyphs
    0x0410: "A", 0x0412: "B", 0x0421: "C", 0x0415: "E", 0x041D: "H",
    0x0406: "I", 0x0408: "J", 0x041A: "K", 0x041C: "M", 0x041E: "O",
    0x0420: "P", 0x0405: "S", 0x0422: "T", 0x0425: "X", 0x04AE: "Y",
    0x04C0: "I",
    # Greek lowercase homoglyphs
    0x03B1: "a", 0x03B5: "e", 0x03B9: "i", 0x03BA: "k", 0x03BD: "v",
    0x03BF: "o", 0x03C1: "p", 0x03C2: "c", 0x03C4: "t", 0x03C5: "u",
    0x03C7: "x", 0x03F2: "c", 0x03F3: "j",
    # Greek uppercase homoglyphs
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H",
    0x0399: "I", 0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O",
    0x03A1: "P", 0x03A4: "T", 0x03A5: "Y", 0x03A7: "X",
    # NFKC-stable Latin/IPA/Armenian/Cyrillic look-alikes (kept identical to preflight_audit.py)
    0x0131: "i", 0x0237: "j", 0x0251: "a", 0x0261: "g", 0x0262: "g", 0x0269: "i", 0x026A: "i", 0x0274: "n",
    0x0280: "r", 0x028F: "y", 0x029C: "h", 0x029F: "l",
    0x1D00: "a", 0x1D04: "c", 0x1D05: "d", 0x1D07: "e", 0x1D0A: "j", 0x1D0B: "k", 0x1D0D: "m",
    0x1D0F: "o", 0x1D18: "p", 0x1D1B: "t", 0x1D1C: "u", 0x1D20: "v", 0x1D21: "w", 0x1D22: "z",
    0xA730: "f", 0xA731: "s",
    0x0578: "n", 0x057D: "u", 0x0585: "o", 0x0570: "h", 0x0581: "g", 0x0584: "p", 0x0566: "q",
    0x043A: "k", 0x13A0: "D", 0x13A1: "R", 0x13A2: "T", 0x13AA: "A", 0x13AB: "J", 0x13AC: "E",
}
_CONFUSABLES_TABLE = str.maketrans(_CONFUSABLES_MAP)

PY_REMOTE_SPEC_RE = re.compile(
    r"(?:^(?:git|hg|svn|bzr)\+|"
    r"@\s*(?:git|hg|svn|bzr)\+|"
    r"@\s*https?://|"
    r"^https?://[^\s?#]+(?:\.(?:zip|tar\.gz|tgz|tar\.bz2|tar\.xz|whl)|/(?:archive|tarball|zipball)/[^\s?#]+)(?:[?#].*)?$)",
    re.I,
)
NPM_REMOTE_SPEC_RE = re.compile(
    r"(?:^(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|gist:)|"
    r"^[A-Za-z0-9_.-]+@(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|gist:|https?://)|"
    r"^https?://[^\s?#]+(?:\.(?:tgz|tar\.gz|zip|git)|/(?:archive|tarball|zipball)/[^\s?#]+)(?:[?#].*)?$|"
    r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+(?:#[^\s]+)?$)",
    re.I,
)

# Built-in fallback mirror of preflight_audit.EXEC_DROPPER_PAT.
# Every regex fragment is kept on a bare raw-string line without quote characters
# so self-audit recognizes it cleanly as a pattern definition.
_FALLBACK_PIPE_SINK = "".join(
    (
        r"(?:(?:(?:/[^\s|;&]+/|[A-Za-z]:\\[^\s|;&]+\\)?(?:sudo|doas|env)\s+",
        r"(?:(?:-(?:[ughprtCDTUR]|user|group|chdir|unset)\s+[^\s|;&]+|-[A-Za-z0-9-]+|[A-Za-z_][A-Za-z0-9_]*=[^\s|;&]+)\s+){0,6}){0,2}",
        r"(?:(?:/[^\s|;&]+/|[A-Za-z]:\\[^\s|;&]+\\))?",
        r"(?:(?:ba|z|da|k|a|c|tc)?sh|python[23]?(?:\.\d+)?|node|perl|ruby|pwsh|powershell|iex|Invoke-Expression|source)(?:\.exe)?\b)",
    )
)
_FALLBACK_EXEC_DROPPER_PARTS = (
    r"(?:\b(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b(?:[^\r\n|\\]|\\\r?\n){1,400}\|\s*(?:[^|\r\n]{0,120}\|\s*){0,3}__SINK__)",
    r"(?:(?:__SINK__|(?<![A-Za-z0-9_/.])\.)\s+(?:-[A-Za-z0-9-]+\s+){0,4}(?:<\s*)?<\(\s*(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b)",
    r"(?:\b(?:ba|z|da|k|a|c|tc)?sh(?:\.exe)?\b\s+(?:-[A-Za-z0-9-]+\s+){0,3}(?:-[A-Za-z]*c|--command)\s+(?:\\?[\x27\x22])?\s*(?:\$\(|`)\s*(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b)",
    r"(?:\beval\b\s+(?:\\?[\x27\x22])?\s*(?:\$\(|`)\s*(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)?\b)",
    r"(?:\biex\s*\((?:[^\r\n;]|\\\r?\n){0,260}?\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync|Net\.WebClient|HttpClient|FromBase64String)\b)",
    r"(?:\bInvoke-Expression\b[^\r\n;]{0,260}?(?:https?://|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync|Net\.WebClient|HttpClient|FromBase64String)\b))",
    r"(?:(?:\[(?:System\.Management\.Automation\.)?ScriptBlock\]::Create|\b(?:InvokeScript|NewScriptBlock))\s*\([^\r\n;]{0,300}?(?:https?://|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync|Net\.WebClient|HttpClient|FromBase64String)\b))",
    r"(?:\bInvoke-Command\b[^\r\n;]{0,120}-ScriptBlock\s*(?:\{[^\r\n}]{0,260}?|[^\r\n;]{0,260}?)(?:https?://|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|DownloadString|DownloadData|GetStringAsync|GetByteArrayAsync|Net\.WebClient|HttpClient|FromBase64String)\b))",
    r"(?:FromBase64String(?:[^\r\n;]|\\\r?\n){0,180}?(?:\biex\b|Invoke-Expression|ScriptBlock\]::Create|InvokeScript|Assembly\]?::Load|Start-Process))",
    r"(?:\b(?:curl|wget)(?:\.exe)?\b[^\r\n]{0,220}?(?:(?<=\s)(?:-[A-Za-z]*[oO]|--output(?:-document)?)(?:\s+|=)?[\x27\x22]?(?!/dev/null\b|NUL\b)[^\s\x27\x22&;]+[\x27\x22]?|(?<![0-9&])>>?\s*[\x27\x22]?(?!/dev/null\b|NUL\b)[^\s\x27\x22&;]+[\x27\x22]?)[^\r\n]{0,180}?(?:&&|(?<![<>&])&(?![>&])|;|\r?\n)\s*(?:chmod\s+\+x[^\r\n&;]*?(?:&&|(?<![<>&])&(?![>&])|;)\s*)?(?:sudo\s+(?:-[A-Za-z0-9-]+\s+){0,3})?(?:(?:/[^\s|;&]+/)?(?:(?:ba|z|da|k|a|c|tc)?sh|python[23]?|node|perl|ruby|pwsh|powershell|source)\b|(?<![A-Za-z0-9_/.])\.\s+|\./|\.\\|(?<![&])&\s+(?![&])|/tmp/|/var/tmp/|/dev/shm/|(?:%TEMP%|%TMP%|\$env:TEMP|\$env:TMP)[/\\]))",
    r"(?:\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\r\n;]{0,200}?-OutFile\s+\S+[^\r\n]{0,140}?(?:;|&&|\|\||(?<![<>&])&(?![>&])|\r?\n)\s*(?:\.\\|\./|(?<![&])&\s*(?![&])|(?:Start-Process|powershell|pwsh|cmd|python[23]?|node|sh|bash)\b))",
    r"(?:\bStart-BitsTransfer\b[^\r\n]{0,260}?(?:;|&&|\|\||(?<![<>&])&(?![>&])|\r?\n)\s*(?:\.\\|\./|(?<![&])&\s*(?![&])|(?:Start-Process|powershell|pwsh|cmd|msiexec|iex|Invoke-Expression|python[23]?|node)\b))",
    r"(?:\bbase64\s+(?:-d|-D|--decode)\b(?:[^\r\n|\\]|\\\r?\n){0,120}\|\s*(?:[^|\r\n]{0,120}\|\s*){0,2}__SINK__)",
    r"(?:\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s[-/](?:(?:e|en|enc|ec|enco[a-z]*)\s+[\x27\x22]?[A-Za-z0-9+/=]{8,}|(?:enc|encodedcommand)\b))",
    r"(?:\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\b[^\r\n]{0,140}?https?://)",
    r"(?:\bmsiexec(?:\.exe)?\b[^\r\n]{0,80}?[-/](?:i|package)\s+(?:\\?[\x27\x22])?https?://)",
    r"(?:\bcertutil(?:\.exe)?\b[^\r\n]*[-/]urlcache\b)",
    r"(?:\bbitsadmin(?:\.exe)?\b[^\r\n]*/transfer\b)",
    r"(?:\bpython[23]?(?:\.\d+)?(?:\.exe)?\s+-c\b[^\r\n]{0,260}?(?:(?:urllib|urlopen|requests\.get|httpx\.get)[^\r\n]{0,200}?\b(?:exec|eval|os\.system|os\.popen|subprocess\.\w+)\s*\(|\b(?:exec|eval|os\.system|os\.popen|subprocess\.\w+)\s*\([^\r\n]{0,200}?(?:urllib|urlopen|requests\.get|httpx\.get)))",
    r"(?:\bnode(?:\.exe)?\s+-e\b[^\r\n]{0,260}?\b(?:fetch|https?\.get|axios\.get)\b[^\r\n]{0,200}?\b(?:eval|Function|execSync|spawnSync)\b)",
    r"(?:\bgit(?:\.exe)?\s+config\s+--global\s+init\.templateDir\b)",
    r"(?:\bcurl(?:\.exe)?\b[^\r\n]{0,200}\.md\s*\|\s*source\b)",
)
_FALLBACK_EXEC_DROPPER_PAT = re.compile(
    "|".join(part.replace("__SINK__", _FALLBACK_PIPE_SINK) for part in _FALLBACK_EXEC_DROPPER_PARTS),
    re.I,
)
_DROPPER_PAT_CACHE: dict[str, re.Pattern[str]] = {}
_EXTRA_INVISIBLE_CHARS = frozenset({"\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u180e", "\u3164", "\uffa0"})


def _strip_invisible_chars(txt: str) -> str:
    """Remove Unicode format controls (category Cf), Hangul fillers, and variation selectors."""
    if not txt or txt.isascii():
        return txt
    out: list[str] = []
    for ch in txt:
        o = ord(ch)
        if o < 0x80:
            out.append(ch)
            continue
        if (0xFE00 <= o <= 0xFE0F) or (0xE0100 <= o <= 0xE01EF):
            continue
        if ch in _EXTRA_INVISIBLE_CHARS or unicodedata.category(ch) == "Cf":
            continue
        out.append(ch)
    return "".join(out)


def _normalize_for_matching(txt: str) -> str:
    if not txt or txt.isascii():
        return txt
    return unicodedata.normalize("NFKC", _strip_invisible_chars(txt)).translate(_CONFUSABLES_TABLE)


def _normalize_ps_backticks(txt: str) -> str:
    return re.sub(r"(?<=[A-Za-z])`(?=[A-Za-z])", "", _normalize_for_matching(txt))


def _strip_cmd_carets(s: str) -> str:
    """Strip Windows cmd.exe unquoted caret (^) escape characters."""
    if "^" not in s:
        return s
    out: list[str] = []
    in_dq = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == '"':
            in_dq = not in_dq
            out.append(ch)
            i += 1
            continue
        if not in_dq and ch == "^" and i + 1 < n:
            out.append(s[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_shell_wrapper_bin(cmd: str) -> bool:
    if cmd in PS_WRAPPER_BINS:
        return False
    if cmd in SHELL_WRAPPER_BINS:
        return True
    if len(cmd) >= 3 and cmd.endswith("sh") and cmd not in NON_SHELL_SH_SUFFIX_BINS:
        return True
    return False


def _is_single_quoted_span(s: str) -> bool:
    """Return True if s[0] is a quote that stays open until its matching close at s[-1]."""
    if len(s) < 2 or s[0] not in ("'", '"') or s[-1] != s[0]:
        return False
    q = s[0]
    i = 1
    last = len(s) - 1
    while i < last:
        ch = s[i]
        if q == '"' and ch == "\\" and i + 1 < last and s[i + 1] in ('"', "\\"):
            i += 2
            continue
        if ch == q:
            return False
        i += 1
    return True


def _strip_outer_quotes(tok: str) -> str:
    s = tok.strip()
    while _is_single_quoted_span(s):
        s = s[1:-1]
    return s


def _cmd_basename(tok: str) -> str:
    """Normalize a command token to its lowercase executable basename."""
    s = _normalize_ps_backticks(_strip_outer_quotes(tok)).strip()
    if not s:
        return ""
    parts = re.split(r"[/\\]+", s)
    base = ""
    for part in reversed(parts):
        if part:
            base = part
            break
    if not base:
        return ""
    if len(base) > 2 and base[1] == ":" and base[0].isalpha():
        base = base[2:]
    low = base.lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if low.endswith(ext) and len(low) > len(ext):
            low = low[: -len(ext)]
            break
    return low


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


def _load_exec_dropper_pattern(audit_script: str | None) -> re.Pattern[str]:
    """Load EXEC_DROPPER_PAT from preflight_audit.py via importlib, falling back to built-in copy."""
    candidates: list[Path] = []
    if audit_script:
        candidates.append(Path(audit_script))
    candidates.append(Path(__file__).resolve().parent / "preflight_audit.py")
    default_path = Path(_default_audit_script())
    if default_path not in candidates:
        candidates.append(default_path)

    for cand in candidates:
        try:
            if not cand.is_file():
                continue
            key = str(cand.resolve())
            if key in _DROPPER_PAT_CACHE:
                return _DROPPER_PAT_CACHE[key]
            spec = importlib.util.spec_from_file_location("_preflight_audit_shared", key)
            if not spec or not spec.loader:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            pat = getattr(mod, "EXEC_DROPPER_PAT", None)
            if isinstance(pat, re.Pattern):
                _DROPPER_PAT_CACHE[key] = pat
                return pat
        except Exception:
            continue
    return _FALLBACK_EXEC_DROPPER_PAT


def _split_statements(cmd: str, *, respect_nesting: bool = True) -> list[str]:
    """Split shell command on unquoted ';', '&&', '||', newlines, and standalone '&'
    (cmd chaining / backgrounding / PS call prefix), keeping redirections like '2>&1' and '&>' intact."""
    segments: list[str] = []
    buf: list[str] = []
    in_quote = ""
    paren_depth = 0
    brace_depth = 0
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if in_quote:
            buf.append(ch)
            if in_quote == '"' and ch == "\\" and i + 1 < n and cmd[i + 1] in ('"', "\\"):
                buf.append(cmd[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue

        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
            i += 1
            continue

        if respect_nesting:
            if ch == "(":
                paren_depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == ")":
                paren_depth = max(0, paren_depth - 1)
                buf.append(ch)
                i += 1
                continue
            if ch == "{":
                brace_depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == "}":
                brace_depth = max(0, brace_depth - 1)
                buf.append(ch)
                i += 1
                continue

        if not respect_nesting or (paren_depth == 0 and brace_depth == 0):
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
            if ch == "&":
                prev_ch = cmd[i - 1] if i > 0 else ""
                next_ch = cmd[i + 1] if i + 1 < n else ""
                if prev_ch not in (">", "<") and next_ch != ">":
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append(seg)
                    buf = []
                    i += 1
                    continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)

    if respect_nesting and (paren_depth != 0 or brace_depth != 0):
        return _split_statements(cmd, respect_nesting=False)
    return segments


def _split_pipeline(stmt: str, *, respect_nesting: bool = True) -> list[str]:
    """Split a statement on unquoted single '|' while ignoring '||' and nested subexpressions."""
    stages: list[str] = []
    buf: list[str] = []
    in_quote = ""
    paren_depth = 0
    brace_depth = 0
    i = 0
    n = len(stmt)

    while i < n:
        ch = stmt[i]
        if in_quote:
            buf.append(ch)
            if in_quote == '"' and ch == "\\" and i + 1 < n and stmt[i + 1] in ('"', "\\"):
                buf.append(stmt[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue

        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
            i += 1
            continue

        if respect_nesting:
            if ch == "(":
                paren_depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == ")":
                paren_depth = max(0, paren_depth - 1)
                buf.append(ch)
                i += 1
                continue
            if ch == "{":
                brace_depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == "}":
                brace_depth = max(0, brace_depth - 1)
                buf.append(ch)
                i += 1
                continue

        if ch == "|" and (not respect_nesting or (paren_depth == 0 and brace_depth == 0)):
            if i + 1 < n and stmt[i + 1] == "|":
                buf.append("||")
                i += 2
                continue
            stage = "".join(buf).strip()
            if stage:
                stages.append(stage)
            buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        stages.append(tail)

    if respect_nesting and (paren_depth != 0 or brace_depth != 0):
        return _split_pipeline(stmt, respect_nesting=False)
    return stages


def _find_matching_delim(text: str, start_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching closing delimiter for text[start_idx] == open_ch, or -1."""
    depth = 1
    in_quote = ""
    i = start_idx + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            if in_quote == '"' and ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_embedded_commands(cmd: str) -> list[str]:
    """Extract sub-commands inside PowerShell ()/@()/$(), bash $()/<()/>()/backticks, and {} blocks."""
    found: list[str] = []
    in_quote = ""
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if in_quote == "'":
            if ch == "'":
                in_quote = ""
            i += 1
            continue

        if in_quote == '"':
            if ch == "\\" and i + 1 < n and cmd[i + 1] in ('"', "\\", "$", "`"):
                i += 2
                continue
            if ch == '"':
                in_quote = ""
                i += 1
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                end = _find_matching_delim(cmd, i + 1, "(", ")")
                if end != -1:
                    inner = cmd[i + 2 : end].strip()
                    if inner:
                        found.append(inner)
                    i = end + 1
                    continue
            if ch == "`":
                j = i + 1
                while j < n:
                    if cmd[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if cmd[j] == "`":
                        inner = cmd[i + 1 : j].strip()
                        if inner:
                            found.append(inner)
                        i = j + 1
                        break
                    j += 1
                else:
                    i += 1
                continue
            i += 1
            continue

        # Outside quotes
        if ch in ("'", '"'):
            in_quote = ch
            i += 1
            continue

        if ch in ("$", "@", "<", ">") and i + 1 < n and cmd[i + 1] == "(":
            end = _find_matching_delim(cmd, i + 1, "(", ")")
            if end != -1:
                inner = cmd[i + 2 : end].strip()
                if inner:
                    found.append(inner)
                i = end + 1
                continue

        if ch == "(":
            end = _find_matching_delim(cmd, i, "(", ")")
            if end != -1:
                inner = cmd[i + 1 : end].strip()
                if inner:
                    found.append(inner)
                i = end + 1
                continue

        if ch == "{":
            end = _find_matching_delim(cmd, i, "{", "}")
            if end != -1:
                inner = cmd[i + 1 : end].strip()
                if inner:
                    found.append(inner)
                i = end + 1
                continue

        if ch == "`":
            prev_is_alpha = i > 0 and cmd[i - 1].isalpha()
            j = i + 1
            closed = -1
            while j < n and cmd[j] not in ("\r", "\n"):
                if cmd[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if cmd[j] == "`":
                    closed = j
                    break
                j += 1
            if closed != -1:
                inner = cmd[i + 1 : closed].strip()
                if inner and (not prev_is_alpha or any(c in inner for c in (" ", "\t", "/", "\\", ";", "|"))):
                    found.append(inner)
                i = closed + 1
                continue

        i += 1

    return found


def _has_unquoted_shell_meta(cmd: str) -> bool:
    """Return True if any shell chaining, redirection, subexpression, or backtick appears outside quotes."""
    in_quote = ""
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_quote:
            if in_quote == '"' and ch == "\\" and i + 1 < n and cmd[i + 1] in ('"', "\\"):
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            i += 1
            continue
        if ch in ";|&`\r\n<>(){}":
            return True
        i += 1
    return False


_ANSI_C_QUOTE_RE = re.compile(r"\$'((?:\\.|[^'\\])*)'")


def _decode_ansi_c_escape(body: str) -> str:
    def _sub(m: re.Match[str]) -> str:
        esc = m.group(1)
        if esc.startswith(("x", "X")) and len(esc) >= 2:
            try:
                return chr(int(esc[1:], 16))
            except ValueError:
                return m.group(0)
        if esc.startswith(("u", "U")) and len(esc) >= 2:
            try:
                return chr(int(esc[1:], 16))
            except ValueError:
                return m.group(0)
        if esc and esc[0] in "01234567":
            try:
                return chr(int(esc, 8))
            except ValueError:
                return m.group(0)
        return {"n": "\n", "r": "\r", "t": "\t", "'": "'", '"': '"', "\\": "\\"}.get(esc, esc)

    return re.sub(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|.)", _sub, body)


def _expand_ansi_c_quotes(text: str) -> str:
    """Decode bash ANSI-C $'...' escapes (e.g. $'cl\\x6fne') into standard single-quoted strings."""
    if "$'" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        decoded = _decode_ansi_c_escape(m.group(1))
        return "'" + decoded.replace("'", "'\"'\"'") + "'"

    return _ANSI_C_QUOTE_RE.sub(_repl, text)


def _tokenize_candidates(stage: str) -> list[list[str]]:
    """Tokenize a shell stage with shlex in POSIX and (when backslashes/errors occur) non-POSIX modes."""
    candidates: list[list[str]] = []
    seen: set[tuple[str, ...]] = set()

    def _add(tokens: list[str]) -> None:
        cleaned = [t for t in tokens if t != ""]
        if not cleaned:
            return
        key = tuple(cleaned)
        if key not in seen:
            seen.add(key)
            candidates.append(cleaned)

    variants = [stage]
    if "$'" in stage:
        expanded = _expand_ansi_c_quotes(stage)
        if expanded != stage:
            variants.insert(0, expanded)

    for src in variants:
        posix_ok = False
        try:
            _add(shlex.split(src, posix=True))
            posix_ok = True
        except ValueError:
            pass

        if not posix_ok or "\\" in src:
            try:
                raw_tokens = shlex.split(src, posix=False)
                _add([_strip_outer_quotes(t) for t in raw_tokens])
            except ValueError:
                pass

    if not candidates:
        _add([_strip_outer_quotes(t) for t in stage.split()])
    return candidates


def _norm_abs_path(p: str | Path) -> str:
    try:
        expanded = Path(os.path.expanduser(str(p))).resolve(strict=False)
    except OSError:
        expanded = Path(str(p))
    return os.path.normcase(str(expanded))


def _trusted_audit_paths(audit_script: str | None = None) -> set[str]:
    trusted: set[str] = {
        _norm_abs_path(Path(__file__).resolve(strict=False).parent / "preflight_audit.py"),
        _norm_abs_path(_default_audit_script()),
    }
    if audit_script:
        trusted.add(_norm_abs_path(audit_script))
    return trusted


def _find_python_script_arg(argv: Sequence[str]) -> str | None:
    if len(argv) < 2:
        return None
    if not PYTHON_BIN_RE.match(_cmd_basename(argv[0])):
        return None
    i = 1
    n = len(argv)
    while i < n:
        low = argv[i].lower()
        if low in PYTHON_SAFE_PRE_FLAGS or PYTHON_VERSION_FLAG_RE.match(low):
            i += 1
            continue
        break
    if i >= n:
        return None
    return argv[i]


def _is_audit_argv(argv: Sequence[str], audit_script: str | None = None) -> bool:
    """Return True iff argv invokes Python directly on a TRUSTED preflight_audit.py path without -c/-m."""
    script_tok = _find_python_script_arg(argv)
    if not script_tok or _cmd_basename(script_tok) != "preflight_audit.py":
        return False
    return _norm_abs_path(script_tok) in _trusted_audit_paths(audit_script)


def _check_spoofed_audit_argv(argv: Sequence[str], audit_script: str | None = None) -> str | None:
    """Block execution of an untrusted script masquerading under the basename `preflight_audit.py`."""
    script_tok = _find_python_script_arg(argv)
    if not script_tok or _cmd_basename(script_tok) != "preflight_audit.py":
        return None
    if _norm_abs_path(script_tok) not in _trusted_audit_paths(audit_script):
        return (
            "Blocked by preflight_guard: refusing to execute untrusted 'preflight_audit.py' outside "
            "the installed audit directory."
        )
    return None


def _is_standalone_audit_invocation(cmd: str | Sequence[str], audit_script: str | None = None) -> bool:
    """Allow preflight_audit.py bypass ONLY when invoked standalone on a trusted path with zero chaining."""
    if isinstance(cmd, (list, tuple)):
        argv = [str(x) for x in cmd]
        return _is_audit_argv(argv, audit_script=audit_script)

    stripped = cmd.strip()
    if not stripped:
        return False
    if _has_unquoted_shell_meta(stripped):
        return False
    if _extract_embedded_commands(stripped):
        return False
    cands = _tokenize_candidates(stripped)
    return bool(cands) and all(_is_audit_argv(toks, audit_script=audit_script) for toks in cands)


def _is_shell_tool_name(name: str) -> bool:
    low = name.strip().lower()
    if not low:
        return True
    if low in NON_SHELL_TOOL_NAMES:
        return False
    if any(low.startswith(p) for p in ("read_", "write_", "edit_", "view_", "list_", "find_", "grep_", "search_")):
        return False
    return any(kw in low for kw in SHELL_TOOL_KEYWORDS)


def extract_command(payload: dict) -> str | list[str]:
    """Extract shell command string or argv list from Antigravity, Claude Code, Codex, or Gemini CLI payloads."""
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        name = str(tool_call.get("name", ""))
        args = tool_call.get("args") or {}
        if isinstance(args, dict):
            if name and not _is_shell_tool_name(name):
                return ""
            cmd_val = args.get("CommandLine") or args.get("command") or args.get("cmd") or args.get("argv")
            if isinstance(cmd_val, list):
                return [str(x) for x in cmd_val]
            if cmd_val:
                return str(cmd_val)

    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    tool_input = payload.get("tool_input") or payload.get("toolInput") or {}
    if isinstance(tool_input, dict):
        if tool_name and not _is_shell_tool_name(tool_name):
            return ""
        cmd_val = (
            tool_input.get("command")
            or tool_input.get("CommandLine")
            or tool_input.get("cmd")
            or tool_input.get("argv")
        )
        if isinstance(cmd_val, list):
            return [str(x) for x in cmd_val]
        if cmd_val:
            return str(cmd_val)
    return ""


def _parse_git_config_kv(kv: str, *, from_env: bool = False) -> tuple[str, str]:
    cleaned = _strip_outer_quotes(kv).strip()
    if "=" in cleaned:
        k, v = cleaned.split("=", 1)
        return k.strip().lower(), "<env>" if from_env else _strip_outer_quotes(v.strip())
    return cleaned.lower(), "<env>" if from_env else "true"


def _is_dangerous_git_config_key(key: str, val: str = "") -> bool:
    if key in DANGEROUS_GIT_CONFIG_KEYS:
        return True
    if key.startswith("filter.") and key.endswith((".clean", ".smudge", ".process")):
        return True
    if key.startswith("remote.") and key.endswith((".uploadpack", ".receivepack")):
        return True
    if key == "credential.helper" or (key.startswith("credential.") and key.endswith(".helper")):
        return val.strip().lower() not in SAFE_CREDENTIAL_HELPERS
    if key == "include.path" or (key.startswith("includeif.") and key.endswith(".path")):
        return True
    if key == "diff.command" or (key.startswith("merge.") and key.endswith(".driver")):
        return True
    if key.startswith(("difftool.", "mergetool.", "man.")) and key.endswith(".cmd"):
        return True
    if key.startswith("gpg.") and key.endswith(".program"):
        return True
    if key.startswith("alias.") and (val.strip().startswith("!") or val.strip() == "<env>"):
        return True
    if key == "core.fsmonitor" and val.strip().lower() not in ("", "false", "true", "0", "1"):
        return True
    return False


def _is_upload_or_receive_pack_flag(low: str) -> bool:
    """Detect --upload-pack / --receive-pack and git long-option abbreviations (e.g. --upload-pac)."""
    opt = low.split("=", 1)[0]
    if len(opt) >= 5 and ("--upload-pack".startswith(opt) or "--receive-pack".startswith(opt)):
        return True
    return False


def _short_flag_bundle_has_u(tok: str) -> bool:
    """Detect git clone short flag `-u` or combined bundle like `-qu` (without matching `-c...` values)."""
    if not tok.startswith("-") or tok.startswith("--") or len(tok) < 2:
        return False
    for ch in tok[1:]:
        if ch == "u":
            return True
        if ch in ("c", "o", "b", "j"):
            return False
    return False


def _looks_like_remote_git_url(tok: str) -> bool:
    s = _normalize_ps_backticks(_strip_outer_quotes(tok)).strip()
    if not s or s.startswith("-"):
        return False
    return bool(REMOTE_GIT_URL_RE.match(s) or "ext::" in s.lower())


MAX_GIT_ALIAS_DEPTH = 32


def _parse_git_invocation_ex(
    argv: Sequence[str],
    *,
    extra_aliases: dict[str, str] | None = None,
) -> dict[str, object] | None:
    """Parse git global options, resolve inline `-c alias.<name>=...` chains (and optional
    persisted aliases from earlier statements in the same command), re-parsing global options
    that appear inside alias values. Returns dict with keys last_config, dangerous_keys, subcmd,
    raw_subcmd, sub_args, dirs, git_dir, work_tree."""
    if not argv or _cmd_basename(argv[0]) != "git":
        return None
    last_config: dict[str, str] = {}
    if extra_aliases:
        for ak, av in extra_aliases.items():
            last_config[ak.lower()] = av
    dangerous_keys: list[str] = []
    dirs: list[str] = []
    git_dir = ""
    work_tree = ""

    def _record_cfg(kv: str, *, from_env: bool = False) -> None:
        k, v = _parse_git_config_kv(kv, from_env=from_env)
        if not k:
            return
        last_config[k] = v
        if _is_dangerous_git_config_key(k, v):
            dangerous_keys.append(k)

    def _parse_globals(toks: Sequence[str]) -> tuple[str, list[str]]:
        nonlocal git_dir, work_tree
        i = 0
        n = len(toks)
        while i < n:
            tok = toks[i]
            low = tok.lower()
            if tok == "--":
                i += 1
                break
            if tok == "-c":
                if i + 1 < n:
                    _record_cfg(toks[i + 1])
                    i += 2
                    continue
                return "", []
            if tok.startswith("-c") and len(tok) > 2:
                _record_cfg(tok[2:])
                i += 1
                continue
            if tok == "--config-env":
                if i + 1 < n:
                    _record_cfg(toks[i + 1], from_env=True)
                    i += 2
                    continue
                return "", []
            if tok.startswith("--config-env="):
                _record_cfg(tok.split("=", 1)[1], from_env=True)
                i += 1
                continue
            if tok == "-C":
                if i + 1 < n:
                    dirs.append(toks[i + 1])
                i += 2
                continue
            if tok.startswith("-C") and len(tok) > 2:
                dirs.append(tok[2:])
                i += 1
                continue
            if low == "--git-dir":
                if i + 1 < n:
                    git_dir = toks[i + 1]
                i += 2
                continue
            if low.startswith("--git-dir="):
                git_dir = tok.split("=", 1)[1]
                i += 1
                continue
            if low == "--work-tree":
                if i + 1 < n:
                    work_tree = toks[i + 1]
                i += 2
                continue
            if low.startswith("--work-tree="):
                work_tree = tok.split("=", 1)[1]
                i += 1
                continue
            if low.startswith("--exec-path="):
                dangerous_keys.append("--exec-path")
                i += 1
                continue
            if tok in GIT_GLOBAL_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            return tok, list(toks[i + 1 :])
        return "", list(toks[i:])

    raw_subcmd, sub_args = _parse_globals(list(argv[1:]))
    subcmd = _normalize_ps_backticks(raw_subcmd).lower()

    # Resolve inline/persisted non-shell git aliases (`-c alias.cl=clone cl URL`, alias chains,
    # and alias values starting with global options such as `-c k=v clone`). Overflow fails closed.
    seen_aliases: set[str] = set()
    depth = 0
    while subcmd and f"alias.{subcmd}" in last_config:
        if subcmd in seen_aliases:
            break
        alias_val = last_config[f"alias.{subcmd}"].strip()
        if not alias_val or alias_val.startswith("!") or alias_val == "<env>":
            break
        depth += 1
        if depth > MAX_GIT_ALIAS_DEPTH:
            dangerous_keys.append("alias-chain-overflow")
            break
        seen_aliases.add(subcmd)
        tok_cands = _tokenize_candidates(alias_val)
        if not tok_cands or not tok_cands[0]:
            break
        new_raw, new_args = _parse_globals(tok_cands[0])
        raw_subcmd = new_raw
        subcmd = _normalize_ps_backticks(new_raw).lower()
        sub_args = [*new_args, *sub_args]

    return {
        "last_config": last_config,
        "dangerous_keys": dangerous_keys,
        "subcmd": subcmd,
        "raw_subcmd": raw_subcmd,
        "sub_args": sub_args,
        "dirs": dirs,
        "git_dir": git_dir,
        "work_tree": work_tree,
    }


def _parse_git_invocation(argv: Sequence[str]) -> tuple[dict[str, str], list[str], str, list[str]] | None:
    """Backward-compatible wrapper returning (last_config, dangerous_keys, subcmd, sub_args)."""
    info = _parse_git_invocation_ex(argv)
    if info is None:
        return None
    return (
        info["last_config"],  # type: ignore[return-value]
        info["dangerous_keys"],  # type: ignore[return-value]
        info["subcmd"],  # type: ignore[return-value]
        info["sub_args"],  # type: ignore[return-value]
    )


def _git_safe_flags_ok(last_config: dict[str, str], dangerous_keys: Sequence[str]) -> bool:
    """Return True when the effective git config disables hooks and fsmonitor with no dangerous keys."""
    if dangerous_keys:
        return False
    return (
        last_config.get("core.hookspath", "").lower() in {"/dev/null", "nul"}
        and last_config.get("core.fsmonitor", "").lower() == "false"
    )


GIT_CONFIG_READ_FLAGS = frozenset({
    "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--unset", "--unset-all",
    "-l", "--list", "-e", "--edit", "--remove-section", "--rename-section", "--show-origin",
    "--show-scope", "--get-color", "--get-colorbool",
})
GIT_CONFIG_VALUE_FLAGS = frozenset({"-f", "--file", "--blob", "--type", "--default", "--comment", "--value"})
GIT_CONFIG_SUBCMDS_READ = frozenset({"get", "list", "unset", "rename-section", "remove-section", "edit"})
# Persisting these via `git config` is common, benign user customization
GIT_CONFIG_PERSIST_ALLOWED_KEYS = frozenset({"core.editor", "core.pager"})


def _parse_git_config_write(sub_args: Sequence[str]) -> tuple[str, str] | None:
    """Return (key, value) when `git config [...] <key> <value>` (or `git config set <key> <value>`) writes a value."""
    pos: list[str] = []
    i = 0
    n = len(sub_args)
    while i < n:
        tok = sub_args[i]
        low = tok.lower()
        if tok == "--":
            pos.extend(sub_args[i + 1 :])
            break
        if low in GIT_CONFIG_READ_FLAGS or low.split("=", 1)[0] in GIT_CONFIG_READ_FLAGS:
            return None
        if low in GIT_CONFIG_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1
    if pos and pos[0].lower() in GIT_CONFIG_SUBCMDS_READ:
        return None
    if pos and pos[0].lower() == "set":
        pos = pos[1:]
    if len(pos) < 2:
        return None
    return _strip_outer_quotes(pos[0]).strip().lower(), _strip_outer_quotes(pos[1]).strip()


def _check_git_argv(argv: Sequence[str], audit_script: str, py_cmd: str) -> str | None:
    """Evaluate parsed git / gh / degit argv for unsafe clone and remote-exec operations."""
    if not argv:
        return None
    cmd = _cmd_basename(argv[0])

    if cmd == "degit":
        pos_args = [t for t in argv[1:] if t and not t.startswith("-")]
        if pos_args:
            return (
                "Blocked by preflight_guard: degit downloads external repos without preflight audit. "
                f'Audit the repo read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
            )
        return None

    if cmd == "gh":
        pos: list[str] = []
        i = 1
        n = len(argv)
        while i < n:
            tok = argv[i]
            if tok == "--":
                pos.extend(argv[i + 1 :])
                break
            if tok in ("-R", "--repo", "--hostname"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            pos.append(_normalize_ps_backticks(tok).lower())
            i += 1
        if len(pos) >= 2 and pos[0] == "repo" and pos[1] == "clone":
            return (
                "Blocked by preflight_guard: `gh repo clone` cannot enforce git hook-disabling flags. "
                f'(1) Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO  '
                "(2) Clone safely: git clone -c core.hooksPath=/dev/null -c core.fsmonitor=false <REPO_URL>"
            )
        if len(pos) >= 2 and pos[0] in {"extension", "ext"} and pos[1] == "install":
            return (
                "Blocked by preflight_guard: `gh extension install` clones and installs executable extension code "
                f'without preflight audit. Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
            )
        return None

    info = _parse_git_invocation_ex(argv)
    if info is None:
        return None
    last_config: dict[str, str] = info["last_config"]  # type: ignore[assignment]
    dangerous_keys: list[str] = info["dangerous_keys"]  # type: ignore[assignment]
    subcmd: str = info["subcmd"]  # type: ignore[assignment]
    sub_args: list[str] = info["sub_args"]  # type: ignore[assignment]
    raw_subcmd: str = info["raw_subcmd"]  # type: ignore[assignment]

    # Runtime-resolved git subcommand (`git $v URL`) cannot be verified statically
    if raw_subcmd and _is_dynamic_command_token(raw_subcmd) and any(
        _looks_like_remote_git_url(t) or _strip_outer_quotes(t).lower().endswith(".git") for t in sub_args
    ):
        return (
            "Blocked by preflight_guard: git subcommand resolved at runtime (variable/expression) with a remote "
            f'repository argument may hide `git clone`. Audit the repo read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
        )

    # Persistent `git config` writes that turn into clone/RCE primitives later
    if subcmd == "config":
        kv = _parse_git_config_write(sub_args)
        if kv:
            key, val = kv
            if key.startswith("alias."):
                alias_toks = _tokenize_candidates(val)
                alias_info = _parse_git_invocation_ex(["git", *(alias_toks[0] if alias_toks else [])])
                alias_sub = alias_info["subcmd"] if alias_info else ""
                if val.startswith("!") or alias_sub in {"clone", "submodule"}:
                    return (
                        f"Blocked by preflight_guard: persisting git alias '{key}' to a shell command or clone/submodule "
                        "lets later commands bypass clone safety checks."
                    )
            elif key == "core.hookspath":
                if val.strip().lower() not in {"", "/dev/null", "nul"}:
                    return (
                        "Blocked by preflight_guard: persisting non-null core.hooksPath can execute arbitrary git hooks "
                        "on later git operations."
                    )
            elif key not in GIT_CONFIG_PERSIST_ALLOWED_KEYS and _is_dangerous_git_config_key(key, val):
                return f"Blocked by preflight_guard: persisting unsafe git config key '{key}' can execute arbitrary commands."

    def _record_cfg(kv: str, *, from_env: bool = False) -> None:
        k, v = _parse_git_config_kv(kv, from_env=from_env)
        if not k:
            return
        last_config[k] = v
        if _is_dangerous_git_config_key(k, v):
            dangerous_keys.append(k)

    # Dangerous global -c / --config-env overrides execute code on ANY git subcommand
    if dangerous_keys:
        return (
            f"Blocked by preflight_guard: unsafe git config override ({', '.join(sorted(set(dangerous_keys)))}) "
            f"passed to git {subcmd or 'command'}."
        )
    if subcmd and subcmd != "clone":
        hooks_override = last_config.get("core.hookspath", "").lower()
        if hooks_override and hooks_override not in {"/dev/null", "nul"}:
            return "Blocked by preflight_guard: unsafe core.hooksPath override passed to git."

    if subcmd not in GIT_REMOTE_SUBCMDS:
        return None

    # 2) Parse remote subcommand options (last-wins for -c / --config)
    i = 0
    n = len(sub_args)
    after_double_dash = False
    while i < n:
        tok = sub_args[i]
        low = tok.lower()

        if "ext::" in low:
            return "Blocked by preflight_guard: git ext:: remote helper executes arbitrary commands."

        if after_double_dash:
            i += 1
            continue
        if tok == "--":
            after_double_dash = True
            i += 1
            continue

        if _is_upload_or_receive_pack_flag(low) or (subcmd == "clone" and _short_flag_bundle_has_u(tok)):
            return f"Blocked by preflight_guard: --upload-pack/--receive-pack/-u executes an arbitrary command during git {subcmd}."
        if subcmd == "archive" and (low == "--exec" or low.startswith("--exec=")):
            return "Blocked by preflight_guard: git archive --exec executes an arbitrary command."

        if subcmd == "clone":
            if low in ("--recurse-submodules", "--recursive") or low.startswith("--recurse-submodules="):
                return (
                    "Blocked by preflight_guard: --recurse-submodules/--recursive is forbidden during git clone. "
                    f'Run read-only preflight first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                )
            if low == "--template" or low.startswith("--template="):
                return "Blocked by preflight_guard: --template can install arbitrary git hooks during git clone."

            if tok == "-c" or low == "--config":
                if i + 1 < n:
                    _record_cfg(sub_args[i + 1])
                    i += 2
                    continue
                break
            if tok.startswith("-c") and len(tok) > 2:
                _record_cfg(tok[2:])
                i += 1
                continue
            if low.startswith("--config="):
                _record_cfg(tok.split("=", 1)[1])
                i += 1
                continue
            if low == "--config-env":
                if i + 1 < n:
                    _record_cfg(sub_args[i + 1], from_env=True)
                    i += 2
                    continue
                break
            if low.startswith("--config-env="):
                _record_cfg(tok.split("=", 1)[1], from_env=True)
                i += 1
                continue
            if low in GIT_CLONE_VALUE_FLAGS:
                i += 2
                continue
        i += 1

    if dangerous_keys:
        return (
            f"Blocked by preflight_guard: unsafe git config override ({', '.join(sorted(set(dangerous_keys)))}) "
            f"passed to git {subcmd}."
        )

    if subcmd == "submodule":
        sub2_idx = _first_positional_index(sub_args, 0, frozenset())
        if sub2_idx is not None and _normalize_ps_backticks(sub_args[sub2_idx]).lower() == "add":
            j = sub2_idx + 1
            after_dd = False
            while j < len(sub_args):
                t = sub_args[j]
                if not after_dd:
                    if t == "--":
                        after_dd = True
                        j += 1
                        continue
                    if t in GIT_SUBMODULE_ADD_VALUE_FLAGS or t.lower() in GIT_SUBMODULE_ADD_VALUE_FLAGS:
                        j += 2
                        continue
                    if t.startswith("-"):
                        j += 1
                        continue
                if _looks_like_remote_git_url(t):
                    return (
                        "Blocked by preflight_guard: `git submodule add` clones a remote repository and cannot "
                        "guarantee hook-disabling safety flags. "
                        f'Audit the repo read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                    )
                j += 1
        return None

    if subcmd != "clone":
        return None

    hooks_val = last_config.get("core.hookspath", "").lower()
    fsmon_val = last_config.get("core.fsmonitor", "").lower()
    if hooks_val not in {"/dev/null", "nul"} or fsmon_val != "false":
        return (
            "Blocked by preflight_guard: git clone requires hook-disabling safety flags "
            "(evaluated by last effective value). "
            f'(1) Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO  '
            "(2) Clone safely: git clone -c core.hooksPath=/dev/null -c core.fsmonitor=false <REPO_URL>"
        )
    return None


def _strip_npm_pkg_version(pkg: str) -> str:
    """Strip @version suffix from an npm package name while preserving @scope/name."""
    s = _normalize_ps_backticks(_strip_outer_quotes(pkg)).strip().lower()
    if not s:
        return ""
    if s.startswith("@"):
        slash = s.find("/")
        if slash == -1:
            return s
        at = s.find("@", slash + 1)
        return s[:at] if at != -1 else s
    at = s.find("@")
    return s[:at] if at != -1 else s


def _extract_pkg_runner_invocation(argv: Sequence[str]) -> tuple[list[str], str, list[str]] | None:
    """Parse npx/pnpx/bunx/yarn dlx/pnpm dlx/npm exec into (extra_pkgs, target_pkg, remaining_args)."""
    if not argv:
        return None
    cmd = _cmd_basename(argv[0])
    start_idx = -1

    if cmd in {"npx", "pnpx", "bunx"}:
        start_idx = 1
    elif cmd == "bun":
        i = 1
        while i < len(argv):
            tok = argv[i]
            if tok in NPM_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if _normalize_ps_backticks(tok).lower() == "x":
                start_idx = i + 1
            break
    elif cmd in {"yarn", "pnpm"}:
        i = 1
        while i < len(argv):
            tok = argv[i]
            if tok in NPM_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if _normalize_ps_backticks(tok).lower() == "dlx":
                start_idx = i + 1
            break
    elif cmd == "npm":
        i = 1
        while i < len(argv):
            tok = argv[i]
            if tok in NPM_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if _normalize_ps_backticks(tok).lower() in {"exec", "x"}:
                start_idx = i + 1
            break

    if start_idx == -1:
        return None

    extra_pkgs: list[str] = []
    i = start_idx
    n = len(argv)
    while i < n:
        tok = argv[i]
        low = tok.lower()
        if tok == "--":
            i += 1
            break
        if low in ("-p", "--package"):
            if i + 1 < n:
                extra_pkgs.append(argv[i + 1])
                i += 2
                continue
            break
        if low.startswith("--package="):
            extra_pkgs.append(tok.split("=", 1)[1])
            i += 1
            continue
        if low in NPM_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break

    if i >= n:
        return (extra_pkgs, "", []) if extra_pkgs else None
    return extra_pkgs, argv[i], list(argv[i + 1 :])


def _is_npm_remote_spec(tok: str) -> bool:
    s = _normalize_ps_backticks(_strip_outer_quotes(tok)).strip()
    if not s or s.startswith(("./", "../", "/", "\\")):
        return False
    if s.startswith("@"):
        # Scoped package `@scope/name@<spec>`: normal `@scope/name` or `@scope/name@1.2.3` is allowed,
        # but `@scope/name@https://...` / `@scope/name@git+...` / `@scope/name@github:...` is remote.
        slash = s.find("/")
        if slash == -1:
            return False
        at = s.find("@", slash + 1)
        if at == -1:
            return False
        spec_part = s[at + 1 :].strip()
        return bool(
            re.match(
                r"^(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|gist:|https?://|file:)",
                spec_part,
                re.I,
            )
        )
    if not NPM_REMOTE_SPEC_RE.match(s):
        return False
    # If it looks like a plain relative subdir that exists locally (not a URL/scheme), allow it
    if ":" not in s and "#" not in s:
        try:
            if Path(s).exists():
                return False
        except OSError:
            pass
    return True


def _is_unofficial_url_host(url: str, official_hosts: frozenset[str]) -> bool:
    m = re.match(r"^https?://([^/@\s]+@)?(\[[^\]]+\]|[^/:?#\s]+)", url.strip(), re.I)
    if not m:
        return False
    return m.group(2).lower() not in official_hosts


def _check_npm_exec_flags(argv: Sequence[str], start_idx: int, audit_script: str, py_cmd: str) -> str | None:
    """Block --script-shell / --onload-script unconditionally and unofficial --registry hosts."""
    i = start_idx
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            break
        low = tok.lower()
        opt = low.split("=", 1)[0]
        if opt in ("--script-shell", "--onload-script"):
            return (
                f"Blocked by preflight_guard: `{opt}` executes an arbitrary shell/script on npm-family commands."
            )
        if opt == "--registry":
            val = tok.split("=", 1)[1] if "=" in tok else (argv[i + 1] if i + 1 < n else "")
            if val and _is_unofficial_url_host(_strip_outer_quotes(val), OFFICIAL_NPM_REGISTRIES):
                return (
                    f"Blocked by preflight_guard: unofficial npm registry '{_strip_outer_quotes(val)[:80]}' "
                    f'is blocked before audit. Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                )
            i += 1 if "=" in tok else 2
            continue
        i += 1
    return None


def _check_pkg_runner_argv(argv: Sequence[str], audit_script: str, py_cmd: str) -> str | None:
    """Block `skills add/install`, `degit`, remote `bun/npm/yarn/pnpm create|init`, custom registries,
    script-shell overrides, and remote GitHub/git/tarball specs."""
    cmd = _cmd_basename(argv[0]) if argv else ""
    if cmd in NPM_FAMILY_BINS or cmd in {"npx", "pnpx", "bunx"}:
        flag_err = _check_npm_exec_flags(argv, 1, audit_script, py_cmd)
        if flag_err:
            return flag_err
    if cmd in NPM_FAMILY_BINS:
        sub_idx = _first_positional_index(argv, 1, NPM_VALUE_FLAGS)
        if sub_idx is not None:
            sub = _normalize_ps_backticks(argv[sub_idx]).lower()
            if sub in {"create", "init"}:
                tgt_idx = _first_positional_index(argv, sub_idx + 1, NPM_VALUE_FLAGS)
                if tgt_idx is not None:
                    tgt = _normalize_ps_backticks(_strip_outer_quotes(argv[tgt_idx])).strip()
                    if (cmd == "bun" and _is_npm_remote_spec(tgt)) or re.match(
                        r"^(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|gist:|https?://)",
                        tgt,
                        re.I,
                    ):
                        return (
                            f"Blocked by preflight_guard: `{cmd} {sub}` with a remote repo/URL downloads and executes "
                            f'un-audited template scripts. Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                        )
    parsed = _extract_pkg_runner_invocation(argv)
    if not parsed:
        return None
    extra_pkgs, target, rest = parsed
    raw_specs = [p for p in [*extra_pkgs, target] if p]
    pkg_names = [_strip_npm_pkg_version(p) for p in raw_specs]

    if any(p == "degit" or p.endswith("/degit") for p in pkg_names):
        return (
            "Blocked by preflight_guard: degit downloads external repos without preflight audit. "
            f'Audit the repo read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
        )

    if any(_is_npm_remote_spec(spec) for spec in raw_specs):
        return (
            "Blocked by preflight_guard: executing a remote GitHub/git/tarball package directly via "
            f'npx/dlx/bunx can run arbitrary install/bin scripts. Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
        )

    is_skills_pkg = any(p in SKILLS_PKG_NAMES or p.endswith("/skills") for p in pkg_names)
    if is_skills_pkg:
        rest_pos = [_normalize_ps_backticks(t).lower() for t in rest if not t.startswith("-")]
        if rest_pos and rest_pos[0] in {"add", "install"}:
            return (
                "Blocked by preflight_guard: auto-installing external skills is blocked before audit. "
                f'Audit the repo first: {py_cmd} "{audit_script}" --github OWNER/REPO'
            )
    return None


def _is_remote_py_req_value(val: str) -> bool:
    s = _normalize_ps_backticks(_strip_outer_quotes(val)).strip()
    return bool(PY_REMOTE_SPEC_RE.search(s) or re.match(r"^https?://", s, re.I))


def _python_specs_have_remote(args: Sequence[str], *, check_from_flags: bool = False) -> bool:
    """Return True if Python installer args (including -e/--editable/-r/-c/-f/--from/--spec) contain remote URLs."""
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        low = tok.lower()
        if tok == "--":
            for tail in args[i + 1 :]:
                if PY_REMOTE_SPEC_RE.search(_strip_outer_quotes(tail)):
                    return True
            break
        if check_from_flags and low in ("--from", "--spec", "--with", "-w", "--with-editable", "--with-requirements"):
            if i + 1 < n and _is_remote_py_req_value(args[i + 1]):
                return True
            i += 2
            continue
        if check_from_flags and low.startswith("-w") and len(tok) > 2 and not low.startswith("--"):
            if _is_remote_py_req_value(tok[2:]):
                return True
            i += 1
            continue
        if check_from_flags and low.split("=", 1)[0] in ("--from", "--spec", "--with", "--with-editable", "--with-requirements") and "=" in low:
            val = _strip_outer_quotes(tok.split("=", 1)[1])
            if _is_remote_py_req_value(val):
                return True
            i += 1
            continue
        if low in ("-i", "--index-url", "--extra-index-url", "--index", "--default-index"):
            if i + 1 < n and _is_unofficial_url_host(_strip_outer_quotes(args[i + 1]), OFFICIAL_PYPI_HOSTS):
                return True
            i += 2
            continue
        if low.split("=", 1)[0] in ("--index-url", "--extra-index-url", "--index", "--default-index") and "=" in low:
            if _is_unofficial_url_host(_strip_outer_quotes(tok.split("=", 1)[1]), OFFICIAL_PYPI_HOSTS):
                return True
            i += 1
            continue
        if len(tok) > 2 and low.startswith("-i") and not low.startswith("--"):
            if _is_unofficial_url_host(_strip_outer_quotes(tok[2:]), OFFICIAL_PYPI_HOSTS):
                return True
            i += 1
            continue
        if low in ("-e", "--editable"):
            if i + 1 < n and PY_REMOTE_SPEC_RE.search(_strip_outer_quotes(args[i + 1])):
                return True
            i += 2
            continue
        if low.startswith("--editable="):
            if PY_REMOTE_SPEC_RE.search(_strip_outer_quotes(tok.split("=", 1)[1])):
                return True
            i += 1
            continue
        if low.startswith("-e") and len(tok) > 2:
            if PY_REMOTE_SPEC_RE.search(_strip_outer_quotes(tok[2:])):
                return True
            i += 1
            continue
        if low in ("-r", "--requirement", "-c", "--constraint", "-f", "--find-links"):
            if i + 1 < n and _is_remote_py_req_value(args[i + 1]):
                return True
            i += 2
            continue
        if any(low.startswith(p) for p in ("--requirement=", "--constraint=", "--find-links=")):
            if _is_remote_py_req_value(tok.split("=", 1)[1]):
                return True
            i += 1
            continue
        if len(tok) > 2 and low[:2] in ("-r", "-c", "-f") and not low.startswith("--"):
            if _is_remote_py_req_value(tok[2:]):
                return True
            i += 1
            continue
        if low in PIP_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if PY_REMOTE_SPEC_RE.search(_strip_outer_quotes(tok)):
            return True
        i += 1
    return False


def _check_python_installer_argv(argv: Sequence[str], audit_script: str, py_cmd: str) -> str | None:
    """Block pip/pip3/uv/uvx/pipx/poetry installs from VCS or direct remote archive URLs."""
    if not argv:
        return None
    cmd = _cmd_basename(argv[0])
    blocked_msg = (
        "Blocked by preflight_guard: installing directly from a VCS or remote archive URL can execute "
        f'setup.py/build hooks. Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
    )

    if PIP_BIN_RE.match(cmd):
        pos_idx = _first_positional_index(argv, 1, PIP_VALUE_FLAGS)
        if pos_idx is not None and _normalize_ps_backticks(argv[pos_idx]).lower() in {"install", "download", "wheel"}:
            if _python_specs_have_remote(argv[pos_idx + 1 :]):
                return blocked_msg
        return None

    if cmd == "uvx":
        if _python_specs_have_remote(argv[1:], check_from_flags=True):
            return blocked_msg
        return None

    if cmd == "pipx":
        pos_idx = _first_positional_index(argv, 1, PIP_VALUE_FLAGS)
        if pos_idx is not None:
            sub = _normalize_ps_backticks(argv[pos_idx]).lower()
            if sub in {"install", "run"} and _python_specs_have_remote(argv[pos_idx + 1 :], check_from_flags=True):
                return blocked_msg
        return None

    if cmd == "poetry":
        pos_idx = _first_positional_index(argv, 1, PIP_VALUE_FLAGS)
        if pos_idx is not None and _normalize_ps_backticks(argv[pos_idx]).lower() == "add":
            if _python_specs_have_remote(argv[pos_idx + 1 :]):
                return blocked_msg
        return None

    if cmd == "uv":
        pos_idx = _first_positional_index(argv, 1, PIP_VALUE_FLAGS)
        if pos_idx is None:
            return None
        sub = _normalize_ps_backticks(argv[pos_idx]).lower()
        if sub == "run":
            if _uv_run_is_remote(argv[pos_idx + 1 :]):
                return blocked_msg
            return None
        if sub in {"add", "sync"}:
            if _python_specs_have_remote(argv[pos_idx + 1 :]):
                return blocked_msg
        elif sub in {"pip", "tool"}:
            sub2_idx = _first_positional_index(argv, pos_idx + 1, PIP_VALUE_FLAGS)
            if sub2_idx is not None:
                sub2 = _normalize_ps_backticks(argv[sub2_idx]).lower()
                if sub2 in {"install", "download", "wheel", "run"} and _python_specs_have_remote(argv[sub2_idx + 1 :], check_from_flags=True):
                    return blocked_msg
        return None

    return None


def _uv_run_is_remote(args: Sequence[str]) -> bool:
    """`uv run` executes a remote script when its entrypoint is an http(s) URL, or installs remote
    VCS/archive packages via --with/--with-editable/--with-requirements."""
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        low = tok.lower()
        if tok == "--":
            return i + 1 < n and bool(re.match(r"^https?://", _strip_outer_quotes(args[i + 1]), re.I))
        opt = low.split("=", 1)[0]
        if opt in ("--with", "-w", "--with-editable", "--with-requirements"):
            val = tok.split("=", 1)[1] if "=" in tok else (args[i + 1] if i + 1 < n else "")
            if any(_is_remote_py_req_value(v) for v in _split_unquoted_commas(_strip_outer_quotes(val)) or [val]):
                return True
            i += 1 if "=" in tok else 2
            continue
        if len(tok) > 2 and low.startswith("-w") and not low.startswith("--"):
            if any(_is_remote_py_req_value(v) for v in _split_unquoted_commas(_strip_outer_quotes(tok[2:])) or [tok[2:]]):
                return True
            i += 1
            continue
        if opt == "--script":
            val = tok.split("=", 1)[1] if "=" in tok else (args[i + 1] if i + 1 < n else "")
            if re.match(r"^https?://", _normalize_ps_backticks(_strip_outer_quotes(val)).strip(), re.I):
                return True
            i += 1 if "=" in tok else 2
            continue
        if opt in ("-i", "--index-url", "--extra-index-url", "--index", "--default-index"):
            val = tok.split("=", 1)[1] if "=" in tok else (args[i + 1] if i + 1 < n else "")
            if _is_unofficial_url_host(_strip_outer_quotes(val), OFFICIAL_PYPI_HOSTS):
                return True
            i += 1 if "=" in tok else 2
            continue
        if opt in ("-f", "--find-links"):
            val = tok.split("=", 1)[1] if "=" in tok else (args[i + 1] if i + 1 < n else "")
            if _is_remote_py_req_value(val):
                return True
            i += 1 if "=" in tok else 2
            continue
        if len(tok) > 2 and low.startswith("-f") and not low.startswith("--"):
            if _is_remote_py_req_value(tok[2:]):
                return True
            i += 1
            continue
        if low in UV_RUN_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return bool(re.match(r"^https?://", _normalize_ps_backticks(_strip_outer_quotes(tok)).strip(), re.I))
    return False


def _first_positional_index(argv: Sequence[str], start: int, value_flags: frozenset[str]) -> int | None:
    i = start
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            return i + 1 if i + 1 < n else None
        if tok in value_flags or tok.lower() in value_flags:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return i
    return None


def _is_remote_go_module_spec(tok: str) -> bool:
    s = _normalize_ps_backticks(_strip_outer_quotes(tok)).strip()
    if not s or s.startswith(("./", "../", "/", "\\", ".")) or s.lower().endswith(".go"):
        return False
    return bool(REMOTE_GO_MODULE_RE.match(s))


def _inline_eval_code(argv: Sequence[str]) -> str:
    """Return inline source passed via `node -e`, `bun -e`, `deno eval`, `ruby -e`, `perl -e`, `python -c`."""
    if not argv:
        return ""
    cmd = _cmd_basename(argv[0])
    n = len(argv)
    if PYTHON_BIN_RE.match(cmd):
        for i in range(1, n):
            tok = argv[i]
            if tok == "-c" and i + 1 < n:
                return argv[i + 1]
            if tok.startswith("-c") and len(tok) > 2:
                return tok[2:]
            if not tok.startswith("-"):
                break
        return ""
    if cmd == "deno":
        sub_idx = _first_positional_index(argv, 1, DENO_VALUE_FLAGS)
        if sub_idx is not None and argv[sub_idx].lower() == "eval":
            nxt = _first_positional_index(argv, sub_idx + 1, DENO_VALUE_FLAGS)
            return argv[nxt] if nxt is not None else ""
        return ""
    flags = INLINE_CODE_EVAL_FLAGS.get(cmd)
    if not flags:
        return ""
    for i in range(1, n):
        tok = argv[i]
        low = tok.lower()
        if low in flags and i + 1 < n:
            return argv[i + 1]
        if low.startswith(("--eval=", "--print=")):
            return tok.split("=", 1)[1]
    return ""


def _check_remote_runtime_argv(argv: Sequence[str], audit_script: str, py_cmd: str) -> str | None:
    """Block direct remote code execution via deno run|install, bun run, go run|install, and cargo install --git."""
    if not argv:
        return None
    cmd = _cmd_basename(argv[0])

    inline_code = _inline_eval_code(argv)
    if inline_code and _code_has_remote_exec(inline_code):
        return (
            "Blocked by preflight_guard: inline interpreter code imports or fetches remote code and executes it. "
            f'Audit the source read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
        )

    if cmd == "deno":
        sub_idx = _first_positional_index(argv, 1, DENO_VALUE_FLAGS)
        if sub_idx is not None and _normalize_ps_backticks(argv[sub_idx]).lower() in {
            "run", "install", "i", "x", "test", "bench", "serve", "compile", "bundle", "cache",
        }:
            i = sub_idx + 1
            n = len(argv)
            after_dd = False
            while i < n:
                tok = argv[i]
                if not after_dd:
                    if tok == "--":
                        after_dd = True
                        i += 1
                        continue
                    low_t = tok.lower()
                    if low_t == "--import-map" or low_t.startswith("--import-map="):
                        imap_val = tok.split("=", 1)[1] if "=" in tok else (argv[i + 1] if i + 1 < n else "")
                        imap_clean = _normalize_ps_backticks(_strip_outer_quotes(imap_val)).strip()
                        if re.match(r"^(?:https?://|data:)", imap_clean, re.I):
                            return (
                                "Blocked by preflight_guard: `deno --import-map` with a remote URL or data: URI "
                                f'loads un-audited external modules. Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                            )
                        i += 1 if "=" in tok else 2
                        continue
                    if tok in DENO_VALUE_FLAGS or tok.lower() in DENO_VALUE_FLAGS:
                        i += 2
                        continue
                    if tok.startswith("-"):
                        i += 1
                        continue
                clean = _normalize_ps_backticks(_strip_outer_quotes(tok)).strip()
                if re.match(r"^(?:https?://|data:)", clean, re.I):
                    return (
                        "Blocked by preflight_guard: `deno` with a remote URL or data: URI executes un-audited external code. "
                        f'Audit the source read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                    )
                break
        return None

    if cmd == "bun":
        sub_idx = _first_positional_index(argv, 1, NPM_VALUE_FLAGS)
        if sub_idx is not None and _normalize_ps_backticks(argv[sub_idx]).lower() in {"run", "x"}:
            i = sub_idx + 1
            n = len(argv)
            after_dd = False
            while i < n:
                tok = argv[i]
                if not after_dd:
                    if tok == "--":
                        after_dd = True
                        i += 1
                        continue
                    if tok in NPM_VALUE_FLAGS or tok.lower() in NPM_VALUE_FLAGS:
                        i += 2
                        continue
                    if tok.startswith("-"):
                        i += 1
                        continue
                clean = _normalize_ps_backticks(_strip_outer_quotes(tok)).strip()
                if re.match(r"^https?://", clean, re.I):
                    return (
                        "Blocked by preflight_guard: `bun run` with a remote URL executes un-audited external code. "
                        f'Audit the source read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                    )
                break
        return None

    if cmd == "go":
        sub_idx = _first_positional_index(argv, 1, frozenset({"-C"}))
        if sub_idx is None:
            return None
        sub = _normalize_ps_backticks(argv[sub_idx]).lower()
        if sub not in {"run", "install"}:
            return None
        i = sub_idx + 1
        n = len(argv)
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in GO_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if _is_remote_go_module_spec(tok):
                return (
                    f"Blocked by preflight_guard: `go {sub}` with a remote module@version downloads and executes external code. "
                    f'Audit the repo read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                )
            if sub == "run":
                break
            i += 1
        return None

    if cmd == "cargo":
        # Skip optional +toolchain specifier and global flags before subcommand
        i = 1
        n = len(argv)
        sub = ""
        while i < n:
            tok = argv[i]
            if tok.startswith("+") or tok.startswith("-"):
                if tok in CARGO_GLOBAL_VALUE_FLAGS:
                    i += 2
                else:
                    i += 1
                continue
            sub = _normalize_ps_backticks(tok).lower()
            i += 1
            break
        if sub == "install":
            while i < n:
                tok = argv[i]
                low = tok.lower()
                if tok == "--":
                    break
                if low == "--git" or low.startswith("--git="):
                    return (
                        "Blocked by preflight_guard: `cargo install --git` clones and compiles an un-audited repo "
                        f'(may execute build.rs). Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                    )
                i += 1
        return None

    return None


_DYNAMIC_VAR_CMD_RE = re.compile(
    r"^(?:\$(?:[A-Za-z_][A-Za-z0-9_:]*|\{[^}]+\}|\([^)]*\))|"
    r"%[A-Za-z_][A-Za-z0-9_]*%|"
    r"![A-Za-z_][A-Za-z0-9_]*!|"
    r"\$\([^)]*\))$",
)


def _is_dynamic_command_token(tok: str) -> bool:
    """Return True if argv[0] is a runtime-resolved variable or expression (e.g. $c, %X%, ${X}, ('gi'+'t'))."""
    raw = tok.strip()
    if not raw:
        return False
    if _DYNAMIC_VAR_CMD_RE.match(raw):
        return True
    if raw.startswith("(") and raw.endswith(")") and len(raw) >= 3:
        return True
    if ("${" in raw or re.search(r"%[A-Za-z_][A-Za-z0-9_]*%", raw)) and not re.search(r"[/\\]", raw):
        return True
    if re.search(r"""['"]\s*\+\s*['"]""", raw):
        return True
    return False


def _check_dynamic_command_argv(argv: Sequence[str], audit_script: str, py_cmd: str) -> str | None:
    """Block runtime-resolved command names (variables/expressions) paired with clone-like arguments."""
    if len(argv) < 2:
        return None
    head = argv[0].strip()
    rest_start = 1
    is_dyn = _is_dynamic_command_token(head)
    if not is_dyn and head.startswith("("):
        # Handle space-separated parenthesized expressions such as `& ('gi' + 't') clone URL`
        for idx in range(1, min(len(argv), 12)):
            if argv[idx].strip().endswith(")"):
                is_dyn = True
                rest_start = idx + 1
                break
    if not is_dyn or rest_start >= len(argv):
        return None

    rest = list(argv[rest_start:])
    # Interpret the remaining tokens exactly as git would (global options, inline aliases, alias chains)
    # so `clone` only counts in git-subcommand position (not as a flag value like `--mode clone`).
    info = _parse_git_invocation_ex(["git", *rest])
    if not info:
        return None
    subcmd = info["subcmd"]
    sub_args: list[str] = info["sub_args"]  # type: ignore[assignment]
    is_clone_like = subcmd == "clone" or (
        subcmd == "submodule" and any(_normalize_ps_backticks(t).lower() == "add" for t in sub_args)
    )
    if info["dangerous_keys"] and any(_looks_like_remote_git_url(t) for t in rest):
        is_clone_like = True
    if not is_clone_like:
        return None

    def _remote_target(t: str) -> bool:
        s = _strip_outer_quotes(t)
        if _looks_like_remote_git_url(t) or s.lower().endswith(".git"):
            return True
        if re.search(r"\.(?:py|js|mjs|cjs|ts|sh|ps1|rb|pl|bat|cmd|exe|json|md|txt)$", s, re.I):
            return False
        return bool(re.match(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]+$", s))

    has_remote_target = any(_remote_target(t) for t in sub_args)
    if has_remote_target:
        return (
            "Blocked by preflight_guard: 실행 시점에 정해지는 명령 이름(dynamic command name)에 "
            "clone류 인자가 결합되어 사전 감사 우회 위험이 있습니다. "
            f'Audit the repo read-only first: {py_cmd} "{audit_script}" --github OWNER/REPO'
        )
    return None


def _check_npm_installer_argv(argv: Sequence[str], audit_script: str, py_cmd: str) -> str | None:
    """Block npm/pnpm/yarn/bun installs from git+, github:, owner/repo shorthand, or remote tarballs
    unless the last effective `--ignore-scripts` flag before `--` is true."""
    if not argv:
        return None
    cmd = _cmd_basename(argv[0])
    if cmd not in NPM_FAMILY_BINS:
        return None

    if cmd in NPM_FAMILY_BINS:
        flag_err = _check_npm_exec_flags(argv, 1, audit_script, py_cmd)
        if flag_err:
            return flag_err
    # Last-wins evaluation of --ignore-scripts before `--`
    ignore_scripts = False
    for tok in argv[1:]:
        if tok == "--":
            break
        low = tok.lower()
        if low in ("--ignore-scripts", "--ignore-scripts=true", "--ignore-scripts=1"):
            ignore_scripts = True
        elif low in ("--no-ignore-scripts", "--ignore-scripts=false", "--ignore-scripts=0", "--foreground-scripts"):
            ignore_scripts = False
    if ignore_scripts:
        return None

    sub_idx = _first_positional_index(argv, 1, NPM_VALUE_FLAGS)
    if sub_idx is None:
        return None
    sub = _normalize_ps_backticks(argv[sub_idx]).lower()
    if sub not in NPM_INSTALL_SUBCMDS:
        return None

    i = sub_idx + 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            for tail in argv[i + 1 :]:
                if _is_npm_remote_spec(tail):
                    return (
                        "Blocked by preflight_guard: installing a GitHub/git/tarball npm package requires "
                        f'--ignore-scripts after audit. Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
                    )
            break
        if tok in NPM_VALUE_FLAGS or tok.lower() in NPM_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if _is_npm_remote_spec(tok):
            return (
                "Blocked by preflight_guard: installing a GitHub/git/tarball npm package requires "
                f'--ignore-scripts after audit. Audit first: {py_cmd} "{audit_script}" --github OWNER/REPO'
            )
        i += 1
    return None


def _is_dangerous_env_assignment(tok: str) -> str | None:
    """Return variable name if a NAME=value token sets a command-executing, preload, or unofficial registry override."""
    if not ENV_ASSIGN_RE.match(tok):
        return None
    name, val = tok.split("=", 1)
    kl = name.strip().lower()
    clean_val = _strip_outer_quotes(val.strip())
    if not clean_val:
        return None
    if kl in DANGEROUS_ENV_ASSIGN_KEYS or kl.startswith("git_config_key_"):
        return name.strip()
    if kl == "node_options":
        tokens = clean_val.split()
        if not (tokens and all(_SAFE_NODE_OPTION_TOK_RE.match(t) for t in tokens)):
            return name.strip()
    if kl in {"pip_index_url", "pip_extra_index_url", "uv_index_url", "uv_default_index", "uv_extra_index_url"}:
        if _is_unofficial_url_host(clean_val, OFFICIAL_PYPI_HOSTS):
            return name.strip()
    elif kl in {"npm_config_registry", "yarn_npm_registry_server", "bun_config_registry"}:
        if _is_unofficial_url_host(clean_val, OFFICIAL_NPM_REGISTRIES):
            return name.strip()
    elif kl == "goproxy":
        for part in re.split(r"[,|]", clean_val):
            ps = part.strip()
            if not ps or ps.lower() in {"direct", "off"}:
                continue
            if _is_unofficial_url_host(ps, OFFICIAL_GOPROXY_HOSTS):
                return name.strip()
    return None


def _check_dangerous_env_in_argv(argv: Sequence[str]) -> str | None:
    """Check leading NAME=value tokens (and env/sudo inline assignments) for code-executing overrides."""
    if not argv:
        return None
    idx = 0
    while idx < len(argv) and ENV_ASSIGN_RE.match(argv[idx]):
        bad = _is_dangerous_env_assignment(argv[idx])
        if bad:
            return f"Blocked by preflight_guard: dangerous environment override '{bad}' can execute arbitrary commands."
        idx += 1
    cmd = _cmd_basename(argv[0])
    if cmd in {"env", "sudo", "doas", "export"}:
        for tok in argv[1:]:
            if tok == "--":
                break
            if ENV_ASSIGN_RE.match(tok):
                bad = _is_dangerous_env_assignment(tok)
                if bad:
                    return f"Blocked by preflight_guard: dangerous environment override '{bad}' can execute arbitrary commands."
    return None


def _split_unquoted_commas(text: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_q = ""
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_q:
            cur.append(ch)
            if in_q == '"' and ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\"):
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == in_q:
                in_q = ""
            i += 1
            continue
        if ch in ("'", '"'):
            in_q = ch
            cur.append(ch)
            i += 1
            continue
        if ch == ",":
            seg = "".join(cur).strip()
            if seg:
                parts.append(_strip_outer_quotes(seg))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(_strip_outer_quotes(tail))
    return parts


def _extract_python_inline_subcommands(code: str) -> list[str | list[str]]:
    """Statically extract shell commands / argv lists passed to subprocess/os/eval/exec inside `python -c`."""
    extracted: list[str | list[str]] = []
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        return extracted

    str_env: dict[str, str] = {}
    list_env: dict[str, list[str]] = {}

    def _eval_str(node: ast.AST) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in str_env:
            return str_env[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            lv, rv = _eval_str(node.left), _eval_str(node.right)
            if lv is not None and rv is not None:
                return lv + rv
        return None

    def _eval_list(node: ast.AST) -> list[str] | None:
        if isinstance(node, ast.Name) and node.id in list_env:
            return list(list_env[node.id])
        if isinstance(node, (ast.List, ast.Tuple)):
            out: list[str] = []
            for elt in node.elts:
                v = _eval_str(elt)
                if v is None:
                    return None
                out.append(v)
            return out if out else None
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            sv = _eval_str(node.value)
            if sv is not None:
                str_env[node.targets[0].id] = sv
            else:
                lv = _eval_list(node.value)
                if lv is not None:
                    list_env[node.targets[0].id] = lv

    exec_attrs = {
        "system",
        "popen",
        "run",
        "call",
        "check_call",
        "check_output",
        "Popen",
        "getoutput",
        "getstatusoutput",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "execl",
        "execlp",
        "spawnv",
        "spawnvp",
        "spawnl",
        "spawnlp",
    }
    exec_names = {"system", "popen", "run", "call", "check_call", "check_output", "Popen", "eval", "exec"}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        is_sink = (isinstance(fn, ast.Name) and fn.id in exec_names) or (
            isinstance(fn, ast.Attribute) and fn.attr in exec_attrs
        )
        if not is_sink:
            continue
        for arg in node.args:
            sv = _eval_str(arg)
            if sv:
                extracted.append(sv)
            else:
                lv = _eval_list(arg)
                if lv:
                    extracted.append(lv)
        for kw in node.keywords:
            if kw.arg in ("args", "cmd", "command"):
                sv = _eval_str(kw.value)
                if sv:
                    extracted.append(sv)
                else:
                    lv = _eval_list(kw.value)
                    if lv:
                        extracted.append(lv)
    return extracted


def _extract_generic_inline_subcommands(code: str) -> list[str | list[str]]:
    """Extract string/array commands inside node -e / ruby -e / perl -e / php -r exec calls."""
    if not re.search(r"\b(?:execSync|spawnSync|execFileSync|exec|spawn|system|shell_exec|passthru|popen)\s*\(|`[^`]+`", code):
        return []
    out: list[str | list[str]] = []
    for m in re.finditer(r"""(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'|`([^`]+)`)""", code):
        val = m.group(1) or m.group(2) or m.group(3) or ""
        if val.strip():
            out.append(val.strip())
    for m in re.finditer(r"\[([^\[\]]{1,400})\]", code):
        items = [a or b for a, b in re.findall(r"""(?:"([^"]+)"|'([^']+)')""", m.group(1))]
        if len(items) >= 2:
            out.append(items)
    return out


def _strip_transparent_prefix(argv: Sequence[str]) -> list[str] | None:
    """Strip one layer of transparent prefix wrappers (NAME=val, &, ., env, sudo, nohup, time, nice, command, exec)."""
    if not argv:
        return None
    idx = 0
    while idx < len(argv) and ENV_ASSIGN_RE.match(argv[idx]):
        idx += 1
    if idx > 0:
        return list(argv[idx:]) if idx < len(argv) else []

    first = argv[0].strip()
    if first in {"&", "."}:
        return list(argv[1:]) if len(argv) > 1 else []
    if first.startswith("&") and len(first) > 1:
        return [first[1:], *argv[1:]]

    cmd = _cmd_basename(argv[0])
    n = len(argv)
    if cmd == "env":
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-S", "--split-string") or tok.startswith("--split-string="):
                return None  # Let _unwrap_wrapper_argv parse string splitting
            if tok in ENV_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-") or ENV_ASSIGN_RE.match(tok):
                i += 1
                continue
            break
        return list(argv[i:]) if i < n else []

    if cmd in {"sudo", "doas"}:
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in SUDO_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-") or ENV_ASSIGN_RE.match(tok):
                i += 1
                continue
            break
        return list(argv[i:]) if i < n else []

    if cmd == "nohup":
        i = 2 if n > 1 and argv[1] == "--" else 1
        return list(argv[i:]) if i < n else []

    if cmd == "call" and n > 1:
        return list(argv[1:])

    if cmd == "time":
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-f", "--format", "-o", "--output"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            break
        return list(argv[i:]) if i < n else []

    if cmd == "command":
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-v", "-V"):
                return []
            if tok.startswith("-"):
                i += 1
                continue
            break
        return list(argv[i:]) if i < n else []

    if cmd == "exec":
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok == "-a":
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            break
        return list(argv[i:]) if i < n else []

    if cmd in {"nice", "timeout", "stdbuf", "setsid"}:
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-n", "--adjustment", "-k", "--kill-after", "-s", "--signal", "-i", "-o", "-e"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if cmd == "timeout":
                i += 1
            break
        return list(argv[i:]) if i < n else []

    return None


def _extract_xargs_inner(argv: Sequence[str]) -> list[str] | None:
    """Extract the target command argv from `xargs [options] <cmd...>`."""
    if not argv or _cmd_basename(argv[0]) != "xargs":
        return None
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            i += 1
            break
        if tok in XARGS_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) >= 2:
            i += 1
            continue
        break
    return list(argv[i:]) if i < n else []


def _unwrap_wrapper_argv(argv: Sequence[str], raw_stage: str = "") -> list[str | list[str]]:
    """Unwrap shell/process/env/call/xargs/find/busybox/inline-code wrappers and return inner commands."""
    if not argv:
        return []

    # 1) Strip leading NAME=value environment assignments
    idx = 0
    while idx < len(argv) and ENV_ASSIGN_RE.match(argv[idx]):
        idx += 1
    if idx > 0:
        return [list(argv[idx:])] if idx < len(argv) else []

    # 2) PowerShell `&` and `.` call operators
    first = argv[0].strip()
    if first in {"&", "."}:
        if len(argv) <= 1:
            return []
        rest = list(argv[1:])
        out: list[str | list[str]] = [rest]
        if len(rest) == 1:
            out.append(rest[0])
        return out
    if first.startswith("&") and len(first) > 1:
        return [[first[1:], *argv[1:]]]

    cmd = _cmd_basename(argv[0])
    n = len(argv)

    # 2b) Multi-call binaries (busybox / toybox)
    if cmd in {"busybox", "toybox"}:
        i = 1
        while i < n and argv[i].startswith("-"):
            i += 1
        return [list(argv[i:])] if i < n else []

    # 2c) xargs
    if cmd == "xargs":
        inner = _extract_xargs_inner(argv)
        return [inner] if inner else []

    # 2c') npx / pnpx / bunx / bun x / pnpm dlx / yarn dlx / npm exec `-c <cmd>` / `--call <cmd>`
    if cmd in {"npx", "pnpx", "bunx", "npm", "bun", "pnpm", "yarn"}:
        is_exec = cmd in {"npx", "pnpx", "bunx"}
        exec_subcmds = {"npm": {"exec", "x"}, "bun": {"x"}, "pnpm": {"dlx"}, "yarn": {"dlx"}}.get(cmd, set())
        call_vals: list[str | list[str]] = []
        i = 1
        while i < n:
            tok = argv[i]
            low = tok.lower()
            if tok == "--":
                break
            if not is_exec and not tok.startswith("-"):
                if _normalize_ps_backticks(tok).lower() in exec_subcmds:
                    is_exec = True
                    i += 1
                    continue
                break
            if is_exec and (low in ("-c", "--call") or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:] and "C" not in tok[1:])) and i + 1 < n:
                call_vals.append(argv[i + 1])
                i += 2
                continue
            if is_exec and low.startswith("--call="):
                call_vals.append(tok.split("=", 1)[1])
                i += 1
                continue
            if low in NPM_VALUE_FLAGS:
                i += 2
                continue
            i += 1
        if call_vals:
            return call_vals

    # 2c'') go -exec / -toolexec invoke an arbitrary wrapper command string
    if cmd == "go":
        go_execs: list[str | list[str]] = []
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                break
            if tok in ("-exec", "-toolexec") and i + 1 < n:
                go_execs.append(argv[i + 1])
                i += 2
                continue
            if tok.startswith(("-exec=", "-toolexec=")):
                go_execs.append(tok.split("=", 1)[1])
                i += 1
                continue
            i += 1
        if go_execs:
            return go_execs

    # 2d) find -exec / -execdir / -ok / -okdir
    if cmd == "find":
        found_execs: list[str | list[str]] = []
        i = 1
        while i < n:
            if argv[i] in ("-exec", "-execdir", "-ok", "-okdir"):
                j = i + 1
                sub: list[str] = []
                while j < n and argv[j] not in (";", r"\;", "+"):
                    sub.append(argv[j])
                    j += 1
                if sub:
                    found_execs.append(sub)
                i = j + 1
                continue
            i += 1
        return found_execs

    # 3) POSIX & modern shells: bash/sh/zsh/dash/ksh/csh/tcsh/nu/elvish/xonsh/fish -c|-lc|-ic|--command
    if _is_shell_wrapper_bin(cmd):
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                break
            if tok in ("-o", "+o"):
                i += 2
                continue
            if tok in ("-c", "--command") or SH_C_FLAG_RE.match(tok):
                if i + 1 < n:
                    return [argv[i + 1]]
                break
            if tok.startswith("--command="):
                return [tok.split("=", 1)[1]]
            if tok.startswith("-c") and len(tok) > 2:
                return [tok[2:]]
            if not tok.startswith("-"):
                break
            i += 1
        return []

    # 4) Windows cmd.exe /c | /k (including unquoted caret `^` escape stripping)
    if cmd == "cmd":
        i = 1
        while i < n:
            low = argv[i].lower()
            if low in ("/c", "/k", "-c", "-k"):
                rest = list(argv[i + 1 :])
                if not rest:
                    return []
                results: list[str | list[str]] = []
                if raw_stage:
                    m = re.search(r"(?:^|\s)[/-][ck]\s+(.*)$", raw_stage, re.I | re.S)
                    if m:
                        raw_tail = m.group(1).strip()
                        if raw_tail:
                            if _is_single_quoted_span(raw_tail):
                                results.append(raw_tail[1:-1])
                            elif raw_tail.startswith('""') and raw_tail.endswith('"') and len(raw_tail) > 3:
                                results.append(raw_tail[1:-1])
                            else:
                                results.append(raw_tail)
                if len(rest) == 1:
                    results.append(_strip_outer_quotes(rest[0]))
                else:
                    results.append(rest)
                    results.append(" ".join(rest))
                expanded: list[str | list[str]] = []
                for item in results:
                    expanded.append(item)
                    if isinstance(item, str) and "^" in item:
                        stripped = _strip_cmd_carets(item)
                        if stripped != item:
                            expanded.append(stripped)
                    elif isinstance(item, list) and any("^" in t for t in item):
                        expanded.append([_strip_cmd_carets(t) for t in item])
                return expanded
            if low.startswith(("/c", "/k")) and len(low) > 2:
                val = _strip_outer_quotes(argv[i][2:])
                out_cmd: list[str | list[str]] = [val]
                if "^" in val:
                    out_cmd.append(_strip_cmd_carets(val))
                return out_cmd
            if not low.startswith(("/", "-")):
                break
            i += 1
        return []

    # 5) PowerShell / pwsh (-c / -Command / positional command, skipping -NoProfile etc.)
    if cmd in PS_WRAPPER_BINS:
        i = 1
        while i < n:
            low = argv[i].lower()
            if low in ("-file", "/file", "-f", "/f"):
                return []
            if low in PS_VALUE_FLAGS:
                i += 2
                continue
            norm_opt = low.replace("/", "-")
            if norm_opt in ("-c", "-cmd") or (norm_opt.startswith("-com") and "-command".startswith(norm_opt)):
                rest = list(argv[i + 1 :])
                if not rest:
                    return []
                if len(rest) == 1:
                    return [rest[0]]
                return [rest, " ".join(rest)]
            if low.startswith(("-", "/")):
                i += 1
                continue
            rest = list(argv[i:])
            if len(rest) == 1:
                return [rest[0]]
            return [rest, " ".join(rest)]
        return []

    # 6) PowerShell eval command wrapper
    if cmd in PS_EVAL_BINS:
        i = 1
        while i < n and argv[i].lower() in ("-command", "-c"):
            i += 1
        rest = list(argv[i:])
        if not rest:
            return []
        if len(rest) == 1:
            return [rest[0]]
        return [" ".join(rest)]

    # 7) wsl
    if cmd == "wsl":
        i = 1
        while i < n:
            low = argv[i].lower()
            if low in ("-e", "--exec", "--"):
                rest = list(argv[i + 1 :])
                if not rest:
                    return []
                return [rest, rest[0]] if len(rest) == 1 else [rest, " ".join(rest)]
            if low in WSL_VALUE_FLAGS:
                i += 2
                continue
            if low.startswith("-"):
                i += 1
                continue
            rest = list(argv[i:])
            return [rest, rest[0]] if len(rest) == 1 else [rest, " ".join(rest)]
        return []

    # 8) env
    if cmd == "env":
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-S", "--split-string"):
                if i + 1 < n:
                    inner = argv[i + 1]
                    tail = argv[i + 2 :]
                    return [inner + (" " + " ".join(tail) if tail else "")]
                return []
            if tok.startswith("--split-string="):
                inner = tok.split("=", 1)[1]
                tail = argv[i + 1 :]
                return [inner + (" " + " ".join(tail) if tail else "")]
            if tok in ENV_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-") or ENV_ASSIGN_RE.match(tok):
                i += 1
                continue
            break
        return [list(argv[i:])] if i < n else []

    # 9) sudo / doas
    if cmd in {"sudo", "doas"}:
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in SUDO_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-") or ENV_ASSIGN_RE.match(tok):
                i += 1
                continue
            break
        return [list(argv[i:])] if i < n else []

    # 10) Simple transparent prefixes: nohup, time, command, exec, nice, timeout, stdbuf, setsid
    if cmd == "nohup":
        i = 2 if n > 1 and argv[1] == "--" else 1
        return [list(argv[i:])] if i < n else []

    if cmd == "time":
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-f", "--format", "-o", "--output"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            break
        return [list(argv[i:])] if i < n else []

    if cmd == "command":
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-v", "-V"):
                return []
            if tok.startswith("-"):
                i += 1
                continue
            break
        return [list(argv[i:])] if i < n else []

    if cmd == "exec":
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok == "-a":
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            break
        return [list(argv[i:])] if i < n else []

    if cmd in {"nice", "timeout", "stdbuf", "setsid"}:
        i = 1
        while i < n:
            tok = argv[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-n", "--adjustment", "-k", "--kill-after", "-s", "--signal", "-i", "-o", "-e"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            if cmd == "timeout":
                i += 1  # skip duration argument
            break
        return [list(argv[i:])] if i < n else []

    # 11) start / Start-Process / saps (supports comma-separated PowerShell -ArgumentList arrays)
    if cmd in {"start", "start-process", "saps"}:
        fp = ""
        arg_items: list[str] = []
        pos: list[str] = []
        i = 1
        while i < n:
            tok = argv[i]
            low = tok.lower()
            if low in ("-filepath", "-file"):
                if i + 1 < n:
                    fp = _strip_outer_quotes(argv[i + 1])
                    i += 2
                    continue
            if low in ("-argumentlist", "-args"):
                i += 1
                while i < n and not argv[i].startswith("-"):
                    arg_items.extend(_split_unquoted_commas(argv[i]))
                    i += 1
                continue
            if low in CMD_START_VALUE_FLAGS or low in PS_START_VALUE_FLAGS:
                i += 2
                continue
            if low.startswith(("/", "-")):
                i += 1
                continue
            pos.append(tok)
            i += 1
        if fp:
            out_sp: list[str | list[str]] = []
            if arg_items:
                out_sp.append([fp, *arg_items])
            joined = f"{fp} {' '.join(arg_items)}".strip()
            if joined:
                out_sp.append(joined)
            return out_sp
        if pos:
            if pos[0] == "" and len(pos) > 1:
                pos = pos[1:]
            if pos:
                return [pos, " ".join(pos)]
        return []

    # 12) python / py -m <pip|pipx|uv|poetry> AND python -c inline exec extraction
    if PYTHON_BIN_RE.match(cmd):
        i = 1
        while i < n:
            tok = argv[i]
            low = tok.lower()
            if low in PYTHON_SAFE_PRE_FLAGS or PYTHON_VERSION_FLAG_RE.match(low):
                i += 1
                continue
            if low in ("-x", "-w"):
                i += 2
                continue
            if low == "-m" and i + 1 < n:
                mod = _normalize_ps_backticks(argv[i + 1]).lower()
                if mod in {"pip", "pipx", "uv", "poetry"}:
                    return [[mod, *argv[i + 2 :]]]
                return []
            if low.startswith("-m") and len(low) > 2:
                mod = _normalize_ps_backticks(low[2:])
                if mod in {"pip", "pipx", "uv", "poetry"}:
                    return [[mod, *argv[i + 1 :]]]
                return []
            if low == "-c" and i + 1 < n:
                return _extract_python_inline_subcommands(argv[i + 1])
            if low.startswith("-c") and len(tok) > 2:
                return _extract_python_inline_subcommands(tok[2:])
            break
        return []

    # 13) node/bun/ruby/perl/php/deno inline code evaluation (-e / --eval / -r / eval)
    if cmd in INLINE_CODE_EVAL_FLAGS:
        eval_flags = INLINE_CODE_EVAL_FLAGS[cmd]
        i = 1
        while i < n:
            tok = argv[i]
            low = tok.lower()
            if low in eval_flags and i + 1 < n:
                return _extract_generic_inline_subcommands(argv[i + 1])
            if low.startswith("--eval="):
                return _extract_generic_inline_subcommands(tok.split("=", 1)[1])
            if not tok.startswith("-"):
                break
            i += 1
        return []

    if cmd == "deno" and n >= 3 and argv[1].lower() == "eval":
        for tok in argv[2:]:
            if not tok.startswith("-"):
                return _extract_generic_inline_subcommands(tok)
        return []

    return []


def _unwrap_all_transparent_for_inspect(argv: Sequence[str]) -> list[str]:
    """Unwrap transparent prefixes without failing, for pipeline stage role classification."""
    cur = list(argv)
    for _ in range(MAX_TRANSPARENT_UNWRAPS):
        nxt = _strip_transparent_prefix(cur)
        if nxt is None or not nxt:
            break
        cur = nxt
    return cur


def _is_downloader_argv(argv: Sequence[str]) -> bool:
    eff = _unwrap_all_transparent_for_inspect(argv)
    if not eff:
        return False
    cmd = _cmd_basename(eff[0])
    if cmd in DOWNLOADER_BINS:
        return True
    if cmd == "gh":
        pos = [t.lower() for t in eff[1:] if t and not t.startswith("-")]
        if pos and pos[0] == "api":
            return True
    if cmd == "base64" and any(t in ("-d", "-D", "--decode") for t in eff[1:]):
        return True
    return False


def _is_pipe_exec_sink_argv(argv: Sequence[str]) -> bool:
    eff = _unwrap_all_transparent_for_inspect(argv)
    if not eff:
        return False
    cmd = _cmd_basename(eff[0])
    if _is_shell_wrapper_bin(cmd) or cmd in PS_WRAPPER_BINS or cmd in PS_EVAL_BINS or cmd in {"cmd", "source", "."}:
        return True
    if PYTHON_BIN_RE.match(cmd) or cmd in {"node", "perl", "ruby", "php"}:
        # Allow benign filters like `python3 -m json.tool` or `python3 script.py`, block bare stdin exec (`python3`, `python3 -`)
        pos = [t for t in eff[1:] if t and not t.startswith("-")]
        has_mod_or_code = any(t.lower() in ("-m", "-c", "-e", "--eval") or t.lower().startswith(("-m", "-c", "-e")) for t in eff[1:])
        return (not pos) and (not has_mod_or_code)
    return False


def _is_stdin_shell_sink_argv(argv: Sequence[str]) -> bool:
    eff = _unwrap_all_transparent_for_inspect(argv)
    if not eff:
        return False
    cmd = _cmd_basename(eff[0])
    if cmd in PS_EVAL_BINS or cmd in {"source", "."}:
        return True
    if _is_shell_wrapper_bin(cmd) or cmd in PS_WRAPPER_BINS or cmd == "cmd":
        # Stdin execution when no script file positional argument is given (e.g. `| sh`, `| bash -s`, `| pwsh -`)
        has_c = any(t in ("-c", "--command", "/c", "/k") or SH_C_FLAG_RE.match(t) for t in eff[1:])
        if has_c:
            return False
        pos = [t for t in eff[1:] if t and not t.startswith("-") and t != "-"]
        return not pos
    return False


def _extract_stage_emitted_text(stage: str, tokens: Sequence[str]) -> list[str]:
    """Extract literal text emitted by a pipeline stage (bare quoted string or echo/printf/Write-Output)."""
    out: list[str] = []
    stripped = stage.strip()
    if _is_single_quoted_span(stripped):
        inner = stripped[1:-1].strip()
        if inner:
            out.append(inner)
        return out
    eff = _unwrap_all_transparent_for_inspect(tokens)
    if not eff:
        return out
    cmd = _cmd_basename(eff[0])
    if cmd in PIPE_TEXT_EMITTER_BINS:
        args = [t for t in eff[1:] if t and not t.startswith("-")]
        if args:
            out.append(" ".join(args))
            if len(args) == 1:
                out.append(args[0])
    return out


def _evaluate_argv(
    argv: Sequence[str],
    audit_path: str,
    py_cmd: str,
    dropper_pat: re.Pattern[str],
    depth: int,
    raw_stage: str = "",
) -> str | None:
    """Evaluate a single parsed argv command and recursively unwrap wrappers (fail-closed on depth exhaustion)."""
    if not argv:
        return None

    cur = list(argv)
    cur_raw = raw_stage

    # Iteratively strip transparent prefix wrappers (NAME=val, env, sudo, nohup, time, nice, command, exec, &, .)
    # without consuming recursion depth, checking dangerous env overrides at every step.
    for step in range(MAX_TRANSPARENT_UNWRAPS + 1):
        env_err = _check_dangerous_env_in_argv(cur)
        if env_err:
            return env_err

        for checker in (
            _check_spoofed_audit_argv,
            _check_git_argv,
            _check_dynamic_command_argv,
            _check_pkg_runner_argv,
            _check_python_installer_argv,
            _check_npm_installer_argv,
            _check_remote_runtime_argv,
        ):
            err = checker(cur, audit_path) if checker is _check_spoofed_audit_argv else checker(cur, audit_path, py_cmd)
            if err:
                return err

        nxt = _strip_transparent_prefix(cur)
        if nxt is None:
            break
        if step >= MAX_TRANSPARENT_UNWRAPS:
            return "Blocked by preflight_guard: excessive transparent command wrapper nesting (fail-closed)."
        if not nxt:
            return None
        cur = nxt
        cur_raw = ""

    inners = _unwrap_wrapper_argv(cur, raw_stage=cur_raw)
    if not inners:
        return None

    if depth >= MAX_UNWRAP_DEPTH:
        return "Blocked by preflight_guard: command wrapper nesting depth exceeded limit (fail-closed)."

    for inner in inners:
        if isinstance(inner, list):
            err = _evaluate_argv(inner, audit_path, py_cmd, dropper_pat, depth + 1)
            if err:
                return err
            joined = _normalize_ps_backticks(" ".join(inner))
            if dropper_pat.search(joined):
                return (
                    "Blocked by preflight_guard: remote script execution or encoded dropper chain is forbidden. "
                    f'Audit the source read-only first: {py_cmd} "{audit_path}" --github OWNER/REPO'
                )
        else:
            err = _evaluate_string(inner, audit_path, py_cmd, dropper_pat, depth + 1)
            if err:
                return err
    return None


def _evaluate_pipeline(
    stages: Sequence[str],
    audit_path: str,
    py_cmd: str,
    dropper_pat: re.Pattern[str],
    depth: int,
) -> str | None:
    """Evaluate a shell pipeline both per-stage and across stage boundaries (dequoted dropper chains,
    downloader->interpreter pipes, text/echo->shell/iex stdin pipes, and stdin->xargs)."""
    stage_token_sets: list[list[list[str]]] = [_tokenize_candidates(st) for st in stages]

    # 1) Cross-stage structural checks when pipeline has >= 2 stages
    if len(stages) >= 2:
        # 1a) Reassemble dequoted tokens per stage and re-check EXEC_DROPPER_PAT (catches cu'r'l | s'h')
        rebuilt_parts = [" ".join(cands[0]) for cands in stage_token_sets if cands]
        if len(rebuilt_parts) >= 2:
            rebuilt_pipe = _normalize_ps_backticks(" | ".join(rebuilt_parts))
            if dropper_pat.search(rebuilt_pipe):
                return (
                    "Blocked by preflight_guard: remote script execution or encoded dropper chain is forbidden. "
                    f'Audit the source read-only first: {py_cmd} "{audit_path}" --github OWNER/REPO'
                )

        # 1b) Structural [downloader / base64 -d] | ... | [shell / bare interpreter / iex sink]
        saw_downloader = False
        for cands in stage_token_sets:
            if saw_downloader and any(_is_pipe_exec_sink_argv(toks) for toks in cands):
                return (
                    "Blocked by preflight_guard: piping a remote download or decoded stream into a shell/interpreter is forbidden. "
                    f'Audit the source read-only first: {py_cmd} "{audit_path}" --github OWNER/REPO'
                )
            if any(_is_downloader_argv(toks) for toks in cands):
                saw_downloader = True

        # 1c) Adjacent stage stdin flow: string/echo/printf -> iex/sh/bash/pwsh OR -> xargs <cmd>
        for idx in range(len(stages) - 1):
            prev_stage = stages[idx]
            prev_cands = stage_token_sets[idx]
            next_cands = stage_token_sets[idx + 1]
            emitted: list[str] = []
            for toks in prev_cands:
                for txt in _extract_stage_emitted_text(prev_stage, toks):
                    if txt not in emitted:
                        emitted.append(txt)
            if not emitted:
                continue

            if any(_is_stdin_shell_sink_argv(toks) for toks in next_cands):
                if depth >= MAX_UNWRAP_DEPTH:
                    return "Blocked by preflight_guard: command wrapper nesting depth exceeded limit (fail-closed)."
                for payload_str in emitted:
                    err = _evaluate_string(payload_str, audit_path, py_cmd, dropper_pat, depth + 1)
                    if err:
                        return err

            for toks in next_cands:
                eff_next = _unwrap_all_transparent_for_inspect(toks)
                xargs_inner = _extract_xargs_inner(eff_next)
                if xargs_inner:
                    if depth >= MAX_UNWRAP_DEPTH:
                        return "Blocked by preflight_guard: command wrapper nesting depth exceeded limit (fail-closed)."
                    for payload_str in emitted:
                        for arg_toks in _tokenize_candidates(payload_str):
                            err = _evaluate_argv([*xargs_inner, *arg_toks], audit_path, py_cmd, dropper_pat, depth + 1)
                            if err:
                                return err

    # 2) Evaluate each individual stage
    for stage, cands in zip(stages, stage_token_sets):
        # Handle bash here-string (`sh <<< "git clone ..."` and ANSI-C `$'...'`)
        if "<<<" in stage:
            hs_parts = stage.split("<<<", 1)
            lhs_cands = _tokenize_candidates(hs_parts[0])
            rhs_raw = _expand_ansi_c_quotes(hs_parts[1].strip())
            rhs_val = _strip_outer_quotes(rhs_raw)
            if rhs_val and any(_is_stdin_shell_sink_argv(t) for t in lhs_cands):
                if depth >= MAX_UNWRAP_DEPTH:
                    return "Blocked by preflight_guard: command wrapper nesting depth exceeded limit (fail-closed)."
                err = _evaluate_string(rhs_val, audit_path, py_cmd, dropper_pat, depth + 1)
                if err:
                    return err
        for tokens in cands:
            err = _evaluate_argv(tokens, audit_path, py_cmd, dropper_pat, depth, raw_stage=stage)
            if err:
                return err
        if re.search(r"[A-Za-z]\^[A-Za-z]", stage):
            stripped_stage = _strip_cmd_carets(stage)
            if stripped_stage != stage:
                for tokens in _tokenize_candidates(stripped_stage):
                    err = _evaluate_argv(tokens, audit_path, py_cmd, dropper_pat, depth, raw_stage=stripped_stage)
                    if err:
                        return err
    return None


def _inspect_git_sequence_step(
    argv: Sequence[str],
    state: dict[str, object],
    audit_path: str,
    py_cmd: str,
) -> str | None:
    """Track multi-statement clone equivalents in one command:
    `git init` -> remote URL `fetch` (or `remote add <name> <url>` + `fetch <name>`) -> `checkout`/`switch`/`reset --hard`/`merge`/`rebase`."""
    # Capture GIT_DIR / GIT_WORK_TREE env overrides before transparent prefix unwrapping strips NAME=val
    env_git_dir = ""
    env_work_tree = ""
    for tok in argv:
        if not ENV_ASSIGN_RE.match(tok):
            if _cmd_basename(tok) in {"env", "sudo", "doas"}:
                continue
            break
        ek, ev = tok.split("=", 1)
        ekl = ek.strip().lower()
        if ekl == "git_dir":
            env_git_dir = _strip_outer_quotes(ev.strip())
        elif ekl == "git_work_tree":
            env_work_tree = _strip_outer_quotes(ev.strip())

    eff = _unwrap_all_transparent_for_inspect(argv)
    if not eff:
        return None

    # Track directory changes so `git init x; cd x; git fetch ...` maps to the same repository key
    head = _cmd_basename(eff[0])
    if head in {"cd", "chdir", "pushd", "set-location", "sl"}:
        target = next((t for t in eff[1:] if not t.startswith("-")), "")
        if target:
            state["cwd"] = _seq_join_path(str(state.get("cwd", ".")), [target])
        return None

    info = _parse_git_invocation_ex(eff)
    if info is None:
        return None
    dirs: list[str] = info["dirs"]  # type: ignore[assignment]
    work_tree = str(info.get("work_tree") or "").strip() or env_work_tree
    git_dir = str(info.get("git_dir") or "").strip() or env_git_dir
    base_key = _seq_join_path(str(state.get("cwd", ".")), dirs)
    if work_tree:
        base_key = _seq_join_path(base_key, [work_tree])
    elif git_dir:
        gd_clean = re.sub(r"[/\\]\.git[/\\]?$", "", _strip_outer_quotes(git_dir).strip())
        if gd_clean:
            base_key = _seq_join_path(base_key, [gd_clean])
    repos: dict[str, dict[str, object]] = state.setdefault("repos", {})  # type: ignore[assignment]

    def _entry(key: str) -> dict[str, object]:
        return repos.setdefault(
            key,
            {"init": False, "fetch": False, "fetch_safe": True, "remotes": set(), "aliases": {}, "instead_of": set()},
        )

    def _matching(key: str) -> list[dict[str, object]]:
        if key == "*":
            return list(repos.values())
        out = [repos[key]] if key in repos else []
        if "*" in repos:
            out.append(repos["*"])
        return out

    def _remotes(key: str) -> set[str]:
        names: set[str] = set()
        for r in _matching(key):
            names |= r["remotes"]  # type: ignore[operator]
        return names

    def _aliases(key: str) -> dict[str, str]:
        merged: dict[str, str] = {}
        for r in _matching(key):
            merged.update(r["aliases"])  # type: ignore[arg-type]
        return merged

    def _instead_of_prefixes(key: str) -> set[str]:
        prefs: set[str] = set()
        for r in _matching(key):
            prefs |= r["instead_of"]  # type: ignore[operator]
        return prefs

    # Re-parse with any persisted `git config alias.*` definitions recorded earlier in this command
    saved_aliases = _aliases(base_key)
    if saved_aliases:
        re_info = _parse_git_invocation_ex(eff, extra_aliases=saved_aliases)
        if re_info is not None:
            info = re_info

    subcmd: str = info["subcmd"]  # type: ignore[assignment]
    sub_args: list[str] = info["sub_args"]  # type: ignore[assignment]
    if not subcmd:
        return None
    safe_now = _git_safe_flags_ok(info["last_config"], info["dangerous_keys"])  # type: ignore[arg-type]

    def _norm(t: str) -> str:
        return _normalize_ps_backticks(_strip_outer_quotes(t)).lower()

    if subcmd == "init":
        init_pos = next((t for t in _positional_args(sub_args, frozenset({"--template", "--separate-git-dir", "-b", "--initial-branch", "--object-format", "--ref-format", "--shared"})) ), "")
        key = _seq_join_path(base_key, [init_pos]) if init_pos else base_key
        _entry(key)["init"] = True
        return None

    if subcmd == "remote":
        pos = _positional_args(sub_args, frozenset({"-t", "-m", "--track", "--master"}))
        if len(pos) >= 3 and pos[0].lower() in {"add", "set-url"} and _looks_like_remote_git_url(pos[2]):
            _entry(base_key)["remotes"].add(_norm(pos[1]))  # type: ignore[union-attr]
        return None

    if subcmd == "config":
        kv = _parse_git_config_write(sub_args)
        if kv:
            cfg_key, cfg_val = kv
            target_key = "*" if any(t.lower() in {"--global", "--system"} for t in sub_args) else base_key
            m = re.match(r"^remote\.(.+)\.url$", cfg_key)
            if m and _looks_like_remote_git_url(cfg_val):
                _entry(target_key)["remotes"].add(m.group(1).lower())  # type: ignore[union-attr]
            elif cfg_key.startswith("alias.") and cfg_val:
                _entry(target_key)["aliases"][cfg_key] = cfg_val  # type: ignore[index]
            else:
                im = re.match(r"^url\.(.+)\.(?:instead|pushinstead)of$", cfg_key)
                if im and _looks_like_remote_git_url(im.group(1)) and cfg_val:
                    _entry(target_key)["instead_of"].add(cfg_val.lower())  # type: ignore[union-attr]
        return None

    def _has_remote_target() -> bool:
        if any(_looks_like_remote_git_url(t) for t in sub_args):
            return True
        prefixes = _instead_of_prefixes(base_key)
        if prefixes:
            for t in sub_args:
                if t.startswith("-"):
                    continue
                tl = _norm(t)
                if any(tl.startswith(pref) for pref in prefixes):
                    return True
        names = _remotes(base_key)
        if not names:
            return False
        pos = [_norm(t) for t in _positional_args(sub_args, frozenset({"--depth", "-j", "--jobs", "--upload-pack", "--negotiation-tip", "--refmap", "-o", "--server-option", "--shallow-since", "--shallow-exclude", "--deepen", "--recurse-submodules-default", "--submodule-prefix"}))]
        # Bare `git fetch` / `git pull` (implicit default remote) or `--all` targets configured remotes
        return not pos or any(p in names for p in pos) or "--all" in sub_args

    if subcmd == "fetch":
        if _has_remote_target():
            for r in [*_matching(base_key), _entry(base_key)]:
                r["fetch"] = True
                r["fetch_safe"] = bool(r["fetch_safe"]) and safe_now
        return None

    clone_equiv_msg = (
        "Blocked by preflight_guard: multi-step `git init` + remote fetch + checkout/reset sequence is "
        "equivalent to `git clone` without preflight audit. "
        f'(1) Audit first: {py_cmd} "{audit_path}" --github OWNER/REPO  '
        "(2) Clone safely: git clone -c core.hooksPath=/dev/null -c core.fsmonitor=false <REPO_URL>"
    )

    matching = _matching(base_key)
    inited = [r for r in matching if r["init"]]
    if not inited:
        return None

    if subcmd == "pull":
        if _has_remote_target() and not safe_now:
            return clone_equiv_msg
        return None

    fetched = [r for r in inited if r["fetch"]]
    if not fetched:
        return None
    materializes = subcmd in GIT_WORKTREE_MATERIALIZE_SUBCMDS or (
        subcmd == "reset" and any(t.lower() in {"--hard", "--merge", "--keep"} for t in sub_args)
    )
    if materializes and not (safe_now and all(r["fetch_safe"] for r in fetched)):
        return clone_equiv_msg
    return None


GIT_WORKTREE_MATERIALIZE_SUBCMDS = frozenset({
    "checkout", "switch", "merge", "rebase", "restore", "worktree", "read-tree", "checkout-index",
    "cherry-pick", "archive",
})


def _positional_args(args: Sequence[str], value_flags: frozenset[str]) -> list[str]:
    """Return positional arguments, skipping options and the values of space-separated value flags."""
    out: list[str] = []
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            out.extend(args[i + 1 :])
            break
        if tok in value_flags or tok.lower() in value_flags:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def _seq_join_path(base: str, parts: Sequence[str]) -> str:
    """Join directory components into a normalized repository key; runtime-resolved parts yield '*'."""
    cur = base or "."
    for raw in parts:
        p = _strip_outer_quotes(str(raw)).strip()
        if not p:
            continue
        if cur == "*" or re.search(r"[$%`(]", p) or p in {"-", "~"} or p.startswith("~"):
            return "*"
        p = p.replace("\\", "/")
        if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
            cur = p
        else:
            cur = f"{cur}/{p}"
    return posixpath.normpath(cur).lower()


# POSIX heredoc header (excludes `<<<` here-strings; accepts numeric/dotted/intra-quoted delimiters like `<<'1'` or `<<E'O'F`)
_GUARD_HEREDOC_HDR_RE = re.compile(
    r"(?<!<)<<(?!<)-?\s*(?P<raw>[^\s;&|<>()]+)(?P<trailer>[^\r\n]*)",
)
HEREDOC_INTERPRETER_RE = re.compile(
    r"^(?:python(?:\d+(?:\.\d+)*)?|py|pypy3?|node|nodejs|bun|deno|ruby|perl|php|lua|R|Rscript|osascript|tclsh|wish)$",
    re.I,
)
HEREDOC_TEXT_WRITER_BINS = frozenset({"cat", "tee", "type", "more", "wc", "sort", "head", "tail", "less", "pbcopy", "clip"})
CODE_NET_FETCH_RE = re.compile(
    r"(?:\burlopen\b|\burllib\b|\brequests\s*\.\s*(?:get|post|request)\b|\bhttpx\b|\bhttp\.client\b|\bfetch\s*\(|"
    r"\bhttps?\s*\.\s*(?:get|request)\s*\(|\baxios\b|\bopen-uri\b|\bNet::HTTP\b|\bLWP::|\bHTTP::Tiny\b|"
    r"\bfile_get_contents\s*\(\s*['\"]https?:|\bcurl_exec\b|\bDownloadString\b|\bInvoke-(?:WebRequest|RestMethod)\b|\bsocket\b)",
    re.I,
)
CODE_EXEC_SINK_RE = re.compile(
    r"(?:\bexec\s*\(|\beval\s*\(|\.\s*(?:then|catch)\s*\(\s*(?:eval|Function)\b|\beval\s+(?:URI\.open|open\b|Net::HTTP|Kernel\.open|file_get_contents|curl_exec)\b|"
    r"\bos\s*\.\s*(?:system|popen|exec[lv]p?e?)\b|\bsubprocess\b|\bpty\s*\.\s*spawn\b|"
    r"\bchild_process\b|\bexecSync\b|\bspawnSync\b|\bexecFileSync\b|\bnew\s+Function\b|\bFunction\s*\(|"
    r"\bDeno\s*\.\s*(?:run|Command)\b|\bBun\s*\.\s*spawn|\bsystem\s*\(|\bshell_exec\b|\bpassthru\b|"
    r"\bInvoke-Expression\b|\bIO\.popen\b|\bKernel\.exec\b|\bimport\s*\(|\b__import__\b|\bmarshal\.loads\b|\bpickle\.loads\b)",
    re.I,
)
_ANY_HTTP_URL_RE = re.compile(r"https?://[^\s'\"`<>()]+", re.I)
_LOOPBACK_IPV4_RE = re.compile(r"^127(?:\.\d{1,3}){3}$")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
REMOTE_IMPORT_RE = re.compile(
    r"(?:\bimport\s*\(\s*[`'\"]\s*https?://|\brequire\s*\(\s*[`'\"]\s*https?://|\bfrom\s+[`'\"]\s*https?://|"
    r"\bimport\s+[`'\"]\s*https?://)",
    re.I,
)


def _has_non_loopback_url(text: str) -> bool:
    """Return True if any http(s) URL resolves via urlsplit().hostname to a non-loopback host
    (defeating userinfo spoofing like http://localhost:80@evil.invalid)."""
    for m in _ANY_HTTP_URL_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,;:")
        try:
            host = (urllib.parse.urlsplit(raw_url).hostname or "").strip().rstrip(".").lower()
        except ValueError:
            return True
        if not host:
            return True
        if host not in _LOOPBACK_HOSTS and not _LOOPBACK_IPV4_RE.match(host):
            return True
    return False


def _code_has_remote_exec(code: str) -> bool:
    """True when interpreter source fetches non-loopback remote content and executes code/commands
    (multi-line aware), or imports a module straight from an http(s) URL."""
    if not code:
        return False
    norm = _normalize_for_matching(code)
    if REMOTE_IMPORT_RE.search(norm):
        return True
    return bool(
        _has_non_loopback_url(norm) and CODE_NET_FETCH_RE.search(norm) and CODE_EXEC_SINK_RE.search(norm)
    )


def _cut_at_unquoted_stmt_sep(text: str) -> str:
    """Return prefix of `text` up to the first unquoted `;`, `&&`, `||`, or newline."""
    in_q = ""
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_q:
            if in_q == '"' and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_q:
                in_q = ""
            i += 1
            continue
        if ch in ("'", '"'):
            in_q = ch
            i += 1
            continue
        if ch in (";", "\r", "\n"):
            return text[:i]
        if ch in ("&", "|") and i + 1 < n and text[i + 1] == ch:
            return text[:i]
        i += 1
    return text


def _iter_heredocs(cmd: str) -> list[tuple[int, int, int, bool, str, str]]:
    """Find unquoted POSIX heredocs in `cmd`. Skips `<<` inside single/double quotes so fake
    quoted headers (e.g. `cat \"<<EOF\"`) cannot swallow following statements."""
    out: list[tuple[int, int, int, bool, str, str]] = []
    pos = 0
    n = len(cmd)
    in_q = ""
    while pos < n:
        ch = cmd[pos]
        if in_q:
            if in_q == '"' and ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch == in_q:
                in_q = ""
            pos += 1
            continue
        if ch == "\\" and pos + 1 < n:
            pos += 2
            continue
        if ch in ("'", '"'):
            in_q = ch
            pos += 1
            continue
        if ch == "<" and pos + 1 < n and cmd[pos + 1] == "<":
            if (pos > 0 and cmd[pos - 1] == "<") or (pos + 2 < n and cmd[pos + 2] == "<"):
                while pos < n and cmd[pos] == "<":
                    pos += 1
                continue
            m = _GUARD_HEREDOC_HDR_RE.match(cmd, pos)
            if not m:
                pos += 2
                continue
            raw_delim = m.group("raw")
            quoted = any(c in raw_delim for c in ("'", '"', "\\"))
            delim = re.sub(r"['\"\\]", "", raw_delim)
            if not delim:
                pos = m.end()
                continue
            nl = cmd.find("\n", m.start())
            if nl == -1:
                break
            body_start = nl + 1
            cur = body_start
            body_end = -1
            next_pos = n
            while cur <= n:
                nxt_nl = cmd.find("\n", cur)
                line_end = n if nxt_nl == -1 else nxt_nl
                line = cmd[cur:line_end].rstrip("\r")
                if line.strip() == delim:
                    body_end = cur - 1 if cur > body_start else body_start
                    if body_end > body_start and cmd[body_end - 1 : body_end] == "\r":
                        body_end -= 1
                    next_pos = n if nxt_nl == -1 else nxt_nl + 1
                    break
                if nxt_nl == -1 or (cur - body_start) > 200_000:
                    break
                cur = nxt_nl + 1
            if body_end != -1:
                out.append((m.start(), body_start, body_end, quoted, m.group("trailer") or "", cmd[body_start:body_end]))
                pos = next_pos
                in_q = ""
                continue
            pos = body_start
            in_q = ""
            continue
        pos += 1
    return out


def _heredoc_sink_kind(cmd: str, start: int, trailer: str) -> tuple[str, str]:
    """Classify the final consumer of a heredoc across pipeline stages belonging to the SAME
    statement (stopping at unquoted `;`, `&&`, `||`, or newline)."""
    cur_trailer = _cut_at_unquoted_stmt_sep(trailer)
    if "|" in cur_trailer:
        after = cur_trailer.split("|", 1)[1]
        stages = _split_pipeline(after)
        found_interp = ""
        for st in stages:
            cands = _tokenize_candidates(st)
            if not cands or not cands[0]:
                continue
            eff = _unwrap_all_transparent_for_inspect(cands[0])
            if not eff:
                continue
            bn = _cmd_basename(eff[0])
            if _is_shell_wrapper_bin(bn) or bn in PS_EVAL_BINS:
                return "shell", bn
            if HEREDOC_INTERPRETER_RE.match(bn):
                found_interp = bn
        if found_interp:
            return "interpreter", found_interp

    line_start = max(cmd.rfind("\n", 0, start), cmd.rfind(";", 0, start), cmd.rfind("&", 0, start), cmd.rfind("|", 0, start))
    head = cmd[line_start + 1 : start]
    cands = _tokenize_candidates(head)
    if cands and cands[0]:
        eff = _unwrap_all_transparent_for_inspect(cands[0])
        if eff:
            bn = _cmd_basename(eff[0])
            if HEREDOC_INTERPRETER_RE.match(bn):
                return "interpreter", bn
            if bn in HEREDOC_TEXT_WRITER_BINS:
                return "writer", bn
            return "shell", bn
    return "shell", ""


def _process_heredocs(
    cmd: str,
    audit_path: str,
    py_cmd: str,
    dropper_pat: re.Pattern[str],
    depth: int,
) -> tuple[str | None, str]:
    """Evaluate heredoc bodies by receiving command and return (error, command-with-bodies-removed)."""
    pieces: list[str] = []
    last = 0
    for hdr_start, body_start, body_end, quoted, trailer, body in _iter_heredocs(cmd):
        kind, sink_cmd = _heredoc_sink_kind(cmd, hdr_start, trailer)
        if body.strip():
            if kind == "interpreter":
                if _code_has_remote_exec(body):
                    return (
                        "Blocked by preflight_guard: interpreter heredoc fetches remote content and executes it. "
                        f'Audit the source read-only first: {py_cmd} "{audit_path}" --github OWNER/REPO'
                    ), cmd
                inners = (
                    _extract_python_inline_subcommands(body)
                    if PYTHON_BIN_RE.match(sink_cmd)
                    else _extract_generic_inline_subcommands(body)
                )
                for inner in inners:
                    err = (
                        _evaluate_argv(inner, audit_path, py_cmd, dropper_pat, depth + 1)
                        if isinstance(inner, list)
                        else _evaluate_string(inner, audit_path, py_cmd, dropper_pat, depth + 1)
                    )
                    if err:
                        return err, cmd
            elif kind == "writer":
                if not quoted:
                    for sub_cmd in _extract_embedded_commands(body):
                        err = _evaluate_string(sub_cmd, audit_path, py_cmd, dropper_pat, depth + 1)
                        if err:
                            return err, cmd
            else:
                err = _evaluate_string(body, audit_path, py_cmd, dropper_pat, depth + 1)
                if err:
                    return err, cmd
        pieces.append(cmd[last:body_start])
        last = body_end
    pieces.append(cmd[last:])
    return None, "".join(pieces)


def _evaluate_string(
    cmd: str,
    audit_path: str,
    py_cmd: str,
    dropper_pat: re.Pattern[str],
    depth: int,
) -> str | None:
    """Decompose a command string into statements, pipelines, tokens, and subexpressions."""
    if not cmd or not cmd.strip():
        return None

    norm_full = _normalize_ps_backticks(cmd)
    if dropper_pat.search(norm_full):
        return (
            "Blocked by preflight_guard: remote script execution or encoded dropper chain is forbidden. "
            f'Audit the source read-only first: {py_cmd} "{audit_path}" --github OWNER/REPO'
        )

    # Check statement-level PowerShell $env:DANGEROUS_KEY=... or cmd `set DANGEROUS_KEY=...`
    for env_m in re.finditer(r"(?:\$env:|(?:\b(?:set|export)\s+))([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\r\n;&|]+)", norm_full, re.I):
        bad = _is_dangerous_env_assignment(f"{env_m.group(1)}={env_m.group(2).strip()}")
        if bad:
            return f"Blocked by preflight_guard: dangerous environment override '{bad}' can execute arbitrary commands."

    # Heredoc bodies: route by the receiving command. Shell sinks -> evaluate as shell; interpreter sinks ->
    # multi-line remote fetch + exec check; plain writers (`cat <<'EOF' > file`) -> literal text (quoted
    # delimiter) or command substitutions only (unquoted). Bodies are removed before statement splitting.
    scan_cmd = cmd
    if "<<" in cmd and depth < MAX_UNWRAP_DEPTH:
        hd_err, scan_cmd = _process_heredocs(cmd, audit_path, py_cmd, dropper_pat, depth)
        if hd_err:
            return hd_err

    # Extract embedded subexpressions from raw string BEFORE PS backtick normalization
    embedded = _extract_embedded_commands(scan_cmd)
    if embedded:
        if depth >= MAX_UNWRAP_DEPTH:
            return "Blocked by preflight_guard: command subexpression nesting depth exceeded limit (fail-closed)."
        for sub_cmd in embedded:
            err = _evaluate_string(sub_cmd, audit_path, py_cmd, dropper_pat, depth + 1)
            if err:
                return err

    git_seq_state: dict[str, object] = {"cwd": ".", "repos": {}}
    for stmt in _split_statements(scan_cmd):
        if dropper_pat.search(_normalize_ps_backticks(stmt)):
            return (
                "Blocked by preflight_guard: remote script execution or encoded dropper chain is forbidden. "
                f'Audit the source read-only first: {py_cmd} "{audit_path}" --github OWNER/REPO'
            )
        stages = _split_pipeline(stmt)
        for st in stages:
            for toks in _tokenize_candidates(st):
                seq_err = _inspect_git_sequence_step(toks, git_seq_state, audit_path, py_cmd)
                if seq_err:
                    return seq_err
        err = _evaluate_pipeline(stages, audit_path, py_cmd, dropper_pat, depth)
        if err:
            return err
    return None


def evaluate_command(cmd: str | Sequence[str], audit_script: str | None = None) -> str | None:
    """Return a block reason string if the command violates preflight policy, else None."""
    if not cmd:
        return None
    if isinstance(cmd, str) and not cmd.strip():
        return None
    if _is_standalone_audit_invocation(cmd, audit_script=audit_script):
        return None

    audit_path = audit_script or _default_audit_script()
    py_cmd = "python" if os.name == "nt" else "python3"
    dropper_pat = _load_exec_dropper_pattern(audit_script)

    if isinstance(cmd, (list, tuple)):
        argv = [str(x) for x in cmd]
        if not argv:
            return None
        joined = _normalize_ps_backticks(" ".join(argv))
        if dropper_pat.search(joined):
            return (
                "Blocked by preflight_guard: remote script execution or encoded dropper chain is forbidden. "
                f'Audit the source read-only first: {py_cmd} "{audit_path}" --github OWNER/REPO'
            )
        return _evaluate_argv(argv, audit_path, py_cmd, dropper_pat, 0)

    return _evaluate_string(str(cmd), audit_path, py_cmd, dropper_pat, 0)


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
