"""Conservative built-in checks for common application-code injection risks.

These lightweight rules are a fast first pass, not a substitute for a language-aware
SAST engine. They intentionally report only recognizable source/sink patterns.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .models import Finding

_MAX_FILE_BYTES = 1_000_000
_MAX_FILES = 50_000
_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "coverage",
    ".next", ".nuxt", ".turbo", "vendor", "site-packages", "target",
}
_SOURCE_SUFFIXES = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
    ".php", ".rb", ".go", ".java", ".kt", ".cs", ".scala",
}

_RULES = (
    (
        re.compile(r"""(?i)\.(?:execute|executemany|raw|query)\s*\(\s*(?:f["']|\x60[^\x60]*\$\{|["'][^"']*["']\s*\+)"""),
        "high", "Potential SQL injection",
        "A SQL execution call appears to build its query with string interpolation or concatenation. Use parameterized queries and bind values separately.",
        "appsec/sql-string-interpolation",
    ),
    (
        re.compile(r"""(?i)(?:\.innerHTML\s*=\s*(?!["'][^"']*["']\s*;)|dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:)"""),
        "high", "Potential DOM-based cross-site scripting",
        "HTML is assigned through an unsafe rendering sink. Prefer text rendering or a vetted sanitizer and validate any trusted-HTML boundary.",
        "appsec/unsafe-html-sink",
    ),
    (
        re.compile(r"""(?i)(?:subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^\n]*\bshell\s*=\s*True|\bos\.(?:system|popen)\s*\(\s*[A-Za-z_]\w*)"""),
        "high", "Potential command injection sink",
        "A shell command is executed through a shell-enabled or string-based API. Avoid shell interpretation; pass a fixed executable and argument list, and validate untrusted input.",
        "appsec/shell-command-execution",
    ),
    (
        re.compile(r"""(?i)(?:fetch|axios\.(?:get|post|put|delete)|requests\.(?:get|post|put|delete)|httpx\.(?:get|post))\s*\([^\n]*(?:req(?:uest)?\.(?:query|body|params)|params\[['"][^]]+['"]\])"""),
        "warning", "Potential server-side request forgery",
        "An outbound HTTP request appears to use request-controlled input. Apply strict destination allowlists, block private and link-local ranges, and validate redirects.",
        "appsec/request-controlled-url",
    ),
)

def _source_files(root: Path):
    count = 0
    for current, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = sorted(
            name for name in directories
            if name not in _EXCLUDED_DIRS and not (Path(current) / name).is_symlink()
        )
        for filename in sorted(filenames):
            path = Path(current) / filename
            if path.suffix.lower() not in _SOURCE_SUFFIXES or path.is_symlink():
                continue
            try:
                if path.stat().st_size > _MAX_FILE_BYTES:
                    continue
                path.resolve().relative_to(root.resolve())
            except (OSError, RuntimeError, ValueError):
                continue
            yield path
            count += 1
            if count >= _MAX_FILES:
                return

def scan_appsec_code(root: Path) -> list[Finding]:
    """Detect a small set of recognizable injection-prone source patterns."""
    findings: list[Finding] = []
    for path in _source_files(root):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
            relative = path.relative_to(root).as_posix()
        except (OSError, UnicodeError, ValueError):
            continue
        for line_number, line in enumerate(lines, 1):
            if len(line) > 20_000 or line.lstrip().startswith(("#", "//", "*")):
                continue
            for pattern, severity, title, guidance, rule_id in _RULES:
                if pattern.search(line):
                    findings.append(Finding(
                        "appsec-code", severity, title, guidance,
                        relative, line_number, rule_id,
                    ))
    return findings
