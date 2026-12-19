"""Built-in high-signal API credential and secret scanning.

This supplements (but does not replace) Gitleaks. Secret values are never
included in findings, logs, or report metadata.
"""
from __future__ import annotations

import math
import os
import re
from pathlib import Path

_MAX_FILE_BYTES = 1_000_000
_MAX_FILES = 50_000
_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "coverage",
    ".next", ".nuxt", ".turbo", ".idea", ".vscode",
}
_TEXT_SUFFIXES = {
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
    ".html", ".htm", ".css", ".scss", ".json", ".jsonc", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".properties", ".xml", ".env", ".sh", ".bash", ".zsh",
    ".ps1", ".bat", ".cmd", ".sql", ".go", ".rs", ".java", ".kt", ".php", ".rb",
    ".swift", ".dart", ".ex", ".exs", ".tf", ".tfvars", ".hcl", ".md", ".txt",
    ".pem", ".key",
}
_SPECIAL_NAMES = {".env", ".npmrc", ".pypirc", ".netrc", "credentials", "config"}

_PROVIDER_PATTERNS = (
    ("anthropic-api-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("groq-api-key", re.compile(r"\bgsk_[A-Za-z0-9]{30,}\b")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("pinecone-api-key", re.compile(r"\bpcsk_[A-Za-z0-9_-]{20,}\b")),
    ("openai-api-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("stripe-secret-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("sendgrid-api-key", re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\b")),
    ("resend-api-key", re.compile(r"\bre_[A-Za-z0-9_]{24,}\b")),
    ("webhook-signing-secret", re.compile(r"\bwhsec_[A-Za-z0-9]{20,}\b")),
    ("google-oauth-client-secret", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b")),
    ("gitlab-personal-access-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("shopify-access-token", re.compile(r"\bshpat_[A-Za-z0-9]{20,}\b")),
    ("npm-access-token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("digitalocean-access-token", re.compile(r"\bdop_v1_[a-f0-9]{40,}\b")),
    ("jwt-token", re.compile(r"\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")),
    ("pem-private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
_ASSIGNMENT = re.compile(
    r"""(?i)\b([A-Za-z0-9_-]*(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?access[_-]?key|secret[_-]?key|private[_-]?key|service[_-]?role[_-]?key|database[_-]?url|password|passwd|webhook[_-]?secret|jwt[_-]?secret|session[_-]?secret|credential|token|secret))\b\s*[:=]\s*(?:"([^"\r\n]{16,})"|'([^'\r\n]{16,})'|([A-Za-z0-9_./+=-]{24,})(?=\s*(?:#.*)?$))"""
)
_PLACEHOLDERS = {
    "changeme", "change_me", "your_api_key", "your-api-key", "replace_me",
    "replace_this", "example", "sample", "dummy", "placeholder", "redacted",
    "null", "undefined", "none", "password123", "xxx", "xxxx",
    "starter-key-value", "starter-secret-value", "starter-symlink-secret",
    "from-the-users-shell",
}


def _entropy(value: str) -> float:
    counts = {char: value.count(char) for char in set(value)}
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower().strip()
    if lowered in _PLACEHOLDERS or lowered.startswith(("your_", "your-", "<", "$", "${", "{{")):
        return True
    if any(marker in lowered for marker in (
        "example", "placeholder", "changeme", "replace_me", "dummy",
        "from-the-users-shell",
    )):
        return True
    if re.search(r"(?:0123456789|1234567890){2,}", lowered):
        return True
    return len(set(value)) < 5 or _entropy(value) < 3.0


def _candidate_files(root: Path):
    count = 0
    for current, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = sorted(
            name for name in directories
            if name not in _EXCLUDED_DIRS and not (Path(current) / name).is_symlink()
        )
        for filename in sorted(filenames):
            path = Path(current) / filename
            if path.is_symlink() or (path.suffix.lower() not in _TEXT_SUFFIXES and filename.lower() not in _SPECIAL_NAMES and not filename.lower().startswith(".env.")):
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


def scan_api_secrets(root: Path) -> list:
    """Return redacted findings for likely hard-coded API credentials."""
    from .models import Finding

    findings = []
    for path in _candidate_files(root):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        relative = path.relative_to(root).as_posix()
        for line_number, line in enumerate(lines, 1):
            if len(line) > 20_000:
                continue
            # Provider-specific token formats are high-signal and don't require
            # an assignment name (common in frontend and generated config files).
            for rule_id, pattern in _PROVIDER_PATTERNS:
                provider_match = pattern.search(line)
                if provider_match and (
                    rule_id == "pem-private-key"
                    or not _looks_like_placeholder(provider_match.group(0))
                ):
                    findings.append(Finding(
                        "api-secrets", "high", "Potential exposed API credential",
                        "A provider-shaped credential was detected in source/configuration. The value is redacted; rotate it if it was real and remove it from published code and history.",
                        relative, line_number, f"api-secret/{rule_id}",
                    ))
                    break
            else:
                for match in _ASSIGNMENT.finditer(line):
                    value = next((item for item in match.groups()[1:] if item is not None), "")
                    if _looks_like_placeholder(value):
                        continue
                    key_name = re.sub(r"[^a-z0-9]+", "-", match.group(1).lower()).strip("-")
                    findings.append(Finding(
                        "api-secrets", "high", "Potential hard-coded credential",
                        "A credential-like configuration assignment contains a high-entropy value. The value is redacted; verify whether it is a real secret.",
                        relative, line_number, f"api-secret/credential-assignment/{key_name}",
                    ))
    return findings
