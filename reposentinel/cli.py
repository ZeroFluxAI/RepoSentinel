"""Command-line interface."""

import argparse
import json
from pathlib import Path
import sys

from .scanner import scan


def main() -> int:
    parser = argparse.ArgumentParser(prog="reposentinel", description="Scan a repository for common security risks.")
    parser.add_argument("target", nargs="?", default=".", help="Repository directory (default: current directory)")
    parser.add_argument("--local-only", action="store_true", help="Run only RepoSentinel's built-in policy checks")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    parser.add_argument("--output", help="Write report to a file instead of stdout")
    args = parser.parse_args()

    try:
        result = scan(Path(args.target), local_only=args.local_only)
    except (OSError, ValueError, TimeoutError) as exc:
        print(f"RepoSentinel error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = json.dumps(result.to_dict(), indent=2)
    else:
        lines = [f"RepoSentinel scan: {result.target}", "", "Checks:"]
        lines.extend(f"  - {name}: {status}" for name, status in result.checks.items())
        lines.extend(["", f"Findings: {len(result.findings)}"])
        for item in result.findings:
            location = f" ({item.path}:{item.line})" if item.path and item.line else (f" ({item.path})" if item.path else "")
            lines.append(f"  [{item.severity.upper()}] {item.title}{location}")
            lines.append(f"    {item.message}")
        rendered = "\n".join(lines)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 1 if result.has_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
