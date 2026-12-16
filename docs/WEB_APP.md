# RepoSentinel local web application

RepoSentinel includes an optional browser interface backed by the existing Python scanner. It supports local folders and GitHub repository snapshots.

## Start

Install the project in editable mode, then start the local server:

```powershell
python -m pip install -e ".[dev]"
reposentinel-web
```

Open **http://127.0.0.1:8765** in the same computer's browser. Stop the server with Ctrl+C.

You can also start it with `python -m reposentinel.web`.

## Use

1. Open **Scan repository**.
2. Choose **This computer** and click **Browse** (or enter an absolute path), or choose **GitHub repository** and paste a repository URL. Use `/tree/branch` to select a branch. For a private repository, supply a fine-grained token with read-only Contents permission.
3. Choose the balanced or strict policy profile.
4. Leave **Quick scan — built-in checks only** disabled for the full available scan. Enable it only for a deliberately limited, faster policy-only pass. Full scans attempt installed optional scanners (Gitleaks, Semgrep, pip-audit, npm audit, and OSV-Scanner); they may take longer and some perform network lookups.
5. Start the scan and review the dashboard, findings, candidate risk correlations, scanner coverage state, and exported reports.

The web app currently keeps scan history in memory for the lifetime of the server process. It does not persist source files or scan history to a database. Refreshing the browser keeps server-side scan jobs available while the server remains running.

## Security boundary

- The HTTP server binds only to `127.0.0.1`; it is not a network-hosted or multi-user service.
- Requests are restricted to loopback host/origin values. Scan requests accept either an absolute existing local directory or a validated GitHub.com repository URL.
- The browser UI does not upload local repository files. Local scanning runs on the local machine. For GitHub scanning, the application downloads a repository archive to a temporary local directory and deletes it after scanning.
- Public GitHub repositories can be scanned without credentials. Private repositories require a GitHub token with read-only Contents access. The token is used only for the archive request and is not included in stored scan-job metadata.
- GitHub scans ignore target-controlled `.reposentinel.toml`, `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`, and `.osv-scanner.toml` files so an untrusted target cannot disable checks or add suppressions to its own scan. Local-folder scans continue to respect the local repository's configuration.
- Full available scanner coverage is the default. Every report records completed, skipped, partial, failed, and non-applicable checks and includes a coverage summary. An intentionally limited quick scan is labelled limited; a missing or failed engine makes coverage incomplete. Optional external scanners may perform their own network lookups according to their configuration.
- The web API does not provide user accounts, general API authentication, arbitrary remote Git cloning, or multi-tenant isolation. A supplied GitHub token is used only for the requested archive download. Do not expose the server through a reverse proxy or bind it to a public interface.
- The scanner is static analysis; it does not prove a repository is secure or establish exploitability.
- The native Browse action uses the local desktop's folder dialog when Tk is available. If the picker is unavailable (for example, on a headless system), enter the absolute path manually. GitHub snapshots are downloaded from GitHub's archive API, extracted with path-traversal and size limits, scanned locally, and removed when the scan finishes.

## Current limitations

The web release provides one scan at a time, in-memory recent scan history, local and GitHub repository sources, findings filtering, attack-path candidate review, JSON/HTML exports, live scanner availability, and live scanner-stage reporting. GitHub archive downloads are limited to 100 MB and extraction to 512 MB / 25,000 files. Archive snapshots do not contain Git history, so history-based secret scanning is not available for GitHub URL scans. Authentication, persistent scan history, multi-repository management, scheduled scans, and remote deployment are not included.
