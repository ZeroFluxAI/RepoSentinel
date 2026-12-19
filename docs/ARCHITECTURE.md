# Service architecture and API boundary

## Status

The API contract is defined in openapi.yaml. It is a design contract, not a claim that an HTTP service or authentication system is already deployed.

## Boundary

- **CLI/core:** deterministic scanning, finding normalization, policy evaluation, suppression, baselines, SARIF, SBOM, and preview artifacts.
- **Control plane (future):** authenticated users, tenant and repository registration, scan requests, job lifecycle, policy selection, and audit events.
- **Worker plane (future):** isolated checkout and scan execution, artifact production, and cleanup.
- **Local job-store foundation:** SQLite stores tenant-scoped registered repository metadata, idempotent scan requests, worker claims, lifecycle state, aggregate summaries, and append-only audit events. It does not store source code or implement authentication.
- **Production storage (future):** scan findings, baselines, and artifacts with tenant-scoped access, encryption, audit logs, and explicit retention.

The API accepts a registered repository ID, not an arbitrary filesystem path or arbitrary clone URL. Repository registration and provider credentials belong to a separately authorized control-plane workflow.

## Security invariants

1. Every non-health endpoint requires authentication. Authorization is checked for both tenant and repository on every request.
2. Workers never execute repository build scripts, package install hooks, tests, or other untrusted project code as part of a scan.
3. Checkout is read-only. Workers use ephemeral isolated environments, bounded CPU/memory/time, and restricted network egress.
4. Provider credentials are short-lived and scoped to the registered repository. They are not exposed to scanner subprocesses unless strictly required.
5. Secret findings are redacted before persistence, logs, API responses, or artifacts.
6. Artifacts are private by default. Access is authorized per tenant/repository; retention and deletion policies are explicit.
7. AI processing is out of scope for API v1. No source code or findings are sent to external AI services.
8. Scan creation supports an idempotency key; list endpoints are cursor-paginated and rate-limited.
9. 404 is used for resources that do not exist or are not visible to the caller, reducing resource enumeration.
10. Health endpoints disclose no repository, tenant, credential, or infrastructure detail.

## Scan lifecycle

queued -> running -> succeeded | failed | cancelled

A scan is immutable after completion. Re-scans create new scan IDs. Baselines are separately versioned artifacts, and a baseline profile requires an explicitly selected baseline ID.

## Deferred implementation

Authentication provider integration, RBAC, queueing, worker isolation, storage encryption, audit-log persistence, quotas, artifact retention, and deployment hardening remain implementation work. Do not expose the API publicly until those controls are implemented and reviewed.


## Local browser interface

The optional local web interface is served by `reposentinel-web` on `127.0.0.1` and invokes the existing scanner in-process. It is a single-user local tool, not a production multi-tenant service. See `docs/WEB_APP.md` for its operational and security boundaries.
