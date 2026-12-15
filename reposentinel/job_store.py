"""Tenant-scoped SQLite registry and scan-job lifecycle foundation."""

import contextlib
import datetime
import json
import pathlib
import re
import sqlite3
import uuid

_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_ERROR_CODE = re.compile(r"^[a-z0-9_.-]{1,64}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$")
_PROFILES = {"strict", "balanced", "baseline"}
_SUMMARY_FIELDS = {
    "finding_count",
    "actionable_count",
    "suppressed_count",
    "baselined_count",
}


class InvalidTransition(ValueError):
    """Raised when a scan job transition is not allowed."""


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _validate_identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"Invalid {label}.")
    return value


class ScanJobStore:
    """Small local metadata store; it does not execute scans or store source code."""

    def __init__(self, database_path: pathlib.Path):
        self.database_path = pathlib.Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS repositories (
                    repository_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    provider TEXT NOT NULL CHECK (provider = 'github'),
                    owner TEXT NOT NULL,
                    name TEXT NOT NULL,
                    default_branch TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (tenant_id, provider, owner, name)
                );

                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    repository_id TEXT NOT NULL REFERENCES repositories(repository_id),
                    profile TEXT NOT NULL CHECK (profile IN ('strict', 'balanced', 'baseline')),
                    baseline_id TEXT,
                    idempotency_key TEXT,
                    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    worker_id TEXT,
                    summary_json TEXT,
                    error_code TEXT
                );

                CREATE UNIQUE INDEX IF NOT EXISTS scans_idempotency
                    ON scans (tenant_id, idempotency_key)
                    WHERE idempotency_key IS NOT NULL;

                CREATE INDEX IF NOT EXISTS scans_queue
                    ON scans (status, created_at, scan_id);

                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS audit_events_tenant
                    ON audit_events (tenant_id, event_id);

                CREATE TRIGGER IF NOT EXISTS audit_events_no_update
                    BEFORE UPDATE ON audit_events
                    BEGIN
                        SELECT RAISE(ABORT, 'audit events are append-only');
                    END;

                CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
                    BEFORE DELETE ON audit_events
                    BEGIN
                        SELECT RAISE(ABORT, 'audit events are append-only');
                    END;
            """)

    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    @contextlib.contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    @staticmethod
    def _write_audit(
        connection,
        tenant_id: str,
        actor_id: str,
        action: str,
        resource_type: str,
        resource_id: str,
        details: dict,
    ) -> None:
        connection.execute(
            """INSERT INTO audit_events
               (tenant_id, actor_id, action, resource_type, resource_id, created_at, details_json)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                tenant_id,
                actor_id,
                action,
                resource_type,
                resource_id,
                _now(),
                json.dumps(details, sort_keys=True),
            ),
        )

    def get_audit_events(self, tenant_id: str, limit: int = 100) -> list[dict]:
        tenant_id = _validate_identifier(tenant_id, "tenant ID")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("Audit event limit must be between 1 and 500.")
        with self._connection() as connection:
            rows = connection.execute(
                """SELECT event_id, tenant_id, actor_id, action, resource_type,
                          resource_id, created_at, details_json
                   FROM audit_events WHERE tenant_id = ?
                   ORDER BY event_id DESC LIMIT ?""",
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "event_id": row["event_id"],
                "tenant_id": row["tenant_id"],
                "actor_id": row["actor_id"],
                "action": row["action"],
                "resource_type": row["resource_type"],
                "resource_id": row["resource_id"],
                "created_at": row["created_at"],
                "details": json.loads(row["details_json"]),
            }
            for row in rows
        ]

    def register_repository(
        self,
        tenant_id: str,
        repository_id: str,
        owner: str,
        name: str,
        default_branch: str = "main",
        provider: str = "github",
        actor_id: str = "system",
    ) -> dict:
        tenant_id = _validate_identifier(tenant_id, "tenant ID")
        actor_id = _validate_identifier(actor_id, "actor ID")
        repository_id = _validate_identifier(repository_id, "repository ID")
        owner = _validate_identifier(owner, "repository owner")
        name = _validate_identifier(name, "repository name")
        if not isinstance(default_branch, str) or not _BRANCH.fullmatch(default_branch):
            raise ValueError("Invalid default branch.")
        if ".." in default_branch or "//" in default_branch or default_branch.endswith("/"):
            raise ValueError("Invalid default branch.")
        if provider != "github":
            raise ValueError("Only the GitHub provider is currently supported.")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """INSERT INTO repositories
                       (repository_id, tenant_id, provider, owner, name, default_branch, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (repository_id, tenant_id, provider, owner, name, default_branch, _now()),
                )
                self._write_audit(
                    connection, tenant_id, actor_id, "repository.registered",
                    "repository", repository_id,
                    {
                        "provider": provider,
                        "owner": owner,
                        "name": name,
                        "default_branch": default_branch,
                    },
                )
                connection.commit()
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise ValueError("Repository is already registered or its ID is in use.") from exc
        return {
            "repository_id": repository_id,
            "tenant_id": tenant_id,
            "provider": provider,
            "owner": owner,
            "name": name,
            "default_branch": default_branch,
        }

    def create_scan(
        self,
        tenant_id: str,
        repository_id: str,
        profile: str = "balanced",
        baseline_id: str | None = None,
        idempotency_key: str | None = None,
        actor_id: str = "system",
    ) -> dict:
        tenant_id = _validate_identifier(tenant_id, "tenant ID")
        actor_id = _validate_identifier(actor_id, "actor ID")
        repository_id = _validate_identifier(repository_id, "repository ID")
        if profile not in _PROFILES:
            raise ValueError("Unsupported scan profile.")
        if profile == "baseline" and not baseline_id:
            raise ValueError("The baseline profile requires a baseline ID.")
        if baseline_id is not None:
            baseline_id = _validate_identifier(baseline_id, "baseline ID")
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str)
            or not _IDEMPOTENCY_KEY.fullmatch(idempotency_key)
        ):
            raise ValueError("Invalid idempotency key.")

        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            repository = connection.execute(
                "SELECT repository_id FROM repositories WHERE repository_id = ? AND tenant_id = ?",
                (repository_id, tenant_id),
            ).fetchone()
            if repository is None:
                connection.rollback()
                raise LookupError("Registered repository was not found.")
            if idempotency_key:
                existing = connection.execute(
                    "SELECT * FROM scans WHERE tenant_id = ? AND idempotency_key = ?",
                    (tenant_id, idempotency_key),
                ).fetchone()
                if existing:
                    same_request = (
                        existing["repository_id"] == repository_id
                        and existing["profile"] == profile
                        and existing["baseline_id"] == baseline_id
                    )
                    connection.commit()
                    if not same_request:
                        raise ValueError("Idempotency key was already used for a different scan request.")
                    return self._scan_dict(existing)

            scan_id = str(uuid.uuid4())
            connection.execute(
                """INSERT INTO scans
                   (scan_id, tenant_id, repository_id, profile, baseline_id, idempotency_key, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, 'queued', ?)""",
                (scan_id, tenant_id, repository_id, profile, baseline_id, idempotency_key, _now()),
            )
            row = connection.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            self._write_audit(
                connection, tenant_id, actor_id, "scan.queued",
                "scan", scan_id,
                {"repository_id": repository_id, "profile": profile, "baseline_id": baseline_id},
            )
            connection.commit()
            return self._scan_dict(row)

    def claim_next_scan(self, worker_id: str) -> dict | None:
        worker_id = _validate_identifier(worker_id, "worker ID")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM scans WHERE status = 'queued' ORDER BY created_at, scan_id LIMIT 1"
            ).fetchone()
            if row is None:
                connection.commit()
                return None
            started_at = _now()
            updated = connection.execute(
                """UPDATE scans SET status = 'running', started_at = ?, worker_id = ?
                   WHERE scan_id = ? AND status = 'queued'""",
                (started_at, worker_id, row["scan_id"]),
            )
            if updated.rowcount != 1:
                connection.rollback()
                return None
            claimed = connection.execute(
                "SELECT * FROM scans WHERE scan_id = ?", (row["scan_id"],)
            ).fetchone()
            self._write_audit(
                connection, claimed["tenant_id"], worker_id, "scan.claimed",
                "scan", claimed["scan_id"], {"worker_id": worker_id},
            )
            connection.commit()
            return self._scan_dict(claimed)

    def complete_scan(self, tenant_id: str, scan_id: str, summary: dict) -> dict:
        tenant_id = _validate_identifier(tenant_id, "tenant ID")
        if not isinstance(summary, dict) or set(summary) - _SUMMARY_FIELDS:
            raise ValueError("Scan summary contains unsupported fields.")
        normalized = {}
        for field in _SUMMARY_FIELDS:
            value = summary.get(field, 0)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"Invalid scan summary count: {field}.")
            normalized[field] = value
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                """UPDATE scans SET status = 'succeeded', completed_at = ?, summary_json = ?
                   WHERE scan_id = ? AND tenant_id = ? AND status = 'running'""",
                (_now(), json.dumps(normalized, sort_keys=True), scan_id, tenant_id),
            )
            if updated.rowcount != 1:
                connection.rollback()
                raise InvalidTransition("Only a running scan owned by this tenant can succeed.")
            row = connection.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            self._write_audit(
                connection, tenant_id, row["worker_id"] or "system", "scan.succeeded",
                "scan", scan_id, normalized,
            )
            connection.commit()
            return self._scan_dict(row)

    def fail_scan(self, tenant_id: str, scan_id: str, error_code: str) -> dict:
        tenant_id = _validate_identifier(tenant_id, "tenant ID")
        if not isinstance(error_code, str) or not _ERROR_CODE.fullmatch(error_code):
            raise ValueError("Invalid scan error code.")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                """UPDATE scans SET status = 'failed', completed_at = ?, error_code = ?
                   WHERE scan_id = ? AND tenant_id = ? AND status = 'running'""",
                (_now(), error_code, scan_id, tenant_id),
            )
            if updated.rowcount != 1:
                connection.rollback()
                raise InvalidTransition("Only a running scan owned by this tenant can fail.")
            row = connection.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            self._write_audit(
                connection, tenant_id, row["worker_id"] or "system", "scan.failed",
                "scan", scan_id, {"error_code": error_code},
            )
            connection.commit()
            return self._scan_dict(row)

    def cancel_scan(self, tenant_id: str, scan_id: str, actor_id: str = "system") -> dict:
        tenant_id = _validate_identifier(tenant_id, "tenant ID")
        actor_id = _validate_identifier(actor_id, "actor ID")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            updated = connection.execute(
                """UPDATE scans SET status = 'cancelled', completed_at = ?
                   WHERE scan_id = ? AND tenant_id = ? AND status IN ('queued', 'running')""",
                (_now(), scan_id, tenant_id),
            )
            if updated.rowcount != 1:
                connection.rollback()
                raise InvalidTransition("Only a queued or running scan owned by this tenant can be cancelled.")
            row = connection.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            self._write_audit(
                connection, tenant_id, actor_id, "scan.cancelled",
                "scan", scan_id, {"previous_worker_id": row["worker_id"]},
            )
            connection.commit()
            return self._scan_dict(row)

    def get_scan(self, tenant_id: str, scan_id: str) -> dict:
        tenant_id = _validate_identifier(tenant_id, "tenant ID")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM scans WHERE scan_id = ? AND tenant_id = ?",
                (scan_id, tenant_id),
            ).fetchone()
        if row is None:
            raise LookupError("Scan was not found.")
        return self._scan_dict(row)

    @staticmethod
    def _scan_dict(row: sqlite3.Row) -> dict:
        return {
            "scan_id": row["scan_id"],
            "tenant_id": row["tenant_id"],
            "repository_id": row["repository_id"],
            "profile": row["profile"],
            "baseline_id": row["baseline_id"],
            "status": row["status"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "completed_at": row["completed_at"],
            "worker_id": row["worker_id"],
            "summary": json.loads(row["summary_json"]) if row["summary_json"] else None,
            "error_code": row["error_code"],
        }
