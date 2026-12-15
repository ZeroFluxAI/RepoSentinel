from concurrent.futures import ThreadPoolExecutor

import pytest

from reposentinel.job_store import InvalidTransition, ScanJobStore


def _store(tmp_path):
    store = ScanJobStore(tmp_path / "state" / "jobs.sqlite3")
    store.register_repository(
        tenant_id="tenant-a",
        repository_id="repo-a",
        owner="ZeroFluxAI",
        name="RepoSentinel",
        default_branch="release/2026",
    )
    return store


def test_scan_job_lifecycle_and_tenant_scoped_reads(tmp_path):
    store = _store(tmp_path)
    queued = store.create_scan("tenant-a", "repo-a", profile="balanced")
    assert queued["status"] == "queued"
    running = store.claim_next_scan("worker-1")
    assert running["scan_id"] == queued["scan_id"]
    assert running["status"] == "running"
    completed = store.complete_scan("tenant-a", queued["scan_id"], {
        "finding_count": 4,
        "actionable_count": 2,
        "suppressed_count": 1,
        "baselined_count": 1,
    })
    assert completed["status"] == "succeeded"
    assert completed["summary"]["finding_count"] == 4
    assert store.get_scan("tenant-a", queued["scan_id"])["status"] == "succeeded"
    with pytest.raises(LookupError):
        store.get_scan("tenant-b", queued["scan_id"])
    with pytest.raises(InvalidTransition):
        store.complete_scan("tenant-a", queued["scan_id"], {"finding_count": 0})


def test_scan_job_cancellation_and_failure_transitions(tmp_path):
    store = _store(tmp_path)
    queued = store.create_scan("tenant-a", "repo-a")
    assert store.cancel_scan("tenant-a", queued["scan_id"])["status"] == "cancelled"
    assert store.claim_next_scan("worker-1") is None

    another = store.create_scan("tenant-a", "repo-a")
    store.claim_next_scan("worker-2")
    failed = store.fail_scan("tenant-a", another["scan_id"], "scanner_timeout")
    assert failed["status"] == "failed"
    assert failed["error_code"] == "scanner_timeout"
    with pytest.raises(InvalidTransition):
        store.cancel_scan("tenant-a", another["scan_id"])


def test_idempotency_key_reuses_identical_scan_and_rejects_conflict(tmp_path):
    store = _store(tmp_path)
    first = store.create_scan("tenant-a", "repo-a", idempotency_key="request-123")
    repeated = store.create_scan("tenant-a", "repo-a", idempotency_key="request-123")
    assert repeated["scan_id"] == first["scan_id"]
    with pytest.raises(ValueError, match="different scan request"):
        store.create_scan(
            "tenant-a", "repo-a", profile="strict", idempotency_key="request-123"
        )


def test_baseline_profile_requires_baseline_and_repository_is_tenant_scoped(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(ValueError, match="baseline ID"):
        store.create_scan("tenant-a", "repo-a", profile="baseline")
    with pytest.raises(LookupError):
        store.create_scan("tenant-b", "repo-a")
    scan = store.create_scan("tenant-a", "repo-a", profile="baseline", baseline_id="baseline-1")
    assert scan["profile"] == "baseline"
    assert scan["baseline_id"] == "baseline-1"


def test_invalid_repository_inputs_and_unsafe_summary_fail_closed(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(ValueError):
        store.register_repository("tenant-a", "repo-b", "owner", "repo", provider="git")
    scan = store.create_scan("tenant-a", "repo-a")
    store.claim_next_scan("worker-1")
    with pytest.raises(ValueError):
        store.complete_scan("tenant-a", scan["scan_id"], {"finding_count": True})
    with pytest.raises(ValueError):
        store.fail_scan("tenant-a", scan["scan_id"], "scanner error with details")


def test_concurrent_workers_cannot_claim_the_same_scan(tmp_path):
    store = _store(tmp_path)
    queued = store.create_scan("tenant-a", "repo-a")
    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = list(pool.map(store.claim_next_scan, ["worker-a", "worker-b"]))
    claimed = [item for item in claims if item is not None]
    assert len(claimed) == 1
    assert claimed[0]["scan_id"] == queued["scan_id"]


def test_scan_lifecycle_writes_tenant_scoped_append_only_audit_events(tmp_path):
    import sqlite3

    store = _store(tmp_path)
    queued = store.create_scan(
        "tenant-a", "repo-a", idempotency_key="audit-request", actor_id="reviewer-1"
    )
    store.claim_next_scan("worker-9")
    store.complete_scan("tenant-a", queued["scan_id"], {"finding_count": 3})
    events = list(reversed(store.get_audit_events("tenant-a")))
    assert [event["action"] for event in events] == [
        "repository.registered",
        "scan.queued",
        "scan.claimed",
        "scan.succeeded",
    ]
    assert events[1]["actor_id"] == "reviewer-1"
    assert events[2]["actor_id"] == "worker-9"
    assert events[3]["details"]["finding_count"] == 3
    assert store.get_audit_events("tenant-b") == []

    with (
        sqlite3.connect(store.database_path) as connection,
        pytest.raises(sqlite3.IntegrityError, match="append-only"),
    ):
        connection.execute(
            "UPDATE audit_events SET action = 'tampered' WHERE event_id = 1"
        )


def test_audit_event_limit_is_bounded(tmp_path):
    store = _store(tmp_path)
    with pytest.raises(ValueError):
        store.get_audit_events("tenant-a", limit=0)
    with pytest.raises(ValueError):
        store.get_audit_events("tenant-a", limit=501)
