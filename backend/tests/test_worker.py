from datetime import timedelta

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import AuditEvent, Scan, User, now_utc
from app import worker


def make_session_factory():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


def seed_scan(factory, *, cancel_requested=False, entry_path=None):
    with factory() as db:
        user = User(email="worker@example.org", password_hash="not-used", workspace_mode="beginner")
        db.add(user)
        db.flush()
        scan = Scan(
            id="worker-scan-id",
            user_id=user.id,
            hostname="example.org",
            entry_path=entry_path,
            status="queued",
            cancel_requested=cancel_requested,
        )
        db.add(scan)
        db.commit()


def test_worker_claims_each_queued_scan_once(monkeypatch):
    factory = make_session_factory()
    seed_scan(factory)
    monkeypatch.setattr(worker, "SessionLocal", factory)

    assert worker.claim_next_scan() == "worker-scan-id"
    assert worker.claim_next_scan() is None
    with factory() as db:
        scan = db.get(Scan, "worker-scan-id")
        assert scan.status == "running"
        assert scan.worker_id == worker.WORKER_ID
        assert scan.attempt_count == 1


def test_worker_persists_result_and_audit_event(monkeypatch):
    factory = make_session_factory()
    seed_scan(factory, entry_path="/docs")
    monkeypatch.setattr(worker, "SessionLocal", factory)
    monkeypatch.setattr(worker, "run_passive_assessment", lambda hostname, *, entry_path: {
        "hostname": hostname,
        "entry_path": entry_path,
        "findings": [{"id": "HEADER-CSP"}],
    })

    assert worker.claim_next_scan() == "worker-scan-id"
    worker.process_scan("worker-scan-id")

    with factory() as db:
        scan = db.get(Scan, "worker-scan-id")
        assert scan.status == "completed"
        assert scan.result_json["hostname"] == "example.org"
        assert scan.result_json["entry_path"] == "/docs"
        events = db.scalars(select(AuditEvent)).all()
        assert [event.event_type for event in events] == ["scan.completed"]


def test_worker_honors_cancellation_after_bounded_check(monkeypatch):
    factory = make_session_factory()
    seed_scan(factory)
    monkeypatch.setattr(worker, "SessionLocal", factory)

    def assessment_finishes(hostname, *, entry_path):
        assert entry_path is None
        with factory() as db:
            scan = db.get(Scan, "worker-scan-id")
            scan.cancel_requested = True
            db.commit()
        return {"findings": []}

    monkeypatch.setattr(worker, "run_passive_assessment", assessment_finishes)

    assert worker.claim_next_scan() == "worker-scan-id"
    worker.process_scan("worker-scan-id")

    with factory() as db:
        scan = db.get(Scan, "worker-scan-id")
        assert scan.status == "cancelled"
        assert scan.result_json is None



def test_recovery_requeues_expired_worker_lease(monkeypatch):
    factory = make_session_factory()
    seed_scan(factory)
    with factory() as db:
        scan = db.get(Scan, "worker-scan-id")
        scan.status = "running"
        scan.worker_id = "dead-worker"
        scan.claimed_at = now_utc() - timedelta(hours=1)
        scan.attempt_count = 1
        db.commit()
    monkeypatch.setattr(worker, "SessionLocal", factory)
    monkeypatch.setattr(worker, "STALE_CLAIM_SECONDS", 60)

    assert worker.recover_stale_scans() == 1
    with factory() as db:
        scan = db.get(Scan, "worker-scan-id")
        assert scan.status == "queued"
        assert scan.worker_id is None
        assert scan.claimed_at is None
        assert db.scalar(select(AuditEvent.event_type)) == "scan.worker_lease_expired"


def test_recovery_fails_scan_after_attempt_limit(monkeypatch):
    factory = make_session_factory()
    seed_scan(factory)
    with factory() as db:
        scan = db.get(Scan, "worker-scan-id")
        scan.status = "running"
        scan.worker_id = "dead-worker"
        scan.claimed_at = now_utc() - timedelta(hours=1)
        scan.attempt_count = worker.MAX_ATTEMPTS
        db.commit()
    monkeypatch.setattr(worker, "SessionLocal", factory)
    monkeypatch.setattr(worker, "STALE_CLAIM_SECONDS", 60)

    assert worker.recover_stale_scans() == 1
    with factory() as db:
        scan = db.get(Scan, "worker-scan-id")
        assert scan.status == "failed"
        assert scan.error == "Worker lease expired"
        assert scan.completed_at is not None
