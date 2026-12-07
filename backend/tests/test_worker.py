from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import AuditEvent, Scan, User
from app import worker


def make_session_factory():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


def seed_scan(factory, *, cancel_requested=False):
    with factory() as db:
        user = User(email="worker@example.org", password_hash="not-used", workspace_mode="beginner")
        db.add(user)
        db.flush()
        scan = Scan(
            id="worker-scan-id",
            user_id=user.id,
            hostname="example.org",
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
    seed_scan(factory)
    monkeypatch.setattr(worker, "SessionLocal", factory)
    monkeypatch.setattr(worker, "run_passive_assessment", lambda hostname: {
        "hostname": hostname,
        "findings": [{"id": "HEADER-CSP"}],
    })

    assert worker.claim_next_scan() == "worker-scan-id"
    worker.process_scan("worker-scan-id")

    with factory() as db:
        scan = db.get(Scan, "worker-scan-id")
        assert scan.status == "completed"
        assert scan.result_json["hostname"] == "example.org"
        events = db.scalars(select(AuditEvent)).all()
        assert [event.event_type for event in events] == ["scan.completed"]


def test_worker_honors_cancellation_after_bounded_check(monkeypatch):
    factory = make_session_factory()
    seed_scan(factory)
    monkeypatch.setattr(worker, "SessionLocal", factory)

    def assessment_finishes(hostname):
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
