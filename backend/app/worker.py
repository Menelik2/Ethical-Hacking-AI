"""Database-backed scan worker. Run as a separate, restricted container."""
from __future__ import annotations

import os
import socket
import time
import uuid
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv

load_dotenv()

from sqlalchemy import select, update

from .db import SessionLocal
from .models import AuditEvent, Scan, now_utc
from .scanner import run_passive_assessment

WORKER_ID = f"{socket.gethostname()}:{uuid.uuid4().hex[:12]}"
POLL_SECONDS = max(1, int(os.getenv("WORKER_POLL_SECONDS", "2")))
MAX_ATTEMPTS = 2
STALE_CLAIM_SECONDS = max(60, int(os.getenv("WORKER_STALE_CLAIM_SECONDS", "600")))



def recover_stale_scans() -> int:
    """Release jobs whose worker lease expired; terminally fail exhausted jobs."""
    cutoff = now_utc() - timedelta(seconds=STALE_CLAIM_SECONDS)
    recovered = 0
    with SessionLocal() as db:
        stale = db.scalars(
            select(Scan).where(
                Scan.status == "running",
                Scan.claimed_at.is_not(None),
                Scan.claimed_at < cutoff,
            )
        ).all()
        for scan in stale:
            # Compare-and-set protects against a worker completing between
            # selection and update. A lease is deliberately much longer than
            # the scanner's bounded socket operations.
            next_status = (
                "cancelled" if scan.cancel_requested
                else "queued" if scan.attempt_count < MAX_ATTEMPTS
                else "failed"
            )
            changed = db.execute(
                update(Scan)
                .where(
                    Scan.id == scan.id,
                    Scan.status == "running",
                    Scan.claimed_at < cutoff,
                    Scan.worker_id == scan.worker_id,
                )
                .values(
                    status=next_status,
                    worker_id=None,
                    claimed_at=None,
                    completed_at=now_utc() if next_status in {"failed", "cancelled"} else None,
                    error="Worker lease expired" if next_status == "failed" else None,
                )
                .execution_options(synchronize_session=False)
            ).rowcount
            if changed:
                recovered += 1
                db.add(AuditEvent(
                    user_id=scan.user_id,
                    event_type="scan.worker_lease_expired",
                    resource_type="scan",
                    resource_id=scan.id,
                    details_json={"next_status": next_status, "attempt": scan.attempt_count},
                ))
        db.commit()
    return recovered


def claim_next_scan() -> str | None:
    """Claim one queued row using compare-and-set; safe across competing workers."""
    with SessionLocal() as db:
        candidate = db.scalar(
            select(Scan.id).where(Scan.status == "queued")
            .order_by(Scan.created_at.asc()).limit(1)
        )
        if candidate is None:
            return None
        claimed = db.execute(
            update(Scan)
            .where(Scan.id == candidate, Scan.status == "queued")
            .values(
                status="running",
                worker_id=WORKER_ID,
                claimed_at=now_utc(),
                attempt_count=Scan.attempt_count + 1,
            )
            .returning(Scan.id)
        ).scalar_one_or_none()
        db.commit()
        return claimed


def process_scan(scan_id: str) -> None:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status != "running" or scan.worker_id != WORKER_ID:
            return
        if scan.cancel_requested:
            scan.status = "cancelled"
            scan.completed_at = now_utc()
            scan.worker_id = None
            db.add(AuditEvent(user_id=scan.user_id, event_type="scan.cancelled",
                resource_type="scan", resource_id=scan.id, details_json={"stage": "before_execution"}))
            db.commit()
            return
        hostname, entry_path = scan.hostname, scan.entry_path

    try:
        result = run_passive_assessment(hostname, entry_path=entry_path)
    except Exception as exc:
        with SessionLocal() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.worker_id != WORKER_ID:
                return
            if scan.cancel_requested:
                scan.status = "cancelled"
                scan.completed_at = now_utc()
                event = "scan.cancelled"
            elif scan.attempt_count < MAX_ATTEMPTS:
                scan.status = "queued"
                event = "scan.retry_scheduled"
            else:
                scan.status = "failed"
                scan.error = type(exc).__name__
                scan.completed_at = now_utc()
                event = "scan.failed"
            scan.worker_id = None
            scan.claimed_at = None
            db.add(AuditEvent(user_id=scan.user_id, event_type=event,
                resource_type="scan", resource_id=scan.id,
                details_json={"attempt": scan.attempt_count, "error_type": type(exc).__name__}))
            db.commit()
        return

    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.worker_id != WORKER_ID:
            return
        scan.worker_id = None
        scan.claimed_at = None
        scan.completed_at = now_utc()
        if scan.cancel_requested:
            scan.status = "cancelled"
            event = "scan.cancelled"
            details = {"stage": "after_execution"}
        else:
            scan.status = "completed"
            scan.result_json = result
            event = "scan.completed"
            details = {"finding_count": len(result.get("findings", []))}
        db.add(AuditEvent(user_id=scan.user_id, event_type=event,
            resource_type="scan", resource_id=scan.id, details_json=details))
        db.commit()


def run_forever() -> None:
    while True:
        recover_stale_scans()
        scan_id = claim_next_scan()
        if scan_id is None:
            time.sleep(POLL_SECONDS)
            continue
        process_scan(scan_id)


if __name__ == "__main__":
    run_forever()
