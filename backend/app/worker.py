"""Database-backed scan worker. Run as a separate, restricted container."""
from __future__ import annotations

import os
import socket
import time
import uuid
from datetime import datetime, timezone

from sqlalchemy import select, update

from .db import SessionLocal, init_db
from .models import AuditEvent, Scan, now_utc
from .scanner import run_passive_assessment

WORKER_ID = f"{socket.gethostname()}:{uuid.uuid4().hex[:12]}"
POLL_SECONDS = max(1, int(os.getenv("WORKER_POLL_SECONDS", "2")))
MAX_ATTEMPTS = 2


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
        hostname = scan.hostname

    try:
        result = run_passive_assessment(hostname)
    except Exception as exc:
        with SessionLocal() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.worker_id != WORKER_ID:
                return
            if scan.cancel_requested:
                scan.status = "cancelled"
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
    init_db()
    while True:
        scan_id = claim_next_scan()
        if scan_id is None:
            time.sleep(POLL_SECONDS)
            continue
        process_scan(scan_id)


if __name__ == "__main__":
    run_forever()
