from __future__ import annotations

import hashlib
import hmac
import io
import os
import re
import uuid
from datetime import datetime, timezone

import httpx
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.requests import Request
from pydantic import BaseModel, Field
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xml.sax.saxutils import escape as xml_escape
from sqlalchemy import case, delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

load_dotenv()

from .ai import ask_copilot
from .auth import (
    AuthenticatedSession, create_access_token, get_authenticated_session, get_current_user,
    hash_password, validate_auth_config, verify_password,
)
from .db import get_db, init_db
from .models import AuditEvent, DomainChallenge, RateLimitBucket, RevokedSession, Scan, User, VerifiedDomain, now_utc
from .security import issue_challenge, normalize_hostname, normalize_inspection_url, resolve_public_addresses, verify_dns_challenge

app = FastAPI(
    title="Ethical Hacking AI API",
    version="0.3.0",
    description="Defensive, ownership-verified, passive web security assessments.",
)

origins = [item.strip() for item in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if item.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

@app.middleware("http")
async def enforce_browser_origin(request: Request, call_next):
    origin = request.headers.get("origin")
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and origin and origin not in origins:
        response = JSONResponse(status_code=403, content={"detail": "Request origin is not allowed."})
    else:
        response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=12, max_length=128)
    workspace_mode: str = Field(default="beginner", pattern="^(beginner|professional)$")


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class TargetRequest(BaseModel):
    hostname: str = Field(min_length=3, max_length=253)


class ScanRequest(BaseModel):
    hostname: str | None = Field(default=None, min_length=3, max_length=253)
    url: str | None = Field(default=None, min_length=9, max_length=2309)


class CopilotRequest(BaseModel):
    question: str = Field(min_length=2, max_length=4000)
    scan_id: str | None = Field(default=None, max_length=36)


def enforce_rate_limit(db: Session, key: str, limit: int, window_seconds: int) -> None:
    now = int(datetime.now(timezone.utc).timestamp())
    window_start = (now // window_seconds) * window_seconds
    digest = hmac.new(os.environ["JWT_SECRET"].encode(), key.encode(), hashlib.sha256).hexdigest()
    values = {"key": digest, "window_start": window_start, "request_count": 1}
    if db.bind.dialect.name == "postgresql":
        statement = pg_insert(RateLimitBucket).values(**values)
    elif db.bind.dialect.name == "sqlite":
        statement = sqlite_insert(RateLimitBucket).values(**values)
    else:
        raise HTTPException(status_code=503, detail="Rate limiting is unavailable for this database.")
    statement = statement.on_conflict_do_update(
        index_elements=[RateLimitBucket.key],
        set_={
            "window_start": window_start,
            "request_count": case(
                (RateLimitBucket.window_start == window_start, RateLimitBucket.request_count + 1),
                else_=1,
            ),
        },
    ).returning(RateLimitBucket.request_count)
    count = db.scalar(statement)
    db.commit()
    if count is not None and count > limit:
        retry_after = max(1, window_start + window_seconds - now)
        raise HTTPException(status_code=429, detail="Too many requests. Please try again later.", headers={"Retry-After": str(retry_after)})


def record_audit(db: Session, user_id: int | None, event_type: str, resource_type: str | None = None, resource_id: str | None = None, details: dict | None = None) -> None:
    db.add(AuditEvent(
        user_id=user_id,
        event_type=event_type,
        resource_type=resource_type,
        resource_id=resource_id,
        details_json=details or {},
    ))


def public_user(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "workspace_mode": user.workspace_mode,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


@app.on_event("startup")
def startup() -> None:
    validate_auth_config()
    init_db()


@app.get("/health")
def health():
    return {"status": "ok", "service": "ethical-hacking-ai-api", "version": "0.3.0"}


@app.post("/api/auth/register", status_code=201)
def register(payload: RegisterRequest, response: Response, request: Request, db: Session = Depends(get_db)):
    enforce_rate_limit(db, f"register:{request.client.host if request.client else 'unknown'}", 5, 3600)
    email = payload.email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    user = User(email=email, password_hash=hash_password(payload.password), workspace_mode=payload.workspace_mode)
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit(db, user.id, "account.registered", "user", str(user.id))
    db.commit()
    token = create_access_token(user.id)
    response.set_cookie("ehai_session", token, httponly=True, secure=os.getenv("COOKIE_SECURE", "false").lower() == "true", samesite="lax", max_age=43200, path="/")
    return {"user": public_user(user)}


@app.post("/api/auth/login")
def login(payload: LoginRequest, response: Response, request: Request, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    client_ip = request.client.host if request.client else "unknown"
    enforce_rate_limit(db, f"login-ip:{client_ip}", 40, 900)
    enforce_rate_limit(db, f"login:{client_ip}:{email}", 8, 900)
    enforce_rate_limit(db, f"login-account:{email}", 24, 900)
    user = db.scalar(select(User).where(User.email == email))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    record_audit(db, user.id, "account.login", "user", str(user.id))
    db.commit()
    token = create_access_token(user.id)
    response.set_cookie("ehai_session", token, httponly=True, secure=os.getenv("COOKIE_SECURE", "false").lower() == "true", samesite="lax", max_age=43200, path="/")
    return {"user": public_user(user)}


@app.get("/api/auth/me")
def me(user: User = Depends(get_current_user)):
    return public_user(user)


@app.post("/api/auth/logout")
def logout(
    response: Response, session: AuthenticatedSession = Depends(get_authenticated_session), db: Session = Depends(get_db),
):
    now = int(datetime.now(timezone.utc).timestamp())
    db.execute(delete(RevokedSession).where(RevokedSession.expires_at <= now))
    insert = pg_insert if db.bind.dialect.name == "postgresql" else sqlite_insert
    revoke = insert(RevokedSession).values(digest=session.digest, expires_at=session.expires_at)
    db.execute(revoke.on_conflict_do_nothing(index_elements=[RevokedSession.digest]))
    record_audit(db, session.user.id, "account.logout", "user", str(session.user.id))
    db.commit()
    response.delete_cookie("ehai_session", path="/", httponly=True,
                           secure=os.getenv("COOKIE_SECURE", "false").lower() == "true", samesite="lax")
    return {"logged_out": True}


@app.get("/api/copilot/status")
def copilot_status(user: User = Depends(get_current_user)):
    return {"configured": bool(os.getenv("AI_API_KEY", "").strip())}


@app.post("/api/copilot/chat")
async def copilot_chat(
    payload: CopilotRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    enforce_rate_limit(db, f"copilot:{user.id}", 30, 3600)
    scan_result = None
    if payload.scan_id:
        scan = db.scalar(select(Scan).where(Scan.id == payload.scan_id, Scan.user_id == user.id))
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        if scan.status != "completed" or not scan.result_json:
            raise HTTPException(status_code=409, detail="That scan has no completed results yet.")
        scan_result = scan.result_json
    record_audit(db, user.id, "copilot.requested", "scan", payload.scan_id, {"question_length": len(payload.question.strip())})
    db.commit()
    try:
        answer = await ask_copilot(payload.question.strip(), scan_result)
        return {"answer": answer}
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in (401, 403):
            detail = "AI provider authentication failed. Check the backend API key."
        elif status == 429:
            detail = "AI provider rate limit reached. Try again shortly."
        else:
            detail = f"AI provider returned HTTP {status}."
        raise HTTPException(status_code=502, detail=detail) from exc
    except (httpx.TimeoutException, httpx.RequestError) as exc:
        raise HTTPException(status_code=502, detail="AI provider is temporarily unreachable.") from exc


@app.get("/api/targets")
def list_targets(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(VerifiedDomain).where(VerifiedDomain.user_id == user.id).order_by(VerifiedDomain.verified_at.desc())).all()
    return [{"hostname": row.hostname, "verified_at": row.verified_at.isoformat()} for row in rows]


@app.post("/api/targets/challenge")
def create_target_challenge(payload: TargetRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    enforce_rate_limit(db, f"challenge:{user.id}", 10, 3600)
    try:
        hostname = normalize_hostname(payload.hostname)
        resolve_public_addresses(hostname)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    challenge = issue_challenge(hostname)
    existing = db.scalar(select(DomainChallenge).where(DomainChallenge.user_id == user.id, DomainChallenge.hostname == hostname))
    if existing:
        existing.token = challenge.token
        existing.expires_at = int(datetime.now(timezone.utc).timestamp()) + 600
    else:
        db.add(DomainChallenge(
            user_id=user.id,
            hostname=hostname,
            token=challenge.token,
            expires_at=int(datetime.now(timezone.utc).timestamp()) + 600,
        ))
    db.commit()
    record_audit(db, user.id, "domain.challenge_created", "domain", hostname)
    db.commit()
    return {
        "hostname": hostname,
        "record_type": "TXT",
        "record_name": challenge.record_name,
        "record_value": challenge.token,
        "expires_in_seconds": 600,
        "instructions": f"Publish this TXT record, then verify ownership of {hostname}.",
    }


@app.post("/api/targets/verify")
def verify_target(payload: TargetRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        hostname = normalize_hostname(payload.hostname)
        resolve_public_addresses(hostname)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    challenge_row = db.scalar(select(DomainChallenge).where(
        DomainChallenge.user_id == user.id,
        DomainChallenge.hostname == hostname,
    ))
    if challenge_row is None:
        raise HTTPException(status_code=404, detail="Create a DNS verification challenge first.")
    if challenge_row.expires_at < int(datetime.now(timezone.utc).timestamp()):
        db.delete(challenge_row)
        db.commit()
        raise HTTPException(status_code=410, detail="DNS verification challenge expired. Create a new one.")
    from .security import TargetChallenge
    challenge = TargetChallenge(
        hostname=hostname,
        token=challenge_row.token,
        record_name=f"_ehai-verification.{hostname}",
    )
    if not verify_dns_challenge(challenge):
        raise HTTPException(status_code=403, detail="DNS TXT ownership proof was not found.")
    verified = db.scalar(select(VerifiedDomain).where(
        VerifiedDomain.user_id == user.id,
        VerifiedDomain.hostname == hostname,
    ))
    if verified is None:
        db.add(VerifiedDomain(user_id=user.id, hostname=hostname))
    db.delete(challenge_row)
    record_audit(db, user.id, "domain.verified", "domain", hostname)
    db.commit()
    return {"hostname": hostname, "verified": True}


@app.post("/api/scans", status_code=202)
def start_scan(
    payload: ScanRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if (payload.hostname is None) == (payload.url is None):
        raise HTTPException(status_code=400, detail="Provide either a hostname or an HTTPS page URL.")
    try:
        if payload.url is not None:
            hostname, entry_path = normalize_inspection_url(payload.url)
        else:
            hostname, entry_path = normalize_hostname(payload.hostname), None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    verified = db.scalar(select(VerifiedDomain).where(
        VerifiedDomain.user_id == user.id,
        VerifiedDomain.hostname == hostname,
    ))
    if verified is None:
        raise HTTPException(status_code=403, detail="Verify this domain under your account before scanning.")
    enforce_rate_limit(db, f"scan:{user.id}", 10, 3600)
    scan_id = str(uuid.uuid4())
    db.add(Scan(id=scan_id, user_id=user.id, hostname=hostname, entry_path=entry_path, status="queued"))
    record_audit(db, user.id, "scan.queued", "scan", scan_id, {"hostname": hostname})
    db.commit()
    return {"id": scan_id, "hostname": hostname, "entry_path": entry_path, "status": "queued"}


@app.get("/api/scans")
def list_scans(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Scan).where(Scan.user_id == user.id).order_by(Scan.created_at.desc()).limit(100)).all()
    return [{
        "id": row.id,
        "hostname": row.hostname,
        "entry_path": row.entry_path,
        "status": row.status,
        "attempt_count": row.attempt_count,
        "cancel_requested": row.cancel_requested,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "summary": row.result_json.get("summary") if row.result_json else None,
    } for row in rows]


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {
        "id": scan.id,
        "hostname": scan.hostname,
        "entry_path": scan.entry_path,
        "status": scan.status,
        "attempt_count": scan.attempt_count,
        "cancel_requested": scan.cancel_requested,
        "result": scan.result_json,
        "error": scan.error,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
    }

@app.post("/api/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status in {"completed", "failed", "cancelled"}:
        raise HTTPException(status_code=409, detail="This scan is already finished.")
    if scan.status == "queued":
        scan.status = "cancelled"
        scan.completed_at = now_utc()
        event_type = "scan.cancelled"
    else:
        scan.cancel_requested = True
        event_type = "scan.cancellation_requested"
    record_audit(db, user.id, event_type, "scan", scan_id)
    db.commit()
    return {"id": scan.id, "status": scan.status, "cancel_requested": scan.cancel_requested}

@app.get("/api/audit/me")
def list_my_audit_events(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.user_id == user.id)
        .order_by(AuditEvent.created_at.desc())
        .limit(100)
    ).all()
    return [{
        "id": row.id,
        "event_type": row.event_type,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "details": row.details_json,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    } for row in rows]



@app.get("/api/scans/{scan_id}/report.json")
def download_scan_json_report(scan_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status != "completed" or not scan.result_json:
        raise HTTPException(status_code=409, detail="A completed scan is required to create a report.")
    record_audit(db, user.id, "report.json_downloaded", "scan", scan_id)
    db.commit()
    return JSONResponse(
        content={
            "scan_id": scan.id,
            "hostname": scan.hostname,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "entry_path": scan.entry_path,
            "assessment": scan.result_json,
            "limitations": "Non-destructive assessment only. Findings require manual validation; this report is not proof that the target is vulnerability-free.",
        },
        headers={"Content-Disposition": f'attachment; filename="security-assessment-{scan_id}.json"'},
    )

@app.get("/api/scans/{scan_id}/report.pdf")
def download_scan_report(scan_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status != "completed" or not scan.result_json:
        raise HTTPException(status_code=409, detail="A completed scan is required to create a report.")

    result = scan.result_json
    buffer = io.BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, title=f"Security assessment - {scan.hostname}")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("Ethical Hacking AI — Security Assessment", styles["Title"]),
        Paragraph(f"Target: {xml_escape(scan.hostname + (scan.entry_path or ""))}", styles["Heading2"]),
        Paragraph(f"Assessment date: {scan.completed_at.isoformat() if scan.completed_at else 'Unknown'}", styles["Normal"]),
        Spacer(1, 14),
        Paragraph("Executive summary", styles["Heading2"]),
    ]
    summary = result.get("summary") or {}
    summary_rows = [["Metric", "Count"]] + [[key.title(), str(summary.get(key, 0))] for key in ("total", "critical", "high", "medium", "low")]
    summary_table = Table(summary_rows, hAlign="LEFT")
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183344")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#aab7c4")),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([summary_table, Spacer(1, 14)])
    crawl = result.get("crawl") or {}
    if crawl:
        story.append(Paragraph("Coverage", styles["Heading2"]))
        coverage_rows = [["Metric", "Value"]] + [
            ["Pages inspected", str(crawl.get("pages_inspected", 0))],
            ["Page limit", str(crawl.get("page_limit", 0))],
            ["Forms observed (not submitted)", str(crawl.get("forms_observed", 0))],
            ["Password forms observed", str(crawl.get("password_forms_observed", 0))],
            ["Mixed-content references", str(crawl.get("mixed_content_references", 0))],
            ["Crawl truncated", "Yes" if crawl.get("crawl_truncated") else "No"],
        ]
        coverage_table = Table(coverage_rows, hAlign="LEFT")
        coverage_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183344")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#aab7c4")),
            ("PADDING", (0, 0), (-1, -1), 7),
        ]))
        story.extend([coverage_table, Spacer(1, 14)])
    checks = result.get("website_checks") or []
    if checks:
        observed = sum(check["status"] == "observed" for check in checks)
        clear = sum(check["status"] == "clear" for check in checks)
        skipped = len(checks) - observed - clear
        story.append(Paragraph(
            f"Initial response checks: {observed} observed, {clear} no matching issue, {skipped} not evaluated.",
            styles["Normal"],
        ))
        story.append(Spacer(1, 14))
    api = result.get('api_inventory')
    if api:
        story.append(Paragraph('API inventory', styles['Heading2']))
        api_rows = [['Metric', 'Value'],
            ['Specification', str(result.get('api_spec_path', 'discovered'))],
            ['Specification version', str(api.get('version', 'unknown'))],
            ['Documented paths', str(api.get('path_count', 0))],
            ['Documented operations', str(api.get('operation_count', 0))],
            ['Declared security schemes', ', '.join(api.get('security_scheme_names', [])) or 'None'],
            ['Operations without declared security', str(api.get('operations_without_declared_security_count', 0))],
            ['External/non-HTTPS servers', ', '.join(api.get('external_or_non_https_servers', [])) or 'None']]
        api_table = Table(api_rows, hAlign='LEFT')
        api_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#183344')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#aab7c4')),
            ('PADDING', (0, 0), (-1, -1), 7),
        ]))
        story.extend([api_table, Spacer(1, 14)])
    story.append(Paragraph('Findings', styles['Heading2']))
    for finding in result.get("findings", [])[:100]:
        story.append(Paragraph(str(finding.get("title", "Finding"))[:300], styles["Heading3"]))
        story.append(Paragraph(f"Severity: {xml_escape(str(finding.get('severity', 'Unknown'))[:30])}", styles["Normal"]))
        story.append(Paragraph(f"Evidence: {xml_escape(str(finding.get('evidence', 'Not provided'))[:1000])}", styles["BodyText"]))
        story.append(Paragraph(f"Remediation: {xml_escape(str(finding.get('remediation', 'Review manually'))[:1000])}", styles["BodyText"]))
        story.append(Spacer(1, 8))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Scope: " + xml_escape(str(result.get("scope", "Bounded non-destructive assessment."))[:1500]) + " This report is not proof that the target is free of vulnerabilities.", styles["Italic"]))
    document.build(story)
    buffer.seek(0)
    record_audit(db, user.id, "report.downloaded", "scan", scan_id)
    db.commit()
    return StreamingResponse(buffer, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="security-assessment-{scan_id}.pdf"'
    })
