from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .ai import ask_copilot
from .scanner import run_passive_assessment
from .security import (
    TargetChallenge,
    issue_challenge,
    normalize_hostname,
    resolve_public_addresses,
    verify_dns_challenge,
)

app = FastAPI(
    title="Ethical Hacking AI API",
    version="0.2.0",
    description="Defensive, ownership-verified, passive web security assessments.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

challenges: dict[str, TargetChallenge] = {}
verified_targets: set[str] = set()
scans: dict[str, dict] = {}


class TargetRequest(BaseModel):
    hostname: str = Field(min_length=3, max_length=253)


class ScanRequest(BaseModel):
    hostname: str = Field(min_length=3, max_length=253)


class CopilotRequest(BaseModel):
    question: str = Field(min_length=2, max_length=4000)
    scan_result: dict | None = None


def execute_scan(scan_id: str, hostname: str) -> None:
    try:
        result = run_passive_assessment(hostname)
        scans[scan_id] = {"id": scan_id, "status": "completed", "result": result}
    except Exception as exc:
        scans[scan_id] = {
            "id": scan_id,
            "hostname": hostname,
            "status": "failed",
            "error": type(exc).__name__,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }


@app.get("/health")
def health():
    return {"status": "ok", "service": "ethical-hacking-ai-api", "version": "0.2.0"}


@app.get("/api/copilot/status")
def copilot_status():
    import os
    return {"configured": bool(os.getenv("AI_API_KEY", "").strip())}


@app.post("/api/copilot/chat")
async def copilot_chat(payload: CopilotRequest):
    try:
        answer = await ask_copilot(payload.question.strip(), payload.scan_result)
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


@app.post("/api/targets/challenge")
def create_target_challenge(payload: TargetRequest):
    try:
        hostname = normalize_hostname(payload.hostname)
        resolve_public_addresses(hostname)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    challenge = issue_challenge(hostname)
    challenges[hostname] = challenge
    return {
        "hostname": hostname,
        "record_type": "TXT",
        "record_name": challenge.record_name,
        "record_value": challenge.token,
        "instructions": f"Publish this TXT record, then verify ownership of {hostname}.",
    }


@app.post("/api/targets/verify")
def verify_target(payload: TargetRequest):
    try:
        hostname = normalize_hostname(payload.hostname)
        resolve_public_addresses(hostname)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    challenge = challenges.get(hostname)
    if not challenge:
        raise HTTPException(status_code=404, detail="Create a DNS verification challenge first.")
    if not verify_dns_challenge(challenge):
        raise HTTPException(status_code=403, detail="DNS TXT ownership proof was not found.")
    verified_targets.add(hostname)
    del challenges[hostname]
    return {"hostname": hostname, "verified": True}


@app.post("/api/scans", status_code=202)
def start_scan(payload: ScanRequest, background_tasks: BackgroundTasks):
    try:
        hostname = normalize_hostname(payload.hostname)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if hostname not in verified_targets:
        raise HTTPException(status_code=403, detail="Verify domain ownership before scanning.")
    scan_id = str(uuid.uuid4())
    scans[scan_id] = {
        "id": scan_id,
        "hostname": hostname,
        "status": "queued",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    background_tasks.add_task(execute_scan, scan_id, hostname)
    return {"id": scan_id, "status": "queued"}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    scan = scans.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan
