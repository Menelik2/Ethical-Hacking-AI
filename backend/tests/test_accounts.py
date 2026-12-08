import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ.setdefault("JWT_SECRET", "test-secret-that-is-at-least-thirty-two-characters-long")

from app.db import Base, get_db
from app.main import app
from app.models import Scan, User, VerifiedDomain

engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


@pytest.fixture
def client():
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)


def register(client, email):
    return client.post("/api/auth/register", json={
        "email": email,
        "password": "Correct-Horse-Battery-42",
        "workspace_mode": "beginner",
    })


def test_register_cookie_and_authenticated_profile(client):
    response = register(client, "learner@example.org")
    assert response.status_code == 201
    assert response.json()["user"]["workspace_mode"] == "beginner"
    assert "ehai_session" in response.cookies
    assert response.headers.get("set-cookie", "").lower().find("httponly") >= 0
    assert client.get("/api/auth/me").json()["email"] == "learner@example.org"


def test_duplicate_email_is_rejected(client):
    assert register(client, "same@example.org").status_code == 201
    assert register(client, "SAME@example.org").status_code == 409


def test_login_and_logout(client):
    register(client, "login@example.org")
    client.post("/api/auth/logout")
    response = client.post("/api/auth/login", json={
        "email": "login@example.org",
        "password": "Correct-Horse-Battery-42",
    })
    assert response.status_code == 200
    assert client.get("/api/auth/me").status_code == 200
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401


def test_users_cannot_read_another_users_scan(client):
    first = register(client, "first@example.org")
    assert first.status_code == 201
    with TestingSessionLocal() as db:
        owner = db.query(User).filter_by(email="first@example.org").one()
        db.add(Scan(id="owned-scan-id", user_id=owner.id, hostname="example.org", status="completed"))
        db.commit()

    register(client, "second@example.org")
    response = client.get("/api/scans/owned-scan-id")
    assert response.status_code == 404


def test_unapproved_browser_origin_is_rejected(client):
    response = client.post(
        "/api/auth/logout",
        headers={"Origin": "https://attacker.invalid"},
    )
    assert response.status_code == 403


def test_registration_is_audited_for_owner(client):
    response = register(client, "audit@example.org")
    assert response.status_code == 201
    events = client.get("/api/audit/me")
    assert events.status_code == 200
    assert any(item["event_type"] == "account.registered" for item in events.json())


def test_pdf_report_is_only_available_to_scan_owner(client):
    register(client, "report-owner@example.org")
    with TestingSessionLocal() as db:
        owner = db.query(User).filter_by(email="report-owner@example.org").one()
        db.add(Scan(
            id="report-scan-id",
            user_id=owner.id,
            hostname="example.org",
            status="completed",
            result_json={
                "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
                "website_checks": [{"id": "HEADER-CONTENT-SECURITY-POLICY", "status": "observed"}],
                "findings": [{"title": "Missing CSP", "severity": "High", "evidence": "Header absent", "remediation": "Add CSP"}],
            },
        ))
        db.commit()
    report = client.get("/api/scans/report-scan-id/report.pdf")
    assert report.status_code == 200
    assert report.headers["content-type"] == "application/pdf"
    assert report.content.startswith(b"%PDF")
    json_report = client.get("/api/scans/report-scan-id/report.json")
    assert json_report.status_code == 200
    assert json_report.json()["assessment"]["website_checks"][0]["status"] == "observed"
    assert any(item["event_type"] == "report.downloaded" for item in client.get("/api/audit/me").json())


def test_login_rate_limit_returns_retry_after(client):
    register(client, "rate-limit@example.org")
    for _ in range(8):
        response = client.post("/api/auth/login", json={
            "email": "rate-limit@example.org",
            "password": "incorrect-password",
        })
        assert response.status_code == 401
    limited = client.post("/api/auth/login", json={
        "email": "rate-limit@example.org",
        "password": "incorrect-password",
    })
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) > 0


def test_url_inspection_requires_verification_and_persists_page_path(client):
    assert register(client, "url-owner@example.org").status_code == 201
    url = {"url": "https://example.org/docs/getting-started"}
    assert client.post("/api/scans", json=url).status_code == 403

    with TestingSessionLocal() as db:
        from sqlalchemy import select
        user = db.scalar(select(User).where(User.email == "url-owner@example.org"))
        db.add(VerifiedDomain(user_id=user.id, hostname="example.org"))
        db.commit()

    response = client.post("/api/scans", json=url)
    assert response.status_code == 202
    queued = response.json()
    assert queued["hostname"] == "example.org"
    assert queued["entry_path"] == "/docs/getting-started"
    assert client.get("/api/scans/" + queued["id"]).json()["entry_path"] == queued["entry_path"]
    assert client.get("/api/scans").json()[0]["entry_path"] == queued["entry_path"]
    assert client.post("/api/scans", json={"hostname": "example.org"}).json()["entry_path"] is None
    assert client.post("/api/scans", json={"url": "https://example.org/docs?query=fixture"}).status_code == 400
    assert client.post("/api/scans", json={"url": "https://other.example.org/docs"}).status_code == 403


def test_logout_revokes_only_the_authenticated_session(client):
    email = "logout-revocation@example.org"
    first_response = register(client, email)
    first_token = first_response.cookies["ehai_session"]
    second_response = client.post("/api/auth/login", json={"email": email, "password": "Correct-Horse-Battery-42"})
    second_token = second_response.cookies["ehai_session"]
    assert first_token != second_token

    first_session = {"Authorization": "Bearer " + first_token}
    second_session = {"Authorization": "Bearer " + second_token}
    assert client.get("/api/auth/me", headers=first_session).status_code == 200
    assert client.post("/api/auth/logout", headers=first_session).status_code == 200
    assert client.get("/api/auth/me", headers=first_session).status_code == 401
    assert client.get("/api/auth/me", headers=second_session).status_code == 200


def test_api_responses_protect_private_data_from_caches(client):
    assert client.get("/api/auth/me").headers["cache-control"] == "no-store"
    assert register(client, "cache@example.org").headers["cache-control"] == "no-store"
    assert client.get("/api/scans").headers["cache-control"] == "no-store"


def test_login_ip_quota_applies_across_accounts(client):
    for index in range(40):
        response = client.post("/api/auth/login", json={"email": f"unknown-{index}@example.org", "password": "fixture"})
        assert response.status_code == 401
    response = client.post("/api/auth/login", json={"email": "different@example.org", "password": "fixture"})
    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0


def test_login_account_quota_applies_across_source_addresses(client):
    credentials = {"email": "distributed@example.org", "password": "fixture"}
    for source in range(1, 4):
        with TestClient(app, client=(f"192.0.2.{source}", 12345)) as origin:
            for _ in range(8):
                assert origin.post("/api/auth/login", json=credentials).status_code == 401
    with TestClient(app, client=("192.0.2.4", 12345)) as origin:
        response = origin.post("/api/auth/login", json=credentials)
        assert response.status_code == 429
        assert int(response.headers["retry-after"]) > 0
