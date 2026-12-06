# Ethical Hacking AI

A defensive web-security platform for learners and authorized security professionals. The first milestone provides a dark dashboard, a FastAPI service, DNS-based domain ownership verification, and non-invasive HTTPS/security-header assessment.

## Safety model

- Only assess domains after the user proves control by publishing a unique DNS TXT record.
- Resolve and validate every destination IP; reject loopback, private, link-local, multicast, reserved, and unspecified addresses.
- Do not follow redirects during the initial assessment.
- Initial checks are passive: HTTPS availability, TLS certificate metadata, and HTTP security headers. No exploit payloads, brute force, credential attacks, or destructive tests.
- Keep scan workers isolated and rate-limited before enabling any additional checks.

## Architecture

```text
Next.js web client
       | HTTPS / JSON
FastAPI application
       |-- Domain verification service (DNS TXT challenge)
       |-- Target policy / public-IP validation
       |-- Passive assessment engine (TLS + headers)
       |-- Scan result store (SQLite for local development)
       |-- AI explanation adapter (provider integration is a later milestone)
```

## Repository layout

- `frontend/` — Next.js App Router dashboard.
- `backend/app/` — FastAPI API, target verification, and passive scanner.
- `backend/tests/` — policy and scanner tests.
- `docs/ARCHITECTURE.md` — design decisions and roadmap.
- `docker-compose.yml` — local development services.

## Run locally

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Set `NEXT_PUBLIC_API_URL=http://127.0.0.1:8000` in `frontend/.env.local` if needed.

## Current status

This is the initial foundation, not a production-ready scanner. The local SQLite store and development CORS settings must be replaced/configured for deployment. Add authentication, per-user authorization, audit logging, a durable job queue, secrets management, and isolated scan workers before exposing it publicly.

See [Architecture](docs/ARCHITECTURE.md) and [Security policy](docs/SECURITY.md).
