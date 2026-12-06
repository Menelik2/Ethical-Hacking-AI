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
       |-- AI Security Copilot (provider adapter; evidence-only context)
```

## Repository layout

- `frontend/` — Next.js App Router dashboard.
- `backend/app/` — FastAPI API, target verification, and passive scanner.
- `backend/tests/` — policy and scanner tests.
- `docs/ARCHITECTURE.md` — design decisions and roadmap.
- `docker-compose.yml` — local development services.

## Configure the AI Copilot\n\nCopy `backend/.env.example` to your local environment configuration and set `AI_API_KEY`. Optionally set `AI_BASE_URL` and `AI_MODEL` for an OpenAI-compatible provider. These values must be configured in the backend runtime only; never put provider keys in frontend variables or commit real secrets. See [AI Copilot setup](docs/AI_COPILOT.md).\n\n## Run locally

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

This is an early development foundation, not production-ready. Domain challenges, verified-target state, and scan results currently live in process memory. Add authentication, per-user authorization, durable PostgreSQL persistence, audit logging, rate limits, a durable job queue, secrets management, and isolated scan workers before public deployment. The AI Copilot requires a backend provider key and currently provides advisory explanations only.

See [Architecture](docs/ARCHITECTURE.md) and [Security policy](docs/SECURITY.md).
