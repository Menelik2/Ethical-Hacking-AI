# Ethical Hacking AI

A defensive web-security platform for learners and authorized security professionals. The current milestone provides a dark dashboard, a FastAPI service, DNS-based domain ownership verification, and bounded non-destructive web application assessment.

## Safety model

- Only assess domains after the user proves control by publishing a unique DNS TXT record.
- Resolve and validate every destination IP; reject loopback, private, link-local, multicast, reserved, and unspecified addresses.
- Do not follow redirects during the initial assessment.
- The current web assessment uses bounded same-origin HTTPS GET crawling, TLS metadata, response security headers, observed cookie attributes, CORS response headers, CSP directives, mixed-content references, passive form metadata, and discovery of common OpenAPI/Swagger JSON specifications. Discovered API schemas are inventoried but their operations are never invoked. It never submits forms, attempts authentication, follows redirects, or sends exploit payloads.
- Run scans through a separate database-backed worker; restrict worker egress to verified public HTTPS destinations before public deployment.

## Architecture

```text
Next.js web client
       | HTTPS / JSON
FastAPI application
       |-- Domain verification service (DNS TXT challenge)
       |-- Target policy / public-IP validation
       |-- Durable scan queue (PostgreSQL)
       |-- Separate worker process (bounded HTTPS GET crawl)
       |-- Scan result store
       |-- AI Security Copilot (provider adapter; evidence-only context)
```

## Repository layout

- `frontend/` — Next.js App Router dashboard.
- `backend/app/` — FastAPI API, target verification, and passive scanner.
- `backend/tests/` — policy and scanner tests.
- `docs/ARCHITECTURE.md` — design decisions and roadmap.
- `docker-compose.yml` — local development services.

## Configure the AI Copilot

Copy `backend/.env.example` to your local environment configuration and set `AI_API_KEY`. Optionally set `AI_BASE_URL` and `AI_MODEL` for an OpenAI-compatible provider. These values must be configured in the backend runtime only; never put provider keys in frontend variables or commit real secrets. See [AI Copilot setup](docs/AI_COPILOT.md).

## Accounts and database

The API now supports email/password registration and login. Passwords are hashed with Argon2; browser sessions use HttpOnly cookies. Each account owns its verified domains and scan history. Choose Beginner or Professional workspace mode during registration.

For local PostgreSQL development, copy `backend/.env.example` to the repository root as `.env` for Docker Compose (or to `backend/.env` when running the API directly), then replace `JWT_SECRET` with a generated secret (`python -c "import secrets; print(secrets.token_urlsafe(48))"`) and set a strong `POSTGRES_PASSWORD`. Run `docker compose up --build` to start PostgreSQL, the API, the isolated scan worker, and its restricted egress proxy; start the frontend separately with `npm run dev`. Set `COOKIE_SECURE=true` only when serving the API over HTTPS.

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

Set `NEXT_PUBLIC_API_URL=http://localhost:8000` in `frontend/.env.local` if needed; use the same hostname (`localhost`) in the frontend URL and API URL so browser session cookies work.

## Current status

This is an early development foundation, not production-ready. Accounts, DNS challenges, verified domains, and scan history are persisted; PostgreSQL is supported. Scan jobs are persisted in PostgreSQL and claimed by a separate worker process. The worker container drops Linux capabilities, uses a read-only root filesystem, has no API listener, and has CPU, memory, and process-count limits. It is attached only to an internal Docker network; all target HTTPS traffic must pass through a separate CONNECT proxy that permits port 443, rejects non-public DNS answers, and pins the upstream connection to a validated public IP. Scanner connections are pinned to validated public IP addresses, use HTTPS port 443 only, do not follow redirects, and have bounded socket timeouts. Running scans can be cancelled cooperatively after the bounded passive check returns. Remaining pre-production work includes host-level firewalling of the proxy's own egress, stronger sandboxing, account recovery, backups, and monitoring. The worker itself has no direct external network route; the proxy is the only container with outbound network access for scans. The AI Copilot requires a backend provider key and currently provides advisory explanations only.

See [Architecture](docs/ARCHITECTURE.md) and [Security policy](docs/SECURITY.md).


## Migrations, audit trail and reports

The API applies Alembic migrations at startup; Compose waits for the API health check before starting the worker. Legacy create-all databases receive any missing baseline tables, are stamped at the pre-queue migration baseline, and then receive the queue migration. A persistent audit trail records account registration/login/logout, domain verification, Copilot requests, scan lifecycle, and report downloads. Signed-in users can inspect their own recent events at `GET /api/audit/me`.

Completed scans can be exported as PDF at `GET /api/scans/{scan_id}/report.pdf` and `GET /api/scans/{scan_id}/report.json`. The endpoint verifies scan ownership and records report downloads. Reports include observed pages and coverage metadata. Findings are indicators, not proof of exploitability or absence of vulnerabilities. The crawler is intentionally bounded (12 pages by default, maximum 25) and does not test authenticated routes, business logic, authorization boundaries, or injection vulnerabilities. API security-spec observations are declarative only; they do not establish whether live API authorization is enforced.


## API request limits

The API uses database-backed fixed-window quotas shared across API instances: account registration (5 per source IP/hour), login (8 per source IP and normalized email/15 minutes), domain challenges (10/account/hour), scans (10/account/hour), and AI Copilot requests (30/account/hour). Exceeded quotas return HTTP 429 with a `Retry-After` header. The rate-limit keys are HMACed with the server JWT secret; the raw email/IP combination is not stored in the rate-limit table.


## Scan queue and cancellation

`POST /api/scans` stores a queued job; the separate worker claims it from PostgreSQL and updates its status to `running`, `completed`, `failed`, or `cancelled`. Use `POST /api/scans/{scan_id}/cancel` to cancel a queued job immediately or request cooperative cancellation of a running check. `GET /api/scans/{scan_id}` includes `attempt_count` and `cancel_requested`. The worker retries an unexpected execution exception once. A periodic lease-recovery pass requeues scans abandoned by a crashed worker and marks jobs failed after the retry budget is exhausted; the lease timeout defaults to 10 minutes (`WORKER_STALE_CLAIM_SECONDS`). PostgreSQL is required for the multi-process Docker Compose queue; local SQLite remains intended for API/test development unless a worker is deliberately run against the same database file.

## Project Scanner

Open `/project-scan` from the web client to scan a local project folder or a selection of files. The scanner reports heuristic findings with file locations and remediation guidance. Source contents stay in the browser, and reports omit matched values. Use the results filter to review findings and export a JSON report.

Enable the optional OSV lookup to check npm lockfiles and shrinkwrap files, pnpm lockfiles (versions 5, 6, and 9), and exact pins in Python requirements files. The browser sends package names and versions to OSV and reports advisory IDs and lookup coverage. Local checks work without the FastAPI service. The scanner examines up to 2,500 supported files of at most 2 MB each, with a 100 MB total source limit, and checks up to 3,000 unique package versions per run.

You can cancel a scan and export the partial results. Coverage notes identify scan limits and incomplete advisory lookups.
