# Ethical Hacking AI

Ethical Hacking AI is a defensive security workspace for developers, learners, and authorized security teams.

| What you want to check | Where to start |
| --- | --- |
| A local project for risky source patterns and published dependency advisories | [Project Scanner](#project-scanner) |
| A website you control for TLS, response headers, cookies, and other observable security indicators | [Verified website assessments](#verified-website-assessments) |

## Project Scanner

Use Node.js 20 (the version used in CI) and npm. From a checkout of this repository, start the frontend:

```bash
cd frontend
npm install
npm run dev
```

1. Open [http://localhost:3000/project-scan](http://localhost:3000/project-scan), or choose **Open Project Scanner** on the dashboard sign-in page.
2. Choose a project folder or individual files. Local checks run in your browser and require no account or backend.
3. Open **Scan checks** to search the 57 source and configuration checks, select individual checks or the visible checks in a category, or keep the default selection. Optionally enable **Check published dependency advisories**, then select **Run scan**.
4. Review findings by severity. Source findings include file and line locations with remediation guidance. Use **Export JSON** to save the report, **Export SARIF** for compatible code-scanning tools, or **Cancel scan** to stop and review partial results.

### What it checks

| Check | Coverage |
| --- | --- |
| Source and configuration | Private keys, possible hardcoded credentials and service tokens, disabled TLS verification, selected risky JavaScript and Python calls, and Python debug mode |
| Containers and deployment | Dockerfile hardening, privileged containers, host namespaces and mounts, and privilege escalation |
| CI and infrastructure | GitHub Actions permissions and action references, Terraform public exposure settings, registry TLS settings, and NGINX configuration |
| Browser security | Insecure resource URLs, permissive CSP directives, iframe sandbox options, and selected JavaScript DOM and storage APIs |
| npm advisories | `package-lock.json` and `npm-shrinkwrap.json` |
| pnpm advisories | `pnpm-lock.yaml` versions 5, 6, and 9 |
| Python advisories | Exact version pins in `requirements*.txt` |

Source contents stay in your browser, and reports omit matched credential values. SARIF 2.1.0 includes rule IDs, file locations, and remediation guidance. Select the repository root folder to preserve repository-relative paths for code review. If you enable advisory lookup, the browser sends package names, versions, and ecosystems to [OSV](https://osv.dev/). Reports include advisory IDs and lookup coverage.

Each run examines up to 2,500 supported files, with limits of 2 MB per file and 100 MB total. Dependency lookup checks up to 3,000 unique package versions. Common dependency and build directories are skipped. Open **File and check coverage** to see how many files each enabled check inspected and why files were skipped. The JSON export includes the same counts. Coverage notes flag incomplete advisory lookups. Source findings are heuristic and need manual review in context.

## Function Reviewer

Open [the Function Reviewer](http://localhost:3000/code-review) from Project Scanner and paste a JavaScript, TypeScript, JSX, or TSX snippet. It parses up to 100,000 characters locally and reports selected risks and logic errors, including async callbacks passed to `forEach`, assignments in conditions, returns in `finally`, raw HTML insertion, and disabled TLS verification. Select a finding’s line to highlight it in the editor, or export finding metadata as JSON. The checks are syntax-based and need review in context.

## Verified website assessments

Start the [backend services](#run-locally) and frontend, then open [http://localhost:3000](http://localhost:3000). Sign in, open **Verified URL Inspector**, and paste a public HTTPS page URL. If the domain is new, publish the DNS TXT record shown in the dashboard and verify ownership. A full URL inspects only that page. Enter a bare hostname to run the bounded site assessment, which also inventories a discovered OpenAPI specification. Review coverage and findings in scan history when the worker finishes. Expand a finding to see the evidence and remediation. Use a direct URL on HTTPS port 443 without credentials, query parameters, or fragments. URL inspections make one request to the submitted page, with redirects and links outside the inspection. Passive findings cover unavailable and failing pages, HTML framing policy, cookie attributes and shared caching, and password form configuration.

## HackerOne report drafts

Open [the report workspace](http://localhost:3000/bug-report) to document your own evidence. From the signed-in dashboard, choose **New report draft** or expand a verified website finding and choose **Draft HackerOne report** to bring over its observation and remediation. Add the program name, affected asset, steps you performed, and impact you confirmed. Review the program scope and remove sensitive data before submitting.

Open **HTTP response evidence tools** to review a captured response or compare two captured responses. The browser checks the supplied headers locally and can add observations to the draft. The summary omits raw header values and response bodies. It describes the samples you supplied, so record the actual test context and confirmed impact separately.

The workspace offers common-secret redaction, a Markdown preview, and copy and download actions. Review the draft manually because automatic redaction covers common patterns. Draft edits stay in the browser tab until you leave or close the editor. Submit the reviewed report through the program's authorized reporting channel.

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

- `frontend/` — Next.js App Router dashboard and browser-based Project Scanner.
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

### Standalone API for development

Use Docker Compose as described under [Accounts and database](#accounts-and-database) to run the API and scan worker together. To run the API separately for development:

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

Completed website scans can be exported as PDF through `GET /api/scans/{scan_id}/report.pdf` or as JSON through `GET /api/scans/{scan_id}/report.json`. Both endpoints verify scan ownership and record report downloads. Reports include observed pages and coverage metadata. Findings are indicators, not proof of exploitability or absence of vulnerabilities. The crawler is intentionally bounded (12 pages by default, maximum 25) and does not test authenticated routes, business logic, authorization boundaries, or injection vulnerabilities. API security-spec observations are declarative only; they do not establish whether live API authorization is enforced.

## API request limits

The API uses database-backed fixed-window quotas shared across API instances: account registration (5 per source IP/hour), login (8 per source IP and normalized email/15 minutes), domain challenges (10/account/hour), scans (10/account/hour), and AI Copilot requests (30/account/hour). Exceeded quotas return HTTP 429 with a `Retry-After` header. The rate-limit keys are HMACed with the server JWT secret; the raw email/IP combination is not stored in the rate-limit table.

## Scan queue and cancellation

`POST /api/scans` stores a queued job; the separate worker claims it from PostgreSQL and updates its status to `running`, `completed`, `failed`, or `cancelled`. Use `POST /api/scans/{scan_id}/cancel` to cancel a queued job immediately or request cooperative cancellation of a running check. `GET /api/scans/{scan_id}` includes `attempt_count` and `cancel_requested`. The worker retries an unexpected execution exception once. A periodic lease-recovery pass requeues scans abandoned by a crashed worker and marks jobs failed after the retry budget is exhausted; the lease timeout defaults to 10 minutes (`WORKER_STALE_CLAIM_SECONDS`). PostgreSQL is required for the multi-process Docker Compose queue; local SQLite remains intended for API/test development unless a worker is deliberately run against the same database file.
