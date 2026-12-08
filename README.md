# Ethical Hacking AI

Ethical Hacking AI is a defensive security workspace for developers, learners, and authorized security teams.

| Tool | Install needed |
| --- | --- |
| [Project Scanner](#project-scanner) for local files and dependency advisories | Frontend |
| [Function Reviewer](#function-reviewer) for JavaScript and TypeScript snippets | Frontend |
| [HackerOne report drafts](#hackerone-report-drafts) and captured HTTP evidence | Frontend |
| [Configuration Auditor](#configuration-auditor) for network, database, and API configuration files | Frontend |
| [CVE Review](#cve-review) for imported dependency vulnerability reports | Frontend |
| [Verified URL Inspector](#verified-url-inspector) for a website you control | Full app |

## Install

### Clone the repository

Install Git, Node.js 20, and npm. Node.js 20 is the version used in CI.

```bash
git clone https://github.com/Menelik2/Ethical-Hacking-AI.git
cd Ethical-Hacking-AI
```

### Start the frontend

From the repository root, run these commands and keep the terminal open:

```bash
cd frontend
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). The [Project Scanner](http://localhost:3000/project-scan), [Function Reviewer](http://localhost:3000/code-review), and [HackerOne report editor](http://localhost:3000/bug-report) work without a server or account.

### Start the full app

For sign-in, saved assessments, and the Verified URL Inspector, also install Docker with Compose v2 and Python 3. In a second terminal at the repository root, create the local configuration on a fresh checkout:

```bash
cp backend/.env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48)); print(secrets.token_urlsafe(32))"
```

In the root `.env`, set `JWT_SECRET` to the first generated value and `POSTGRES_PASSWORD` to the second. Keep `COOKIE_SECURE=false` for local HTTP. On PowerShell, use `Copy-Item backend/.env.example .env` and `py -3` in place of `python3`.

```bash
docker compose up --build -d
docker compose ps
curl -fsS http://localhost:8000/health
```

Compose starts PostgreSQL, the FastAPI service, the scan worker, and its egress proxy. Wait for [the API health endpoint](http://localhost:8000/health) to return `"status":"ok"` and for the worker to be running. Use `localhost` in both the dashboard and API URLs so session cookies work. If you need to set the API URL explicitly, create `frontend/.env.local` with `NEXT_PUBLIC_API_URL=http://localhost:8000` and restart the frontend.

Open [the dashboard](http://localhost:3000) and create an account with a password of at least 12 characters. For startup or queue issues, check `docker compose logs --tail=50 api worker egress-proxy`. To stop, press Ctrl+C in the frontend terminal and run `docker compose down` from the repository root. The PostgreSQL volume retains your accounts and scans.

## How to use

### Project Scanner

1. Open [http://localhost:3000/project-scan](http://localhost:3000/project-scan), or choose **Open Project Scanner** on the dashboard sign-in page.
2. Choose a project folder or individual files. Local checks run in your browser and require no account or backend.
3. Open **Scan checks** to search the 57 source and configuration checks, select individual checks or the visible checks in a category, or keep the default selection. Optionally enable **Check published dependency advisories**, then select **Run scan**.
4. Review findings by severity. Source findings include file and line locations with remediation guidance. Use **Export JSON** to save the report, **Export SARIF** for compatible code-scanning tools, or **Cancel scan** to stop and review partial results.

#### What it checks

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

### Function Reviewer

Open [the Function Reviewer](http://localhost:3000/code-review) from Project Scanner and paste a JavaScript, TypeScript, JSX, or TSX snippet. It parses up to 100,000 characters locally and reports selected risks and logic errors, including async callbacks passed to `forEach`, assignments in conditions, returns in `finally`, raw HTML insertion, and disabled TLS verification. Select a finding’s line to highlight it in the editor, or export finding metadata as JSON. The checks are syntax-based and need review in context.

### Configuration Auditor

Open [the Configuration Auditor](http://localhost:3000/configuration-audit) from the dashboard. Select a format, paste an artifact or open a local file, and choose **Review configuration**. The auditor runs 57 checks across these formats:

| Area | Formats | Checks |
| --- | --- | ---: |
| Network | Docker Compose and Kubernetes manifests | 18 |
| Database | PostgreSQL settings, pg_hba.conf rules, MySQL server settings, and Redis configuration | 18 |
| API | OpenAPI 3 in YAML or JSON | 21 |

Expand your review with **Show all checks**, or use **Export JSON** to save results and locations. The auditor reads the supplied text locally and uses configuration values as evidence. Network and database reachability, effective runtime rules, and API behavior require separate validation. Reports include locations, check names, and remediation guidance.

### CVE Review

Open [CVE Review](http://localhost:3000/cve-review) from the dashboard and choose JSON exports from Trivy, Grype, or Project Scanner. Select up to eight files at a time. Each successful import replaces the current review, and identical findings from the same scanner are combined when their component, version, environment, severity, and reported fixes match.

Findings are grouped by component and installed version, with ecosystem and distribution context where the source report supplies it. Search by component, installed version, or advisory ID. Use **Fix availability** to prioritize findings with reported fixed versions, or export the normalized review as JSON. Trivy and Grype reports can include vendor-specific fixes. Project Scanner exports supply advisory IDs and affected dependencies. Use the linked advisory for fix information when the report leaves that field blank.

**Compare scans after a patch** accepts a baseline and follow-up JSON report from the same scanner. Use the same project and scan scope for both runs. Select **Compare reports** to see newly reported, still reported, and absent advisories by component, ecosystem, and environment. Each row shows all affected versions reported in each scan. An absent advisory needs verification against the installed package and vendor guidance.

CVE Review reads the reports locally. Review the vendor guidance for your distribution or package ecosystem before choosing a fixed version.

### Verified URL Inspector

1. Start [the full app](#start-the-full-app) and sign in to the dashboard.
2. Under **Verified URL Inspector**, enter a public HTTPS URL such as `https://example.com/docs` on a domain you control, then select **Start assessment**. A full URL inspects one page. A bare hostname starts a bounded site assessment that can also inventory an OpenAPI specification.
3. For a new domain, add the displayed TXT record to its DNS settings. Once it resolves, select **Verify and inspect**. Previously verified domains can start an assessment directly.
4. When the worker finishes, use **Search findings** and the category and severity filters to triage the results. Findings are ordered by severity. Expand a finding to see observations and remediation. For pending jobs, select the assessment in **Assessment history** to refresh its status.
5. Use **Download PDF** or **Export JSON** to save the completed assessment. Use **Draft HackerOne report** inside a finding to carry its evidence into the editor.

Open **Page diagnostics** to trace unavailable pages and server errors to links on inspected pages and to see security header observations by route. The **Show pages** filter narrows the view to response or header issues. Expand a row to draft a report with that page’s URL and observations. JSON exports include the page diagnostics.

Use **Compare assessments** to select an earlier completed scan of the same hostname and page scope. Review findings newly observed, still observed, or no longer observed, and check for differences in coverage.

Completed scans include **53 website checks** on the initial response. Expand the checks to see observations across transport, redirects, HTTP headers, browser policies, cookies, caching, and HTML resources. Checks that lack the relevant response data are marked **Not evaluated**. JSON exports include the full check table, and PDF exports include coverage totals. The checks use the existing response and bounded HTML sample.

Use a direct HTTPS URL on port 443 without credentials, query parameters, or a fragment. Single-page inspections collect TLS, header, cookie, and HTML observations from the submitted page. Redirects and linked pages are outside the scope of that inspection.

### HackerOne report drafts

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

Set `AI_API_KEY` in the root `.env` for Docker Compose or in `backend/.env` for the standalone API. Optionally set `AI_BASE_URL` and `AI_MODEL` for an OpenAI-compatible provider. Apply the change with `docker compose up -d api` or restart the standalone API. Keep the provider key in the backend configuration and out of Git. [AI Copilot setup](docs/AI_COPILOT.md)

## Accounts and database

The API now supports email/password registration and login. Passwords are hashed with Argon2; browser sessions use HttpOnly cookies. Each account owns its verified domains and scan history. Sign-out revokes the current session on the server until its token expires. API responses use Cache-Control: no-store. Choose Beginner or Professional workspace mode during registration.

The [full app installation](#start-the-full-app) runs the API and worker against the same PostgreSQL database. Use `COOKIE_SECURE=true` when serving the API over HTTPS.

## Standalone API for development

For API development, use Python 3.12 and SQLite. From the repository root, create a backend-local configuration on a fresh checkout:

```bash
cd backend
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Set `JWT_SECRET` in `backend/.env` to the generated value, then start the API:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

On PowerShell, activate with `.venv\Scripts\Activate.ps1`. Open [the local API docs](http://localhost:8000/docs) to exercise the API. Use the [full app installation](#start-the-full-app) to run queued website assessments through the isolated worker.

## Current status

This is an early development foundation, not production-ready. Accounts, DNS challenges, verified domains, and scan history are persisted; PostgreSQL is supported. Scan jobs are persisted in PostgreSQL and claimed by a separate worker process. The worker container drops Linux capabilities, uses a read-only root filesystem, has no API listener, and has CPU, memory, and process-count limits. It is attached only to an internal Docker network; all target HTTPS traffic must pass through a separate CONNECT proxy that permits port 443, rejects non-public DNS answers, and pins the upstream connection to a validated public IP. Scanner connections are pinned to validated public IP addresses, use HTTPS port 443 only, do not follow redirects, and have bounded socket timeouts. Running scans can be cancelled cooperatively after the bounded passive check returns. Remaining pre-production work includes host-level firewalling of the proxy's own egress, stronger sandboxing, account recovery, backups, and monitoring. The worker itself has no direct external network route; the proxy is the only container with outbound network access for scans. The AI Copilot requires a backend provider key and currently provides advisory explanations only.

See [Architecture](docs/ARCHITECTURE.md) and [Security policy](docs/SECURITY.md).

## Migrations, audit trail and reports

The API applies Alembic migrations at startup; Compose waits for the API health check before starting the worker. Legacy create-all databases receive any missing baseline tables, are stamped at the pre-queue migration baseline, and then receive the queue migration. A persistent audit trail records account registration/login/logout, domain verification, Copilot requests, scan lifecycle, and report downloads. Signed-in users can inspect their own recent events at `GET /api/audit/me`.

Completed website scans can be exported as PDF through `GET /api/scans/{scan_id}/report.pdf` or as JSON through `GET /api/scans/{scan_id}/report.json`. Both endpoints verify scan ownership and record report downloads. Reports include observed pages and coverage metadata. Findings are indicators, not proof of exploitability or absence of vulnerabilities. The crawler is intentionally bounded (12 pages by default, maximum 25) and does not test authenticated routes, business logic, authorization boundaries, or injection vulnerabilities. API security-spec observations are declarative only; they do not establish whether live API authorization is enforced.

## API request limits

The API uses database-backed fixed-window quotas shared across API instances: account registration (5 per source IP/hour), login (8 per source IP and normalized email, 40 per source IP across emails, and 24 per normalized email across IPs, each per 15 minutes), domain challenges (10/account/hour), scans (10/account/hour), and AI Copilot requests (30/account/hour). Exceeded quotas return HTTP 429 with a `Retry-After` header. The rate-limit keys are HMACed with the server JWT secret; the rate-limit table stores keyed digests in place of raw emails and IP addresses.

## Scan queue and cancellation

`POST /api/scans` stores a queued job; the separate worker claims it from PostgreSQL and updates its status to `running`, `completed`, `failed`, or `cancelled`. Use `POST /api/scans/{scan_id}/cancel` to cancel a queued job immediately or request cooperative cancellation of a running check. `GET /api/scans/{scan_id}` includes `attempt_count` and `cancel_requested`. The worker retries an unexpected execution exception once. A periodic lease-recovery pass requeues scans abandoned by a crashed worker and marks jobs failed after the retry budget is exhausted; the lease timeout defaults to 10 minutes (`WORKER_STALE_CLAIM_SECONDS`). PostgreSQL is required for the multi-process Docker Compose queue; local SQLite remains intended for API/test development unless a worker is deliberately run against the same database file.
