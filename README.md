# Ethical Hacking AI

Ethical Hacking AI is a defensive security workspace for developers, learners, and authorized security teams.

## Install

Start here to use the six browser tools on your own computer. You can review code, configuration files, and saved scan reports without signing in. For the website inspector or AI Copilot, complete these steps first and then follow the [full app setup](#start-the-full-app).

1. **Install Git and Node.js LTS.** Node.js includes npm. Open Terminal on macOS or Linux, or Command Prompt on Windows. Run these commands one line at a time. Each should print a version number. [Download Git](https://git-scm.com/downloads) · [Download Node.js](https://nodejs.org/en/download)

   ```bash
   git --version
   node --version
   npm --version
   ```

2. **Download the project.** In the same terminal, run the following commands. If you already have a copy, open its `frontend` folder in your terminal and go to step 3.

   ```bash
   git clone https://github.com/Menelik2/Ethical-Hacking-AI.git
   cd Ethical-Hacking-AI/frontend
   ```

3. **Install the app and start it.** Wait for the first command to finish before running the second. Leave this terminal open while you use the app.

   ```bash
   npm install
   npm run dev
   ```

4. **Open the dashboard.** Click the address next to **Local** in the terminal, usually <http://localhost:3000>. On the welcome screen, select **Open Web Application Testing** to try the example below.

### Try your first report

1. Click **Report file**. In the file picker, open the `Ethical-Hacking-AI` folder you downloaded, then `docs` → `examples` → `nikto-demo.json`. This sample contains one fictional finding. [View the sample file](docs/examples/nikto-demo.json)
2. Under **Reported findings**, look for **Content-Security-Policy header missing** on `demo.example`. Type `demo.example` into **Search findings**. You should see **Showing 1 of 1 matching findings**.
3. To try your own report, click **Report file** again and select an existing Burp Suite issues XML, SQLmap results CSV, or Nikto JSON file. The page reads the file in your browser. [Supported report formats](#web-application-testing)

**Stop and restart.** Press Ctrl+C in the terminal to stop the app. Next time, open a terminal in `Ethical-Hacking-AI/frontend`, run `npm run dev`, and open the local address again.

## Choose a tool

| What you want to do | Tool and instructions | Setup |
| --- | --- | --- |
| Check a project folder, source files, or pinned dependencies | [Project Scanner](#project-scanner) | Frontend |
| Find security and logic issues in a JS or TS snippet | [Function Reviewer](#function-reviewer) | Frontend |
| Review network, database, or API settings | [Configuration Auditor](#configuration-auditor) | Frontend |
| Find affected package versions or compare dependency scans after patching | [CVE Review](#cve-review) | Frontend |
| Triage imported scan reports, review HAR captures, or check security.txt | [Web Application Testing](#web-application-testing) | Frontend |
| Review captured HTTP headers and prepare a disclosure | [HackerOne report drafts](#hackerone-report-drafts) | Frontend |
| Inspect a page or site, triage findings, compare saved scans, or export a website report | [Verified URL Inspector](#verified-url-inspector) | Full app and DNS control of the hostname |
| Ask for an explanation of scan evidence or help prioritizing fixes | [AI Security Copilot](#ai-security-copilot) | Full app and a provider API key |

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

1. Open **Function Reviewer** from Project Scanner, select the language, and paste up to 100,000 characters of JavaScript, TypeScript, JSX, or TSX. [Open Function Reviewer](http://localhost:3000/code-review)
2. Select **Review code**. Filter **Show** to **Security** for dynamic evaluation, raw HTML insertion, TLS verification, and weak hashes. Choose **Correctness** for assignments in conditions, asynchronous callbacks in `forEach`, asynchronous Promise executors, returns in `finally`, and duplicate literal switch cases.
3. Select a finding’s line and column to highlight the source. Review its suggested change in context, edit the snippet, and run the review again. **Export JSON** saves finding metadata when findings are present.

**Try a sample function.** Open Function Reviewer, choose **JavaScript**, paste the snippet below, and select **Review code**. You should see **Correctness** and **Assignment in a condition** on line 2. Change `=` to `===` and review it again. The finding should disappear. [Open Function Reviewer](http://localhost:3000/code-review)

```js
function isReady(state) {
  if (state = "ready") return true
  return false
}
```

### Configuration Auditor

Select **Configuration format** before loading your file. Use **Open a local file** or paste up to 150,000 characters into **Configuration text**, then select **Review configuration**. Choose the profile that matches the artifact. [Open Configuration Auditor](http://localhost:3000/configuration-audit)

| Profile | What to supply | What to review | Checks |
| --- | --- | --- | ---: |
| Docker Compose | Compose YAML with a `services` section | Published ports, host networking, and privileges | 10 |
| Kubernetes manifests | Workload or Service manifests in YAML | Pod networking, container privileges, and exposed services | 8 |
| postgresql.conf | PostgreSQL server settings | Listener addresses, TLS, password hashing, logging, and timeouts | 5 |
| pg_hba.conf | PostgreSQL client authentication records | Source ranges, authentication methods, and transport rules | 4 |
| MySQL server configuration | Server settings such as the `[mysqld]` section of `my.cnf` | Bind address, secure transport, grants, and file operations | 5 |
| redis.conf | Redis server directives | Protected mode, bind addresses, plaintext ports, and idle timeout | 4 |
| OpenAPI 3 specification | An OpenAPI 3 document in YAML or JSON | Declared security, server URLs, and operation definitions | 21 |

The results list flagged checks with locations and remediation. Select **Show all checks** to see every rule evaluated for that profile. **Export JSON** saves the full result. To verify a configuration change, review the revised file and confirm the effective setting in your deployment.

### CVE Review

Open [CVE Review](http://localhost:3000/cve-review) from the dashboard and choose JSON exports from Trivy, Grype, or Project Scanner. Select **Choose JSON reports** and import up to eight files at a time, up to 8 MB each and 20 MB total. To produce a compatible report in this app, enable **Check published dependency advisories** in Project Scanner, scan a supported lockfile or pinned requirements file, and choose **Export JSON**. Each successful import replaces the current review, and identical findings from the same scanner are combined when their component, version, environment, severity, and reported fixes match.

Findings are grouped by component and installed version, with ecosystem and distribution context where the source report supplies it. Search by component, installed version, or advisory ID. Use **Fix availability** to prioritize findings with reported fixed versions, or export the normalized review as JSON. Trivy and Grype reports can include vendor-specific fixes. Project Scanner exports supply advisory IDs and affected dependencies. Use the linked advisory for fix information when the report leaves that field blank.

**Compare scans after a patch** accepts a baseline and follow-up JSON report from the same scanner. Use the same project and scan scope for both runs. Select **Compare reports** to see newly reported, still reported, and absent advisories by component, ecosystem, and environment. Each row shows all affected versions reported in each scan. An absent advisory needs verification against the installed package and vendor guidance.

CVE Review reads the reports locally. Review the vendor guidance for your distribution or package ecosystem before choosing a fixed version.

### Web Application Testing

Select **Report file** and open one existing report of up to 4 MB and 5,000 findings. Search by hostname, title, severity, or reference. Each file replaces the current review. Processing takes place in the browser. [Open Web Application Testing](http://localhost:3000/web-testing)

| Tool | Supported export | Fields shown |
| --- | --- | --- |
| Burp Suite | Issues XML | Issue name, hostname, reported severity, and serial number |
| SQLmap | Results CSV with the original header row | Hostname, input location, and parameter for rows with a reported technique |
| Nikto | JSON host record or array of host records with a `vulnerabilities` list | Finding message, hostname, and check ID |

**Severity unspecified** means the source supplied no severity. For SQL injection findings, inspect the query associated with the reported parameter and verify that the application binds user-supplied values. The **Report draft** link opens a blank editor for recording confirmed evidence.

#### Network and vulnerability reports

1. Open **Web Application Testing** and choose **Network report file**. Select a saved export of up to 8 MB and 20,000 records.
2. For **Nmap XML**, review the counts for each open port, transport, and reported service. Compare them with the services your deployment is intended to expose. Closed, filtered, and indeterminate port entries are skipped.
3. For **Nessus v2** (`.nessus`), review finding names, reported severity, and the supplied solution. Counts represent finding records, so a host can contribute multiple observations.
4. For **Zeek** connection logs, select a `conn.log` exported in JSON Lines format. Review counts by protocol, responder port, and detected service. A port number alone cannot confirm whether traffic was encrypted. Source and destination addresses stay out of the summary.

#### HAR traffic review

1. Open your browser’s developer tools, select **Network**, use your app, and export the captured requests as a HAR file.
2. You can also use a HAR exported from a web proxy. In **Web Application Testing**, choose **HAR capture**. The limit is 8 MB and 20,000 entries.
3. Review counts by hostname for HTTP, HTTPS, WS, and WSS URLs. These schemes describe captured requests and do not verify TLS configuration. Check HTTP requests for unintended plaintext traffic and correlate 5xx responses with server logs. A missing status can mean a request was cancelled or the capture was incomplete. The summary shows hostnames and counts and keeps URLs, headers, cookies, and bodies out of the results.

#### security.txt contact check

1. Save a local copy of your site’s unsigned `/.well-known/security.txt` disclosure policy.
2. In **Web Application Testing**, choose **security.txt file**. The checker accepts up to 128 KB and reviews the format of Contact fields and the Expires timestamp.
3. Correct any flagged fields and import the revised file. Confirm the published address reaches the team that handles vulnerability reports.

### Verified URL Inspector

1. Start [the full app](#start-the-full-app) and sign in to the dashboard.
2. Under **Verified URL Inspector**, enter a public HTTPS URL such as `https://example.com/docs` on a domain you control, then select **Start assessment**. A full URL inspects one page. A bare hostname starts a bounded site assessment that can also inventory an OpenAPI specification.
3. For a new domain, add the displayed TXT record to its DNS settings. Once it resolves, select **Verify and inspect**. Previously verified domains can start an assessment directly.
4. When the worker finishes, use **Search findings** and the category and severity filters to triage the results. Findings are ordered by severity. Expand a finding to see observations and remediation. For pending jobs, select the assessment in **Assessment history** to refresh its status.
5. Use **Download PDF** or **Export JSON** to save the completed assessment. Use **Draft HackerOne report** inside a finding to carry its evidence into the editor.

Open **Page diagnostics** to trace unavailable pages and server errors to links on inspected pages and to see security header observations by route. The **Show pages** filter narrows the view to response or header issues. Expand a row to draft a report with that page’s URL and observations. JSON exports include the page diagnostics.

In **Assessment history**, open the newer completed scan. In **Compare assessments**, select an earlier **Baseline assessment** of the same hostname and page scope and choose **Compare findings**. Review findings newly observed, still observed, or no longer observed, and check for differences in coverage.

Before a completed scan is selected, the dashboard displays **Example security findings**. Completed scans include **53 website checks** on the initial response. Expand the checks to see observations across transport, redirects, HTTP headers, browser policies, cookies, caching, and HTML resources. Checks that lack the relevant response data are marked **Not evaluated**. JSON exports include the full check table, and PDF exports include coverage totals. The checks use the existing response and bounded HTML sample.

Use a direct HTTPS URL on port 443 without credentials, query parameters, or a fragment. Single-page inspections collect TLS, header, cookie, and HTML observations from the submitted page. Redirects and linked pages are outside the scope of that inspection.

### HackerOne report drafts

Open [the report workspace](http://localhost:3000/bug-report) to document your own evidence. From the signed-in dashboard, choose **New report draft** or expand a verified website finding and choose **Draft HackerOne report** to bring over its observation and remediation. Add the program name, affected asset, steps you performed, and impact you confirmed. Review the program scope and remove sensitive data before submitting.

1. Expand **HTTP response evidence tools** and paste headers from an existing capture into **First HTTP response**. Select **Review headers**, or paste another capture into **Second HTTP response** and select **Compare responses**.
2. Select **Add summary to draft**. The summary omits raw header values and response bodies. Add the actual test context, steps you performed, and confirmed impact.
3. Select **Redact common secrets**, review the Markdown preview, and complete the program scope and sensitive-data checkboxes. **Copy Markdown** or **Download draft** before closing the editor. Submit the reviewed report through the program’s reporting channel.

### AI Security Copilot

1. Complete the full app setup and configure a provider key on the backend. [Provider setup](#configure-the-ai-copilot)
2. Sign in and find **AI Security Copilot** on the dashboard. When it shows **CONNECTED**, select **Explain important security headers**, or type a question and select **Ask AI**.
3. For advice about your own scan, open a completed scan in **Assessment history** and select **Prioritize my latest scan findings**. The backend sends your question, the selected hostname, summary, available crawl counts, and up to 30 findings to the configured provider. Check the suggested remediation against the recorded evidence.

## Start the full app

Complete the [browser installation](#install) first. Keep that terminal open. The steps below add sign-in, saved website assessments, and the background scan worker.

1. **Install Docker with Compose v2 and Python 3.** Start Docker. Open a second terminal **in the `Ethical-Hacking-AI` folder**, where you can see `docker-compose.yml`. Run `docker compose version` to check that Compose is available.

2. **Create your settings on the first run.** If you already configured the root `.env`, keep it and go to step 4. On macOS or Linux, run the following commands. Keep the two generated values private.

   ```bash
   cp backend/.env.example .env
   python3 -c "import secrets; print(secrets.token_urlsafe(48)); print(secrets.token_urlsafe(32))"
   ```

   On Windows, run these commands in Command Prompt or PowerShell.

   ```powershell
   copy backend\.env.example .env
   py -3 -c "import secrets; print(secrets.token_urlsafe(48)); print(secrets.token_urlsafe(32))"
   ```

3. **Save your settings.** Open the root `.env` in a text editor. Replace the value after `JWT_SECRET=` with the first generated value and the value after `POSTGRES_PASSWORD=` with the second. Keep `COOKIE_SECURE=false` for local HTTP. Save the file.

4. **Start the services.** These commands start the database, API, worker, and egress proxy. The first build may take a few minutes.

   ```bash
   docker compose config --quiet
   docker compose up --build -d
   docker compose ps
   ```

5. **Check that the app is ready.** Open <http://localhost:8000/health> and look for `"status":"ok"`. Check that `worker` is running in the Compose output. Open <http://localhost:3000>, choose **Create account**, and use a password of at least 12 characters. For your first website assessment, follow the [Verified URL Inspector steps](#verified-url-inspector).

Use `localhost` for both addresses so session cookies work. If you need to set the API address explicitly, add `NEXT_PUBLIC_API_URL=http://localhost:8000` to `frontend/.env.local` and restart the frontend. If a website assessment stays queued, run `docker compose logs --tail=50 api worker egress-proxy` from the repository root.

**Stop and restart the full app.** Stop the frontend with Ctrl+C. From the repository root, run `docker compose down`. The database volume retains your accounts and scans. Next time, run `docker compose up -d` at the root and `npm run dev` in `frontend/` in a second terminal.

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
