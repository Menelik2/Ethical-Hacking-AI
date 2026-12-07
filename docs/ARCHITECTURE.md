# Architecture and roadmap

## Product goals

Serve two audiences from one product:
- **Learners:** plain-language explanations, severity definitions, remediation steps, and safe guided workflows.
- **Professionals:** verified asset inventory, repeatable assessments, evidence, findings, and exportable reports.

## System boundaries

1. **Web client (Next.js + TypeScript):** dashboard, asset onboarding, scan history, findings, and learning content. It never performs network scans in the browser.
2. **API (FastAPI):** authentication boundary, validation, authorization, target verification, scan orchestration, and result delivery.
3. **Verification service:** issues a random DNS TXT challenge at `_ehai-verification.<domain>`. Only a matching TXT record allows an assessment.
4. **Assessment worker:** a separate process polls the durable queue and performs bounded, non-invasive checks. The Compose worker drops all Linux capabilities, runs read-only, has resource limits, and has no HTTP listener. It is attached only to an internal Docker network; a separate CONNECT proxy is dual-homed to the internal and egress networks and permits only pinned public HTTPS connections on port 443. It does not crawl, fuzz, exploit, brute-force, or submit forms. Running checks are cooperatively cancelled after the bounded request completes; queued jobs can be cancelled immediately.
5. **Persistence and queue:** SQLAlchemy stores accounts, DNS challenges, verified domains, scans, audit events, and rate-limit buckets. PostgreSQL is the supported multi-process queue database; SQLite remains useful for local API development. Alembic migrations run at API startup; the Compose worker waits for the API health check before connecting. Scan jobs are claimed with a conditional database update so concurrent workers cannot claim the same queued row. Scan records expose attempt count and cancellation state. Workers periodically recover expired claims: jobs with attempts remaining are requeued, while exhausted or cancellation-requested jobs become terminal. The default lease timeout is ten minutes.
6. **AI Security Copilot:** backend-only OpenAI-compatible provider adapter receives the question plus bounded scan findings and numeric summary fields. It never receives credentials, cookies, request headers, or response bodies. Model output is advisory; the model has no tools and cannot change scan scope or execute actions.

## Current non-destructive assessment checks

- Bounded same-origin HTTPS GET crawl (12 pages by default, maximum 25); no redirect following or external-origin requests.
- TLS protocol, cipher, and certificate expiry metadata.
- HTTP security headers, observed wildcard CORS, unsafe CSP directives, server banner disclosure, and Set-Cookie security attributes.
- HTML observations for mixed-content references, form actions, and password forms; no form submissions or credential handling.
- Passive discovery of common OpenAPI/Swagger JSON documents; inventory of documented paths, operations, declared security schemes, and server URLs. No documented API operation is invoked, and missing OpenAPI security declarations are informational indicators rather than proof of a live authorization flaw.
- Evidence, severity, coverage metadata, and remediation guidance. These checks do not establish whether business-logic, access-control, or injection vulnerabilities exist.

## Security invariants

- Ownership proof is required before scanning.
- Reject non-public IP destinations after DNS resolution to mitigate SSRF and DNS rebinding.
- Do not follow redirects; a redirect can point outside the verified asset.
- Apply connect/read timeouts, response-size limits, and request concurrency limits.
- Never accept arbitrary ports, paths, headers, or request bodies from clients.
- Persist audit events and enforce tenant isolation before production launch.

## Milestones

### M1 — Foundation (this commit)
Dark dashboard shell, API health endpoint, DNS ownership challenge, passive HTTPS/header assessment, tests, and local development instructions.

### M2 — Identity and persistence (foundation implemented)
Email/password registration, Argon2 password hashes, 12-hour JWT sessions in HttpOnly cookies, beginner/professional workspace selection, PostgreSQL-compatible SQLAlchemy models, persistent DNS challenges/domains/scans, and user-scoped scan retrieval. Production still needs migrations, account recovery, rate limiting, organization roles, audit events, and CSRF/origin hardening.

### M3 — Worker isolation (first implementation)
PostgreSQL-backed queue, separate restricted Compose worker, atomic job claiming, attempt tracking, and cancellation endpoint. Remaining work: host-level firewalling of the proxy egress, stronger sandboxing, hard process deadlines, and live status streaming.

### M4 — AI security copilot (foundation implemented)
Provider-configurable chat-completions adapter, evidence- and coverage-bounded context, defensive system policy, dashboard chat UI, and configuration documentation. Production still requires user authentication, usage quotas, provider cost controls, and evaluation of model outputs.

### M5 — Reporting and integrations
PDF and JSON reports are implemented. Next: scheduled assessments, notifications, CI integration, authenticated testing with explicit test accounts, and deeper controlled test modules.
