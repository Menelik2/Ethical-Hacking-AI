# Architecture and roadmap

## Product goals

Serve two audiences from one product:
- **Learners:** plain-language explanations, severity definitions, remediation steps, and safe guided workflows.
- **Professionals:** verified asset inventory, repeatable assessments, evidence, findings, and exportable reports.

## System boundaries

1. **Web client (Next.js + TypeScript):** dashboard, asset onboarding, scan history, findings, and learning content. It never performs network scans in the browser.
2. **API (FastAPI):** authentication boundary, validation, authorization, target verification, scan orchestration, and result delivery.
3. **Verification service:** issues a random DNS TXT challenge at `_ehai-verification.<domain>`. Only a matching TXT record allows an assessment.
4. **Assessment worker:** performs bounded, non-invasive checks. The first version does not crawl, fuzz, exploit, brute-force, or submit forms.
5. **Persistence:** SQLAlchemy models store users, expiring DNS challenges, verified domains, and scan history in PostgreSQL (SQLite remains the default for simple local runs). Every domain and scan query is scoped to the authenticated user. Alembic migrations now define the initial schema and are applied at API startup; older create-all databases are baselined before missing tables are created. A persistent audit-event table records security-relevant account and scan actions. Completed scan results can be exported to ownership-checked PDF reports. Database-backed fixed-window request quotas are shared across API instances.
6. **AI Security Copilot:** backend-only OpenAI-compatible provider adapter receives the question plus bounded scan findings and numeric summary fields. It never receives credentials, cookies, request headers, or response bodies. Model output is advisory; the model has no tools and cannot change scan scope or execute actions.

## Initial assessment checks

- HTTPS endpoint availability.
- TLS certificate subject, issuer, expiry, and validity.
- Presence and basic quality of security headers: HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
- Evidence and remediation guidance for each finding.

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

### M3 — Worker isolation
Durable queue, isolated containers, egress allowlists, quotas, cancellation, and scan status streaming.

### M4 — AI security copilot (foundation implemented)
Provider-configurable chat-completions adapter, evidence-bounded context, defensive system policy, dashboard chat UI, and configuration documentation. Production still requires user authentication, usage quotas, provider cost controls, and evaluation of model outputs.

### M5 — Reporting and integrations
PDF/JSON reports, scheduled assessments, notifications, and CI integration for owned applications.
