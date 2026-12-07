# Security policy and responsible use

Ethical Hacking AI is intended for defensive testing of systems the operator owns or is explicitly authorized to assess.

## Scope controls

- A domain must pass DNS TXT ownership verification before assessment.
- Only the verified hostname is in scope.
- The initial scanner uses a fixed HTTPS request and does not follow redirects.
- Only passive transport and response-header checks are enabled.
- Private, loopback, link-local, reserved, multicast, and unspecified IP ranges are blocked.

## Not included

No exploitation, payload injection, password attacks, credential stuffing, stealth, persistence, evasion, destructive testing, or scanning of arbitrary IP ranges.

## Production checklist

- Require authenticated accounts and tenant-level authorization. The current foundation uses user-scoped ownership checks and HttpOnly JWT cookies.
- Deploy only behind HTTPS, set COOKIE_SECURE=true, restrict CORS_ORIGINS to the exact frontend origin, and add CSRF/origin protections at the reverse proxy before production.
- Store secrets in a managed secret store; never commit API keys.
- Persistent per-account audit events now cover account sessions, domain verification, Copilot requests, scan lifecycle, and report downloads. Database-backed quotas currently limit registration, login, domain challenges, scans, and Copilot requests. Add centralized alerting, retention policy, abuse monitoring, and incident response before public launch.
- The Compose worker runs separately from the API, with a read-only root filesystem, dropped Linux capabilities, no-new-privileges, and CPU/memory/process limits. This is baseline container hardening, not a substitute for deny-by-default egress rules or a stronger sandbox.
- The scanner validates every resolved address as globally routable, pins the HTTPS connection to a validated IP, uses port 443, does not follow redirects, and uses bounded socket timeouts. These are application-level controls; deploy a host/network firewall or dedicated egress proxy to prevent a compromised worker from opening other outbound connections.
- Use PostgreSQL migrations and encrypted backups.
- Perform independent security review before public launch.

Report vulnerabilities in this project privately to the repository owner.


## Audit and report access

Audit events are account-scoped and omit passwords, session tokens, AI prompts, and response bodies. Users can read only events linked to their own account. PDF reports are generated from a completed scan after a user ownership check. Do not expose audit events or reports through public URLs.
