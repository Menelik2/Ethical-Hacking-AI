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
- Add audit logs, quotas, abuse monitoring, and incident response.
- Run workers in isolated containers with deny-by-default egress.
- Use PostgreSQL migrations and encrypted backups.
- Perform independent security review before public launch.

Report vulnerabilities in this project privately to the repository owner.
