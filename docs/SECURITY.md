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

- Require authenticated accounts and tenant-level authorization.
- Use HTTPS, secure cookies, CSRF protection where applicable, and strict CORS.
- Store secrets in a managed secret store; never commit API keys.
- Add audit logs, quotas, abuse monitoring, and incident response.
- Run workers in isolated containers with deny-by-default egress.
- Use PostgreSQL migrations and encrypted backups.
- Perform independent security review before public launch.

Report vulnerabilities in this project privately to the repository owner.
