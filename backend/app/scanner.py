"""Non-invasive checks only, pinned to an IP already validated as public."""
from __future__ import annotations

import http.client
import socket
import ssl
from datetime import datetime, timezone

from .security import resolve_public_addresses

SECURITY_HEADERS = {
    "strict-transport-security": ("High", "Enable HSTS after confirming HTTPS works across the entire site."),
    "content-security-policy": ("High", "Define a restrictive Content-Security-Policy and tune it for your application."),
    "x-content-type-options": ("Medium", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Low", "Set a Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("Low", "Restrict browser features that the application does not need."),
}


def build_http_request(hostname: str) -> bytes:
    """Build a minimal HTTP/1.1 request with real CRLF line endings."""
    request = (
        f"GET / HTTP/1.1\\r\\nHost: {hostname}\\r\\n"
        "User-Agent: EthicalHackingAI/0.1 (+authorized passive assessment)\\r\\n"
        "Accept: */*\\r\\nConnection: close\\r\\n\\r\\n"
    )
    return request.encode("ascii")


def run_passive_assessment(hostname: str) -> dict:
    # Resolve once, reject any non-public answer, then connect to that exact IP.
    # This avoids a second hostname resolution between validation and connection.
    addresses = resolve_public_addresses(hostname)
    ip = addresses[0]
    findings: list[dict] = []
    tls: dict | None = None

    try:
        context = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as connection:
                cert = connection.getpeercert()
                expires = cert.get("notAfter")
                expiry = ssl.cert_time_to_seconds(expires) if expires else None
                days_left = int((expiry - datetime.now(timezone.utc).timestamp()) / 86400) if expiry else None
                tls = {
                    "protocol": connection.version(),
                    "cipher": connection.cipher()[0] if connection.cipher() else None,
                    "certificate_expires": expires,
                    "certificate_days_remaining": days_left,
                }
                if days_left is not None and days_left < 14:
                    findings.append({
                        "id": "TLS-CERT-EXPIRING",
                        "title": "TLS certificate expires soon",
                        "severity": "Medium",
                        "evidence": f"Certificate has {days_left} days remaining.",
                        "remediation": "Renew the certificate and automate renewal monitoring.",
                    })

                connection.sendall(build_http_request(hostname))
                response = http.client.HTTPResponse(connection)
                response.begin()
                status = response.status
                headers = {key.lower(): value for key, value in response.getheaders()}
                # Read a bounded amount only; response body is not stored or analyzed.
                response.read(1024)

        for name, (severity, remediation) in SECURITY_HEADERS.items():
            if name not in headers:
                findings.append({
                    "id": f"HEADER-{name.upper()}",
                    "title": f"Missing {name}",
                    "severity": severity,
                    "evidence": f"The HTTPS response did not include {name}.",
                    "remediation": remediation,
                })
        findings.append({
            "id": "HTTP-STATUS",
            "title": "HTTPS endpoint responded",
            "severity": "Info",
            "evidence": f"Received HTTP {status}; redirects are not followed.",
            "remediation": "Review the response status and confirm it is expected for the public homepage.",
        })
    except (OSError, ssl.SSLError, TimeoutError, http.client.HTTPException) as exc:
        findings.append({
            "id": "HTTPS-CONNECTION-FAILED",
            "title": "Could not complete a verified HTTPS check",
            "severity": "High",
            "evidence": type(exc).__name__,
            "remediation": "Check HTTPS availability, certificate validity, and server connectivity.",
        })

    return {
        "hostname": hostname,
        "resolved_addresses": addresses,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "tls": tls,
        "findings": findings,
        "summary": {
            "total": len(findings),
            "critical": sum(f["severity"] == "Critical" for f in findings),
            "high": sum(f["severity"] == "High" for f in findings),
            "medium": sum(f["severity"] == "Medium" for f in findings),
            "low": sum(f["severity"] == "Low" for f in findings),
        },
        "scope": "Passive HTTPS/TLS and response-header checks only; no exploit attempts.",
    }
