"""Non-invasive checks only: HTTPS metadata and response security headers."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

import httpx

from .security import resolve_public_addresses

SECURITY_HEADERS = {
    "strict-transport-security": ("High", "Enable HSTS after confirming HTTPS works across the entire site."),
    "content-security-policy": ("High", "Define a restrictive Content-Security-Policy and tune it for your application."),
    "x-content-type-options": ("Medium", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Low", "Set a Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("Low", "Restrict browser features that the application does not need."),
}


def inspect_tls(hostname: str) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((hostname, 443), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=hostname) as connection:
            cert = connection.getpeercert()
            expires = cert.get("notAfter")
            expiry = ssl.cert_time_to_seconds(expires) if expires else None
            days_left = int((expiry - datetime.now(timezone.utc).timestamp()) / 86400) if expiry else None
            return {
                "protocol": connection.version(),
                "cipher": connection.cipher()[0] if connection.cipher() else None,
                "certificate_expires": expires,
                "certificate_days_remaining": days_left,
            }


def run_passive_assessment(hostname: str) -> dict:
    # Resolve before connecting. Redirects are deliberately disabled.
    addresses = resolve_public_addresses(hostname)
    findings: list[dict] = []
    tls: dict | None = None
    try:
        tls = inspect_tls(hostname)
        if tls.get("certificate_days_remaining") is not None and tls["certificate_days_remaining"] < 14:
            findings.append({
                "id": "TLS-CERT-EXPIRING",
                "title": "TLS certificate expires soon",
                "severity": "Medium",
                "evidence": f"Certificate has {tls['certificate_days_remaining']} days remaining.",
                "remediation": "Renew the certificate and automate renewal monitoring.",
            })
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        findings.append({
            "id": "TLS-CONNECTION-FAILED",
            "title": "Could not establish a verified TLS connection",
            "severity": "High",
            "evidence": type(exc).__name__,
            "remediation": "Confirm that the hostname serves HTTPS with a valid certificate on port 443.",
        })

    try:
        with httpx.Client(
            timeout=httpx.Timeout(8.0, connect=4.0),
            follow_redirects=False,
            verify=True,
            headers={"User-Agent": "EthicalHackingAI/0.1 (+authorized passive assessment)"},
        ) as client:
            response = client.get(f"https://{hostname}/")
            headers = {key.lower(): value for key, value in response.headers.items()}
            for name, (severity, remediation) in SECURITY_HEADERS.items():
                if name not in headers:
                    findings.append({
                        "id": f"HEADER-{name.upper().replace('-', '-')}",
                        "title": f"Missing {name}",
                        "severity": severity,
                        "evidence": f"The HTTPS response did not include {name}.",
                        "remediation": remediation,
                    })
            findings.append({
                "id": "HTTP-STATUS",
                "title": "HTTPS endpoint responded",
                "severity": "Info",
                "evidence": f"Received HTTP {response.status_code}; redirects are not followed.",
                "remediation": "Review the response status and confirm it is expected for the public homepage.",
            })
    except httpx.HTTPError as exc:
        findings.append({
            "id": "HTTPS-REQUEST-FAILED",
            "title": "HTTPS request failed",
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
