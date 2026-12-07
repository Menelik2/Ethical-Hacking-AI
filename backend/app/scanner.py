"""Non-invasive checks only, pinned to an IP already validated as public."""
from __future__ import annotations

import http.client
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .security import resolve_public_addresses

SECURITY_HEADERS = {
    "strict-transport-security": ("High", "Enable HSTS after confirming HTTPS works across the entire site."),
    "content-security-policy": ("High", "Define a restrictive Content-Security-Policy and tune it for your application."),
    "x-content-type-options": ("Medium", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Low", "Set a Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("Low", "Restrict browser features that the application does not need."),
}


def open_target_socket(hostname: str) -> tuple[socket.socket, list[str]]:
    """Open a pinned HTTPS socket, using the restricted proxy when configured."""
    proxy_value = os.getenv("HTTPS_PROXY", "").strip()
    if not proxy_value:
        if os.getenv("REQUIRE_EGRESS_PROXY", "false").lower() == "true":
            raise OSError("The required HTTPS egress proxy is not configured.")
        addresses = resolve_public_addresses(hostname)
        return socket.create_connection((addresses[0], 443), timeout=5), addresses

    proxy = urlsplit(proxy_value)
    if proxy.scheme != "http" or not proxy.hostname or proxy.username or proxy.password:
        raise OSError("HTTPS_PROXY must be an unauthenticated HTTP proxy URL.")
    try:
        proxy_port = proxy.port or 3128
    except ValueError as exc:
        raise OSError("HTTPS_PROXY contains an invalid port.") from exc
    if proxy.path not in {"", "/"} or proxy.query or proxy.fragment:
        raise OSError("HTTPS_PROXY must not contain a path, query, or fragment.")
    raw = socket.create_connection((proxy.hostname, proxy_port), timeout=5)
    try:
        raw.sendall(
            f"CONNECT {hostname}:443 HTTP/1.1\r\n"
            f"Host: {hostname}:443\r\n"
            "Proxy-Connection: keep-alive\r\n\r\n".encode("ascii")
        )
        response = bytearray()
        while b"\r\n\r\n" not in response:
            chunk = raw.recv(2048)
            if not chunk:
                raise OSError("Egress proxy closed the CONNECT request.")
            response.extend(chunk)
            if len(response) > 16384:
                raise OSError("Egress proxy response headers are too large.")
        header = bytes(response).split(b"\r\n\r\n", 1)[0].decode("ascii")
        lines = header.split("\r\n")
        if len(lines[0].split()) < 2 or lines[0].split()[1] != "200":
            raise OSError("Egress proxy rejected the HTTPS destination.")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        pinned_ip = headers.get("x-resolved-address")
        if not pinned_ip:
            raise OSError("Egress proxy did not confirm its pinned destination.")
        import ipaddress
        try:
            is_public = ipaddress.ip_address(pinned_ip).is_global
        except ValueError as exc:
            raise OSError("Egress proxy returned an invalid destination IP.") from exc
        if not is_public:
            raise OSError("Egress proxy returned a non-public destination.")
        raw.settimeout(5)
        return raw, [pinned_ip]
    except Exception:
        raw.close()
        raise


def build_http_request(hostname: str) -> bytes:
    """Build a minimal HTTP/1.1 request with real CRLF line endings."""
    request = (
        f"GET / HTTP/1.1\r\nHost: {hostname}\r\n"
        "User-Agent: EthicalHackingAI/0.1 (+authorized passive assessment)\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    )
    return request.encode("ascii")


def run_passive_assessment(hostname: str) -> dict:
    # Resolve once, reject any non-public answer, then connect to that exact IP.
    # This avoids a second hostname resolution between validation and connection.
    findings: list[dict] = []
    addresses: list[str] = []
    tls: dict | None = None

    try:
        context = ssl.create_default_context()
        raw, addresses = open_target_socket(hostname)
        with raw:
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
