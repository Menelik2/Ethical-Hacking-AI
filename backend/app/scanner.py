"""Bounded, non-destructive web application assessment.

Only same-origin HTTPS GET requests are issued. Redirects, form submissions,
authentication attempts, payload injection, and state-changing methods are never used.
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import time
from collections import deque
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from .security import is_public_address, resolve_public_addresses
from .website_checks import review_response

SECURITY_HEADERS = {
    "strict-transport-security": ("High", "Enable HSTS after confirming HTTPS works across the entire site."),
    "content-security-policy": ("High", "Define a restrictive Content-Security-Policy and tune it for your application."),
    "x-content-type-options": ("Medium", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Low", "Set a Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("Low", "Restrict browser features that the application does not need."),
}
MAX_PAGES = max(1, min(25, int(os.getenv("SCAN_MAX_PAGES", "12"))))
MAX_BODY_BYTES = 256 * 1024
MAX_SCAN_SECONDS = 60
CORS_PROBE_ORIGIN = "https://ehai-audit.invalid"


class PageInspector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.mixed_content: list[str] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs):
        values = {key.lower(): value or "" for key, value in attrs}
        if tag.lower() == "a" and values.get("href"):
            self.links.append(values["href"])
        if tag.lower() == "form":
            self._form = {
                "action": values.get("action", ""),
                "method": values.get("method", "get").lower(),
                "has_password": False,
            }
            self.forms.append(self._form)
        if tag.lower() == "input" and self._form is not None and values.get("type", "").lower() == "password":
            self._form["has_password"] = True
        if tag.lower() in {"script", "img", "iframe", "link", "source"}:
            source = values.get("src") or values.get("href")
            if source and source.strip().lower().startswith("http://"):
                self.mixed_content.append(source[:500])

    def handle_endtag(self, tag: str):
        if tag.lower() == "form":
            self._form = None


def open_target_socket(hostname: str) -> tuple[socket.socket, list[str]]:
    """Open a pinned HTTPS socket, using the restricted proxy when configured."""
    proxy_value = os.getenv("HTTPS_PROXY", "").strip()
    if not proxy_value:
        if os.getenv("REQUIRE_EGRESS_PROXY", "false").lower() == "true":
            raise OSError("The required HTTPS egress proxy is not configured.")
        addresses = resolve_public_addresses(hostname)
        return socket.create_connection((addresses[0], 443), timeout=5), addresses

    from urllib.parse import urlsplit
    proxy = urlsplit(proxy_value)
    if proxy.scheme != "http" or not proxy.hostname or proxy.username or proxy.password:
        raise OSError("HTTPS_PROXY must be an unauthenticated HTTP proxy URL.")
    raw = socket.create_connection((proxy.hostname, proxy.port or 3128), timeout=5)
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
        if not pinned_ip or not is_public_address(pinned_ip):
            raise OSError("Egress proxy did not confirm a public pinned destination.")
        raw.settimeout(5)
        return raw, [pinned_ip]
    except Exception:
        raw.close()
        raise


def build_http_request(hostname: str, path: str = "/") -> bytes:
    if not path.startswith("/") or "\r" in path or "\n" in path:
        raise ValueError("Invalid request path.")
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {hostname}\r\n"
        "User-Agent: EthicalHackingAI/0.2 (+authorized non-destructive assessment)\r\n"
        "Accept: text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.5\r\n"
        f"Origin: {CORS_PROBE_ORIGIN}\r\n"
        "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )
    return request.encode("ascii")


def fetch_page(hostname: str, path: str) -> tuple[int, dict[str, str], bytes, list[str], dict | None]:
    context = ssl.create_default_context()
    raw, addresses = open_target_socket(hostname)
    with raw:
        raw.settimeout(5)
        with context.wrap_socket(raw, server_hostname=hostname) as connection:
            cert = connection.getpeercert()
            expires = cert.get("notAfter")
            expiry = ssl.cert_time_to_seconds(expires) if expires else None
            days_left = int((expiry - datetime.now(timezone.utc).timestamp()) / 86400) if expiry else None
            tls_info = {
                "protocol": connection.version(),
                "cipher": connection.cipher()[0] if connection.cipher() else None,
                "certificate_expires": expires,
                "certificate_days_remaining": days_left,
            }
            connection.sendall(build_http_request(hostname, path))
            response = http.client.HTTPResponse(connection)
            response.begin()
            raw_headers = response.getheaders()
            headers = {key.lower(): value for key, value in raw_headers}
            cookies = [value for key, value in raw_headers if key.lower() == "set-cookie"]
            if cookies:
                headers["set-cookie"] = "\n".join(cookies)
            status = response.status
            body = response.read(MAX_BODY_BYTES + 1)
    return status, headers, body[:MAX_BODY_BYTES], addresses, tls_info


def same_origin_crawl_path(hostname: str, current_path: str, href: str) -> str | None:
    """Return a normalized same-origin HTTPS path; reject external or malformed URLs."""
    try:
        absolute = urlsplit(urljoin(f"https://{hostname}{current_path}", href))
        if (
            absolute.scheme != "https"
            or absolute.hostname != hostname
            or absolute.port not in (None, 443)
            or absolute.username is not None
            or absolute.password is not None
        ):
            return None
        candidate = urlunsplit(("", "", absolute.path or "/", "", ""))
        if not candidate.startswith("/") or len(candidate) > 2048:
            return None
        return candidate
    except ValueError:
        return None


def add_finding(findings: list[dict], finding_id: str, title: str, severity: str, evidence: str, remediation: str):
    if any(item["id"] == finding_id for item in findings):
        return
    findings.append({
        "id": finding_id,
        "title": title,
        "severity": severity,
        "evidence": evidence[:1000],
        "remediation": remediation,
    })


def inspect_openapi_document(document: dict, hostname: str) -> dict | None:
    """Extract passive API inventory and security-declaration indicators."""
    if not isinstance(document, dict) or not (isinstance(document.get('openapi'), str) or isinstance(document.get('swagger'), str)):
        return None
    paths = document.get('paths') if isinstance(document.get('paths'), dict) else {}
    methods = {'get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'trace'}
    operations = [(path, method, operation) for path, item in paths.items() if isinstance(item, dict) for method, operation in item.items() if method.lower() in methods and isinstance(operation, dict)]
    schemes = document.get('components', {}).get('securitySchemes', {})
    if not isinstance(schemes, dict): schemes = {}
    if isinstance(document.get('securityDefinitions'), dict): schemes = {**schemes, **document['securityDefinitions']}
    global_security = document.get('security')
    no_security = [{'path': path[:300], 'method': method.upper()} for path, method, operation in operations if not operation.get('security', global_security)]
    servers = [server['url'][:300] for server in document.get('servers', []) if isinstance(server, dict) and isinstance(server.get('url'), str)]
    if not servers and isinstance(document.get('host'), str):
        schemes_v2 = document.get('schemes') if isinstance(document.get('schemes'), list) else ['https']
        servers = [f"{scheme}://{document['host']}{document.get('basePath', '/')}"[:300] for scheme in schemes_v2 if isinstance(scheme, str)]
    external_servers = []
    for server_url in servers:
        parsed = urlsplit(urljoin(f'https://{hostname}/', server_url))
        if parsed.scheme != 'https' or parsed.hostname != hostname: external_servers.append(server_url)
    return {'version': str(document.get('openapi') or document.get('swagger'))[:40], 'path_count': len(paths), 'operation_count': len(operations), 'security_scheme_names': sorted(str(name)[:100] for name in schemes)[:30], 'operations_without_declared_security': no_security[:100], 'operations_without_declared_security_count': len(no_security), 'servers': servers[:20], 'external_or_non_https_servers': external_servers[:20]}

def has_framing_policy(headers: dict[str, str]) -> bool:
    csp_directives = {
        parts[0].lower() for directive in headers.get("content-security-policy", "").split(";")
        if len(parts := directive.split()) > 1
    }
    return (
        "frame-ancestors" in csp_directives
        or headers.get("x-frame-options", "").strip().lower() in {"deny", "sameorigin"}
    )


def page_header_issues(status: int, headers: dict[str, str]) -> list[dict[str, str]]:
    if not 200 <= status < 300 or status in {204, 205}:
        return []
    is_html = headers.get("content-type", "").split(";", 1)[0].strip().lower() == "text/html"
    issues = [
        {"title": f"Missing {name}", "remediation": remediation}
        for name, (_, remediation) in SECURITY_HEADERS.items()
        if (is_html or name in {"strict-transport-security", "x-content-type-options"})
        and not headers.get(name, "").strip()
    ]
    nosniff = headers.get("x-content-type-options", "").strip().lower()
    if nosniff and nosniff != "nosniff":
        issues.append({
            "title": "X-Content-Type-Options value is not nosniff",
            "remediation": "Set X-Content-Type-Options to nosniff.",
        })
    if is_html and not has_framing_policy(headers):
        issues.append({
            "title": "HTML response lacks an explicit framing policy",
            "remediation": "Set CSP frame-ancestors to the origins allowed to embed this page, or use 'none' if framing is unnecessary.",
        })
    return issues


def inspect_page_response(findings: list[dict], path: str, status: int, headers: dict[str, str]):
    if status in {404, 410}:
        add_finding(findings, "PAGE-NOT-FOUND", "Crawled page is unavailable", "Low",
                    f"The response for {path} returned HTTP {status}.",
                    "Update stale links or restore the page if it should be available.")
    elif 500 <= status < 600:
        add_finding(findings, "PAGE-SERVER-ERROR", "Crawled page returned a server error", "Medium",
                    f"The response for {path} returned HTTP {status}.",
                    "Review application and proxy logs for this route and correct the cause of the error.")

    if 200 <= status < 300 and "text/html" in headers.get("content-type", "").lower() and not has_framing_policy(headers):
        add_finding(findings, "HTML-FRAME-PROTECTION", "HTML response lacks an explicit framing policy", "Low",
                    f"The HTML response for {path} declared neither CSP frame-ancestors nor a recognized X-Frame-Options value.",
                    "Set CSP frame-ancestors to the origins allowed to embed this page, or use 'none' if framing is unnecessary.")

    cache_directives = {part.partition("=")[0].strip().lower()
                        for part in headers.get("cache-control", "").split(",")}
    if (headers.get("set-cookie") and cache_directives.intersection({"public", "s-maxage"})
            and not cache_directives.intersection({"private", "no-store"})):
        add_finding(findings, "COOKIE-SHARED-CACHE", "Cookie-setting response allows shared caching", "Medium",
                    f"The response for {path} sets a cookie and declares public or s-maxage caching.",
                    "Review whether the response is personalized. Apply private or no-store to sensitive responses and confirm reverse proxy cache behavior.")


def inspect_cookie_attributes(findings: list[dict], path: str, raw_cookies: str) -> set[str]:
    missing: set[str] = set()
    for cookie in raw_cookies.splitlines():
        pair, *attributes = cookie.split(";")
        name, separator, _ = pair.partition("=")
        if not name.strip() or not separator:
            continue

        parsed = {}
        for attribute in attributes:
            key, _, value = attribute.partition("=")
            parsed[key.strip().lower()] = value.strip().lower()
        missing.update(label for label in ("Secure", "HttpOnly", "SameSite") if label.lower() not in parsed)

        if parsed.get("samesite") == "none" and "secure" not in parsed:
            add_finding(findings, "COOKIE-SAMESITE-NONE-INSECURE", "SameSite=None cookie lacks Secure", "Medium",
                        f"A cookie on {path} declares SameSite=None without Secure. Browsers may reject it.",
                        "Set Secure for cookies that require SameSite=None, or choose Lax or Strict where appropriate.")
        elif "samesite" in parsed and parsed["samesite"] not in {"strict", "lax", "none"}:
            add_finding(findings, "COOKIE-SAMESITE-INVALID", "Cookie has an invalid SameSite value", "Low",
                        f"A cookie on {path} declares an unrecognized SameSite value.",
                        "Set SameSite to Strict, Lax, or None according to the intended cookie behavior.")
    return missing


def inspect_password_form(findings: list[dict], hostname: str, path: str, form: dict):
    method = form["method"].strip()
    if method == "dialog":
        return
    if method != "post":
        add_finding(findings, "PASSWORD-FORM-GET", "Password form uses default or explicit GET", "High",
                    f"A password form on {path} can place credentials in its submission URL.",
                    "Use POST over HTTPS and keep credentials out of query strings.")
    try:
        action = urlsplit(urljoin(f"https://{hostname}{path}", form["action"]))
        outside_origin = action.scheme != "https" or action.hostname != hostname or action.port not in {None, 443}
    except ValueError:
        return
    if outside_origin:
        add_finding(findings, "PASSWORD-FORM-EXTERNAL", "Password form submits outside the verified HTTPS origin", "High",
                    f"A password form on {path} declares an action outside the verified HTTPS origin.",
                    "Submit credentials only to a trusted HTTPS endpoint on the verified application origin.")


def run_passive_assessment(hostname: str, *, entry_path: str | None = None) -> dict:
    findings: list[dict] = []
    addresses: list[str] = []
    tls: dict | None = None
    pages: list[dict] = []
    diagnostics: list[dict] = []
    initial_path = entry_path or "/"
    queue = deque([initial_path])
    scheduled = {initial_path}
    page_limit = MAX_PAGES if entry_path is None else 1
    linked_from: dict[str, set[str]] = {}
    dropped_links = False
    started = time.monotonic()
    first_status: int | None = None
    website_checks: list[dict] = []
    mixed_content_count = 0
    form_count = 0
    password_form_count = 0
    exposed_server_values: set[str] = set()
    cookie_issues: set[str] = set()

    while queue and time.monotonic() - started < MAX_SCAN_SECONDS:
        path = queue.popleft()
        try:
            status, headers, body, resolved, page_tls = fetch_page(hostname, path)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            diagnostics.append({"path": path, "status": None, "header_issues": []})
            add_finding(findings, f"PAGE-CONNECTION-{len(diagnostics)}", "Could not inspect an in-scope page", "Info",
                        f"Path {path}: {type(exc).__name__}.", "Review availability and repeat the assessment if appropriate.")
            continue
        if not addresses:
            addresses = resolved
        if first_status is None:
            first_status = status
            tls = page_tls
            website_checks = review_response(
                hostname, path, status, headers, tls, body,
                complete_body=len(body) < MAX_BODY_BYTES, audit_origin=CORS_PROBE_ORIGIN,
            )
            days_left = tls.get("certificate_days_remaining") if tls else None
            if days_left is not None and days_left < 14:
                add_finding(findings, "TLS-CERT-EXPIRING", "TLS certificate expires soon", "Medium",
                            f"Certificate has {days_left} days remaining.",
                            "Renew the certificate and automate renewal monitoring.")

        pages.append({"path": path, "status": status, "content_type": headers.get("content-type", "")[:120]})
        diagnostics.append({"path": path, "status": status, "header_issues": page_header_issues(status, headers)})
        inspect_page_response(findings, path, status, headers)
        for name, (severity, remediation) in SECURITY_HEADERS.items():
            if name not in headers:
                add_finding(findings, f"HEADER-{name.upper()}",
                            f"Missing {name}", severity,
                            f"The HTTPS response for {path} did not include {name}.", remediation)
        allowed_origin = headers.get("access-control-allow-origin", "").strip()
        allow_credentials = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        if allowed_origin == CORS_PROBE_ORIGIN and allow_credentials:
            add_finding(findings, "CORS-REFLECTED-CREDENTIALS", "CORS reflects an untrusted origin with credentials enabled", "High",
                        f"The response for {path} allowed the scanner's untrusted Origin and also enabled credentials. Sensitive-data exposure depends on endpoint behavior and requires manual validation.",
                        "Use an explicit allowlist of trusted origins; never reflect arbitrary Origin values when credentials are enabled.")
        elif allowed_origin == CORS_PROBE_ORIGIN:
            add_finding(findings, "CORS-REFLECTED-ORIGIN", "CORS reflects an untrusted origin", "Medium",
                        f"The response for {path} returned Access-Control-Allow-Origin for the scanner's untrusted Origin.",
                        "Use an explicit allowlist of trusted origins and review whether the endpoint returns sensitive data.")
        elif allowed_origin == "*":
            add_finding(findings, "CORS-WILDCARD", "Wildcard CORS policy observed", "Info",
                        f"The response for {path} allows any origin. Browsers do not permit wildcard origins with credentialed requests.",
                        "Confirm that the resource is intentionally public; use a narrower origin policy for sensitive data.")
        if headers.get("content-security-policy") and ("'unsafe-inline'" in headers["content-security-policy"] or "'unsafe-eval'" in headers["content-security-policy"]):
            add_finding(findings, "CSP-UNSAFE-DIRECTIVE", "Content Security Policy uses unsafe directives", "Medium",
                        f"The response for {path} includes unsafe-inline or unsafe-eval.",
                        "Prefer nonce- or hash-based script policies and remove unsafe directives where possible.")
        for name in ("server", "x-powered-by"):
            if headers.get(name):
                exposed_server_values.add(f"{name}: {headers[name][:160]}")
        cookie_issues.update(inspect_cookie_attributes(findings, path, headers.get("set-cookie", "")))
        content_type = headers.get("content-type", "").lower()
        if "text/html" in content_type and body:
            parser = PageInspector()
            try:
                parser.feed(body.decode("utf-8", errors="replace"))
            except (AssertionError, ValueError):
                add_finding(findings, f"PAGE-HTML-PARSE-{len(diagnostics)}", "HTML metadata could not be fully inspected", "Info",
                            f"The HTML parser could not finish on {path}. Response status and headers were collected.",
                            "Review the page markup and repeat the assessment after correcting invalid output.")
            mixed_content_count += len(parser.mixed_content)
            form_count += len(parser.forms)
            password_form_count += sum(1 for form in parser.forms if form["has_password"])
            for form in parser.forms:
                if form["has_password"]:
                    inspect_password_form(findings, hostname, path, form)
            for link in parser.links if entry_path is None else ():
                candidate = same_origin_crawl_path(hostname, path, link)
                if not candidate or candidate == path:
                    continue
                if candidate not in scheduled:
                    if len(scheduled) >= page_limit:
                        dropped_links = True
                        continue
                    scheduled.add(candidate)
                    queue.append(candidate)
                linked_from.setdefault(candidate, set()).add(path)

    for diagnostic in diagnostics:
        diagnostic["linked_from"] = sorted(linked_from.get(diagnostic["path"], ()))

    api_inventory = None
    api_spec_path = None
    spec_paths = ('/openapi.json', '/api/openapi.json', '/swagger.json') if entry_path is None else ()
    for candidate in spec_paths:
        if time.monotonic() - started >= MAX_SCAN_SECONDS: break
        try:
            spec_status, spec_headers, spec_body, _, _ = fetch_page(hostname, candidate)
            if spec_status == 200 and 'json' in spec_headers.get('content-type', '').lower():
                parsed = json.loads(spec_body.decode('utf-8', errors='replace'))
                api_inventory = inspect_openapi_document(parsed, hostname)
                if api_inventory:
                    api_spec_path = candidate
                    break
        except (OSError, ssl.SSLError, TimeoutError, http.client.HTTPException, ValueError, json.JSONDecodeError):
            continue
    if api_inventory:
        add_finding(findings, 'API-SPEC-DISCOVERED', 'OpenAPI or Swagger specification discovered', 'Info',
                    f"Found an API specification at {api_spec_path}: {api_inventory['path_count']} paths and {api_inventory['operation_count']} operations. No API operations were invoked.",
                    'Review the published API specification and ensure it exposes only intended documentation and routes.')
        if api_inventory['operations_without_declared_security_count']:
            add_finding(findings, 'API-SECURITY-UNDECLARED', 'API operations lack declared security requirements', 'Info',
                        f"{api_inventory['operations_without_declared_security_count']} documented operation(s) have no effective OpenAPI security declaration. This does not prove the live endpoints are unauthenticated.",
                        'Review each operation and document its intended authentication requirement. Verify enforcement separately with authorized test accounts.')
        if api_inventory['external_or_non_https_servers']:
            add_finding(findings, 'API-SERVER-URL', 'API specification advertises external or non-HTTPS servers', 'Medium',
                        '; '.join(api_inventory['external_or_non_https_servers']),
                        'Use HTTPS server URLs and ensure every advertised API host is trusted and intentionally in scope.')

    if first_status is None:
        add_finding(findings, "HTTPS-CONNECTION-FAILED", "Could not complete a verified HTTPS check", "High",
                    "The initial HTTPS endpoint could not be inspected.", "Check HTTPS availability, certificate validity, and server connectivity.")
    if cookie_issues:
        add_finding(findings, "COOKIE-ATTRIBUTES", "Observed cookie attributes may be incomplete", "Medium",
                    "Observed Set-Cookie headers lack one or more of: " + ", ".join(sorted(cookie_issues)) + ".",
                    "Set Secure, HttpOnly, and an appropriate SameSite attribute on session cookies. Review each cookie individually.")
    if mixed_content_count:
        add_finding(findings, "MIXED-CONTENT", "HTTP resources referenced by HTTPS pages", "Medium",
                    f"Found {mixed_content_count} HTTP resource reference(s) in inspected HTML.",
                    "Serve scripts, styles, images, and frames over HTTPS and remove insecure resource URLs.")
    if exposed_server_values:
        add_finding(findings, "SERVER-BANNER", "Server technology headers are exposed", "Info",
                    "; ".join(sorted(exposed_server_values)),
                    "Consider minimizing unnecessary server and framework version disclosure.")
    if password_form_count:
        add_finding(findings, "PASSWORD-FORMS-OBSERVED", "Password forms discovered", "Info",
                    f"Observed {password_form_count} password form(s) across {len(pages)} inspected page(s); no credentials were submitted.",
                    "Review authentication flows, CSRF defenses, rate limiting, MFA, and session lifecycle manually or with a separately authorized test plan.")

    for check in website_checks:
        if check["status"] == "observed":
            add_finding(
                findings, check["id"], check["title"], check["severity"],
                f"Observation from the initial response for {entry_path or '/'}.", check["remediation"],
            )

    findings.append({
        "id": "HTTP-STATUS",
        "title": "HTTPS pages inspected",
        "severity": "Info",
        "evidence": f"Inspected {len(pages)} same-origin page(s); initial response status: {first_status if first_status is not None else 'unavailable'}. Redirects and external links were not followed.",
        "remediation": "Review the findings and manually validate context-dependent controls.",
    })
    return {
        "hostname": hostname,
        "entry_path": entry_path,
        "resolved_addresses": addresses,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "tls": tls,
        "pages": pages,
        "page_diagnostics": diagnostics,
        "api_inventory": api_inventory,
        "api_spec_path": api_spec_path,
        "crawl": {
            "pages_inspected": len(pages),
            "page_limit": page_limit,
            "forms_observed": form_count,
            "password_forms_observed": password_form_count,
            "mixed_content_references": mixed_content_count,
            "crawl_truncated": bool(queue) or dropped_links,
        },
        "findings": findings,
        "website_checks": website_checks,
        "summary": {
            "total": len(findings),
            "critical": sum(f["severity"] == "Critical" for f in findings),
            "high": sum(f["severity"] == "High" for f in findings),
            "medium": sum(f["severity"] == "Medium" for f in findings),
            "low": sum(f["severity"] == "Low" for f in findings),
        },
        "scope": "Single-page HTTPS GET assessment of the supplied URL path. Observations include TLS, headers, cookies, and HTML metadata." if entry_path is not None else "Non-destructive HTTPS assessment with bounded same-origin GET crawling, TLS metadata, security headers, cookie attributes, CORS observation, CSP directives, mixed-content references, and passive OpenAPI/Swagger specification discovery. API operations are inventoried but never invoked. No form submissions, authentication attempts, exploit payloads, or state-changing requests.",
    }
