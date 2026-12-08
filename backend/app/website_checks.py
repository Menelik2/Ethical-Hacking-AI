"""Defensive checks over a previously collected HTTPS response."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit


class AuditMarkup(HTMLParser):
    TAGS = {"a", "base", "form", "iframe", "img", "link", "meta", "script"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements: dict[str, list[dict[str, str]]] = {tag: [] for tag in self.TAGS}

    def handle_starttag(self, tag, attrs):
        if tag in self.elements:
            self.elements[tag].append({name: value or "" for name, value in attrs})


def _url(base: str, value: str):
    try:
        parsed = urlsplit(urljoin(base, value))
        port = parsed.port
        if port is None:
            port = {"http": 80, "https": 443}.get(parsed.scheme)
        return parsed, (parsed.scheme, parsed.hostname, port)
    except ValueError:
        return None, None


def _csp_directives(value: str) -> dict[str, list[str]]:
    directives = {}
    for clause in value.split(";"):
        parts = clause.split()
        if parts:
            directives.setdefault(parts[0].lower(), [source.lower() for source in parts[1:]])
    return directives


def _cookies(value: str) -> list[tuple[str, dict[str, str]]]:
    cookies = []
    for header in value.splitlines():
        pair, *attributes = header.split(";")
        name, separator, _ = pair.partition("=")
        if not separator or not name.strip():
            continue
        fields = {}
        for attribute in attributes:
            key, _, attribute_value = attribute.partition("=")
            fields[key.strip().lower()] = attribute_value.strip()
        cookies.append((name.strip(), fields))
    return cookies


def review_response(
    hostname: str, path: str, status: int, headers: dict[str, str], tls: dict | None,
    body: bytes, *, complete_body: bool, audit_origin: str,
) -> list[dict]:
    """Return a coverage row for each check without exposing response values."""
    results = []
    group = "Transport and routing"

    def check(id, title, observed, fix, severity="Low"):
        results.append({
            "id": id,
            "group": group,
            "title": title,
            "status": "not_applicable" if observed is None else "observed" if observed else "clear",
            "remediation": fix,
            "severity": severity,
        })

    def value(header):
        return headers.get(header, "").strip().lower()

    base = f"https://{hostname}{path}"
    _, origin = _url(base, base)
    protocol = (tls or {}).get("protocol")
    cipher = (tls or {}).get("cipher")
    remaining = (tls or {}).get("certificate_days_remaining")
    redirect = status in {301, 302, 303, 307, 308}
    location = headers.get("location", "")
    destination, _ = _url(base, location) if redirect and location else (None, None)

    check("TLS-CERT-EXPIRING", "TLS certificate expires soon", remaining < 14 if remaining is not None else None,
          "Renew the certificate and monitor the expiry date.", "Medium")
    check("WEB-TLS-PROTOCOL", "Negotiated a legacy TLS version", protocol in {"SSLv3", "TLSv1", "TLSv1.1"} if protocol else None,
          "Require TLS 1.2 or later and verify that supported clients can connect.", "Medium")
    check("WEB-TLS-CIPHER", "Negotiated a legacy cipher", bool(re.search(r"(?:RC4|3DES|DES-CBC|NULL|EXPORT)", cipher, re.I)) if cipher else None,
          "Remove legacy cipher suites and use an up-to-date TLS configuration.", "Medium")
    check("PAGE-NOT-FOUND", "Page returned HTTP 404 or 410", status in {404, 410},
          "Correct stale links or restore the page if it should be available.")
    check("PAGE-SERVER-ERROR", "Page returned a server error", status >= 500,
          "Review application and proxy logs for the affected page.", "Medium")
    check("WEB-REDIRECT-NO-LOCATION", "Redirect response lacks Location", not location if redirect else None,
          "Set a valid Location header for the intended redirect.")
    check("WEB-REDIRECT-HTTP", "Redirect points to HTTP", destination.scheme == "http" if destination else None,
          "Use an HTTPS redirect destination to preserve transport encryption.", "Medium")
    check("WEB-REDIRECT-CREDENTIALS", "Redirect URL includes embedded credentials",
          destination.username is not None or destination.password is not None if destination else None,
          "Remove user information from redirect URLs and rotate exposed credentials.")
    check("WEB-REDIRECT-SENSITIVE-QUERY", "Redirect has a credential-like query parameter",
          any(key.lower() in {"password", "api_key", "access_token", "refresh_token", "session_id"}
              for key, _ in parse_qsl(destination.query, keep_blank_values=True)) if destination else None,
          "Review whether the parameter contains sensitive data. Keep reusable secrets out of URLs.")

    group = "HTTP headers"
    media_type = value("content-type").split(";")[0].strip()
    html = media_type == "text/html"
    hsts = value("strict-transport-security")
    max_age = re.search(r'(?:^|;)\s*max-age\s*=\s*(?:"([0-9]+)"|([0-9]+))\s*(?:;|$)', hsts)
    age = (max_age[1] or max_age[2]).lstrip("0") or "0" if max_age else None
    referrer = value("referrer-policy").split(",")
    xfo = value("x-frame-options")
    check("HEADER-STRICT-TRANSPORT-SECURITY", "HSTS header is missing", "strict-transport-security" not in headers,
          "Set HSTS after checking that HTTPS is available for the intended scope.", "High")
    check("WEB-HSTS-INVALID", "HSTS lacks a numeric max-age", max_age is None if "strict-transport-security" in headers else None,
          "Configure a numeric max-age in the Strict-Transport-Security header.")
    check("WEB-HSTS-ZERO", "HSTS is disabled by max-age=0", age == "0" if age is not None else None,
          "Use a positive max-age once HTTPS is ready.", "Medium")
    check("WEB-HSTS-SHORT", "HSTS lifetime is under 30 days",
          len(age) <= 7 and 0 < int(age) < 2_592_000 if age is not None else None,
          "Review the deployment stage and increase max-age once HTTPS is established.")
    check("WEB-MIME-MISSING", "Response body has no Content-Type", not media_type if body else None,
          "Set Content-Type to the media type the application actually serves.")
    check("WEB-MIME-FORMAT", "Content-Type has an invalid media type format",
          not re.fullmatch(r"[!#$%&'*+.^_`|~a-z0-9-]+/[!#$%&'*+.^_`|~a-z0-9-]+", media_type) if media_type else None,
          "Use a valid type/subtype such as text/html or application/json.")
    check("HEADER-X-CONTENT-TYPE-OPTIONS", "X-Content-Type-Options header is missing", "x-content-type-options" not in headers,
          "Set X-Content-Type-Options to nosniff.", "Medium")
    check("WEB-NOSNIFF-INVALID", "X-Content-Type-Options value is not nosniff",
          value("x-content-type-options") != "nosniff" if "x-content-type-options" in headers else None,
          "Set the header to nosniff so browsers recognize it.")
    check("WEB-REFERRER-UNSAFE", "Referrer-Policy ends in unsafe-url", referrer[-1].strip() == "unsafe-url" if value("referrer-policy") else None,
          "Choose a stricter policy when page paths could contain sensitive data.")
    check("WEB-XFO-INVALID", "X-Frame-Options has an unrecognized value", xfo not in {"deny", "sameorigin"} if "x-frame-options" in headers else None,
          "Use DENY or SAMEORIGIN, or configure CSP frame-ancestors.")
    check("WEB-HPKP", "Deprecated Public-Key-Pins header is present",
          bool(value("public-key-pins") or value("public-key-pins-report-only")),
          "Remove the deprecated header and monitor certificate issuance separately.")
    check("WEB-XSS-AUDITOR", "Legacy browser XSS auditor is enabled", bool(re.match(r"^1(?:\s*;|$)", value("x-xss-protection"))),
          "Use a modern Content Security Policy and review whether the legacy header can be disabled.")

    group = "Browser and cross-origin policy"
    csp = _csp_directives(value("content-security-policy"))
    scripts = csp.get("script-src-elem", csp.get("script-src", csp.get("default-src", [])))
    credentials = value("access-control-allow-credentials") == "true"
    allowed_origin = value("access-control-allow-origin")
    vary = {item.strip() for item in value("vary").split(",")}

    check("WEB-CSP-REPORT-ONLY", "Only report-only CSP was observed", not csp if value("content-security-policy-report-only") else None,
          "Validate the policy in report-only mode and deploy an enforcing CSP when ready.")
    check("WEB-CSP-SCRIPTS-WILDCARD", "CSP allows a broad script source", any(source in {"*", "http:", "https:"} for source in scripts) if csp else None,
          "Restrict script sources to the origins or nonces needed by the application.", "Medium")
    check("WEB-CSP-OBJECTS", "CSP does not disable object embeds",
          csp.get("object-src", csp.get("default-src")) != ["'none'"] if csp and html else None,
          "Use object-src 'none' if the application does not require plugins or object embeds.")
    check("WEB-CSP-BASE", "CSP lacks a base-uri directive", not csp.get("base-uri") if csp and html else None,
          "Add base-uri 'self' or 'none' according to the application design.")
    check("WEB-CSP-FORM", "CSP lacks a form-action directive", not csp.get("form-action") if csp and html else None,
          "Restrict form-action to the destinations the application trusts.")
    check("WEB-CORS-NULL", "CORS explicitly allows the null origin", allowed_origin == "null" if allowed_origin else None,
          "Use explicit trusted origins and review whether null origins need access.")
    check("WEB-CORS-STAR-CREDENTIALS", "CORS combines wildcard origin and credentials",
          allowed_origin == "*" and credentials if allowed_origin else None,
          "Use a trusted origin allowlist for credentialed requests. Browsers reject the wildcard combination.")
    check("WEB-CORS-VARY", "Vary does not include Origin on a reflected CORS response",
          not vary.intersection({"origin", "*"}) if allowed_origin == audit_origin else None,
          "When response headers depend on Origin, configure Vary: Origin or isolate the cached variants.")

    group = "Cookies and caching"
    cookies = _cookies(headers.get("set-cookie", ""))

    def any_cookie(predicate):
        return any(predicate(name, fields) for name, fields in cookies) if cookies else None

    check("WEB-COOKIE-SECURE", "A cookie lacks Secure", any_cookie(lambda _, fields: "secure" not in fields),
          "Enable Secure for cookies that must only be sent over HTTPS.")
    check("WEB-COOKIE-HTTPONLY", "A cookie lacks HttpOnly", any_cookie(lambda _, fields: "httponly" not in fields),
          "Use HttpOnly for session cookies and others that JavaScript does not need to read.")
    check("WEB-COOKIE-SAMESITE", "A cookie lacks an explicit SameSite attribute", any_cookie(lambda _, fields: "samesite" not in fields),
          "Set SameSite explicitly according to the intended cross-site behavior.")
    check("COOKIE-SAMESITE-INVALID", "A cookie declares an invalid SameSite value",
          any_cookie(lambda _, fields: "samesite" in fields and fields["samesite"].lower() not in {"strict", "lax", "none"}),
          "Use Strict, Lax, or None.")
    check("COOKIE-SAMESITE-NONE-INSECURE", "SameSite=None cookie lacks Secure",
          any_cookie(lambda _, fields: fields.get("samesite", "").lower() == "none" and "secure" not in fields),
          "Add Secure for SameSite=None or choose Lax or Strict.", "Medium")
    check("WEB-COOKIE-SECURE-PREFIX", "__Secure- cookie lacks Secure",
          any_cookie(lambda name, fields: name.lower().startswith("__secure-") and "secure" not in fields),
          "Add Secure to meet the prefix requirements.")
    check("WEB-COOKIE-HOST-PREFIX", "__Host- cookie attributes conflict with its prefix",
          any_cookie(lambda name, fields: name.lower().startswith("__host-") and
                     ("secure" not in fields or "domain" in fields or fields.get("path") != "/")),
          "Add Secure and Path=/ and omit Domain on __Host- cookies.")
    check("WEB-COOKIE-PARTITIONED", "Partitioned cookie lacks Secure",
          any_cookie(lambda _, fields: "partitioned" in fields and "secure" not in fields),
          "Use Secure on partitioned cookies so browsers can accept them.")
    check("WEB-COOKIE-PATH", "Cookie has an invalid Path attribute",
          any_cookie(lambda _, fields: "path" in fields and not fields["path"].startswith("/")),
          "Use an absolute Path value or let the browser select the default path.")
    check("WEB-COOKIE-MAX-AGE", "Cookie has an invalid Max-Age attribute",
          any_cookie(lambda _, fields: "max-age" in fields and not re.fullmatch(r"-?[0-9]+", fields["max-age"])),
          "Use an integer Max-Age or omit it for a session cookie.")
    check("WEB-COOKIE-PARENT-DOMAIN", "A cookie declares a broader parent domain",
          any_cookie(lambda _, fields: bool(fields.get("domain")) and hostname.endswith("." + fields["domain"].lstrip(".").lower())),
          "For sensitive cookies, prefer host-only scope unless subdomains need to share them.")
    cache = {part.partition("=")[0].strip() for part in value("cache-control").split(",")}
    check("COOKIE-SHARED-CACHE", "Cookie-setting response allows shared caching",
          bool(cache.intersection({"public", "s-maxage"})) and not cache.intersection({"private", "no-store"}) if cookies else None,
          "Review whether the response is personalized and use private or no-store when appropriate.", "Medium")

    group = "HTML resources and forms"
    markup = AuditMarkup()
    html_available = html and 200 <= status < 300 and bool(body) and complete_body
    if html_available:
        try:
            markup.feed(body.decode("utf-8", errors="replace"))
            markup.close()
        except (AssertionError, ValueError):
            html_available = False

    def any_element(tag, predicate):
        elements = markup.elements[tag]
        return any(predicate(attrs) for attrs in elements) if html_available and elements else None

    def insecure(attrs, key):
        return attrs.get(key, "").strip().lower().startswith("http://")

    def external(attrs, key):
        target = attrs.get(key, "").strip()
        parsed, target_origin = _url(base, target)
        return bool(target and parsed and parsed.scheme in {"https", "http"} and target_origin != origin)

    def same_origin_frame(attrs):
        source = attrs.get("src", "").strip()
        return "srcdoc" in attrs or not source or source == "about:blank" or _url(base, source)[1] == origin

    check("WEB-HTML-HTTP-SCRIPT", "HTML loads a script over HTTP", any_element("script", lambda attrs: insecure(attrs, "src")),
          "Serve scripts over HTTPS.", "Medium")
    check("WEB-HTML-HTTP-STYLE", "HTML loads a stylesheet over HTTP",
          any_element("link", lambda attrs: "stylesheet" in attrs.get("rel", "").lower().split() and insecure(attrs, "href")),
          "Serve stylesheets over HTTPS.", "Medium")
    check("WEB-HTML-HTTP-FRAME", "HTML embeds a frame over HTTP", any_element("iframe", lambda attrs: insecure(attrs, "src")),
          "Use HTTPS iframe sources.", "Medium")
    check("WEB-HTML-HTTP-IMAGE", "HTML loads an image over HTTP", any_element("img", lambda attrs: insecure(attrs, "src")),
          "Use HTTPS image sources.")
    check("WEB-HTML-FORM-HTTP", "HTML form declares an HTTP action", any_element("form", lambda attrs: insecure(attrs, "action")),
          "Submit forms to HTTPS destinations.", "Medium")
    check("WEB-HTML-BASE-EXTERNAL", "HTML declares a cross-origin base URL", any_element("base", lambda attrs: external(attrs, "href")),
          "Review the base URL and set a restrictive CSP base-uri directive.")
    check("WEB-HTML-SCRIPT-INTEGRITY", "Cross-origin script lacks Subresource Integrity",
          any_element("script", lambda attrs: external(attrs, "src") and not attrs.get("integrity", "").strip()),
          "For stable third-party scripts, use an integrity hash or serve a reviewed copy from your origin.")
    check("WEB-HTML-STYLE-INTEGRITY", "Cross-origin stylesheet lacks Subresource Integrity",
          any_element("link", lambda attrs: "stylesheet" in attrs.get("rel", "").lower().split() and
                      external(attrs, "href") and not attrs.get("integrity", "").strip()),
          "For stable third-party stylesheets, use an integrity hash or serve a reviewed copy from your origin.")
    check("WEB-HTML-IFRAME-SANDBOX", "Same-origin iframe sandbox allows scripts and same-origin access",
          any_element("iframe", lambda attrs: "sandbox" in attrs and same_origin_frame(attrs) and
                      {"allow-scripts", "allow-same-origin"} <= set(attrs["sandbox"].lower().split())),
          "Grant only the sandbox capabilities the frame needs. Consider serving untrusted framed content from a separate origin.")
    check("WEB-HTML-OPENER", "A new-tab link explicitly enables opener access",
          any_element("a", lambda attrs: attrs.get("target", "").lower() == "_blank" and
                      "opener" in attrs.get("rel", "").lower().split() and
                      not {"noopener", "noreferrer"}.intersection(attrs.get("rel", "").lower().split())),
          "Use noopener for external or untrusted destinations so the destination cannot access the opener.")
    check("WEB-HTML-CSP-FRAMING-META", "CSP frame-ancestors is declared in a meta element",
          any_element("meta", lambda attrs: attrs.get("http-equiv", "").lower() == "content-security-policy" and
                      "frame-ancestors" in _csp_directives(attrs.get("content", ""))),
          "Send frame-ancestors in the HTTP Content-Security-Policy header.")
    check("WEB-HTML-CSP-REPORT-META", "CSP report-only policy is declared in a meta element",
          any_element("meta", lambda attrs: attrs.get("http-equiv", "").lower() == "content-security-policy-report-only"),
          "Send Content-Security-Policy-Report-Only as an HTTP response header.")

    return results
