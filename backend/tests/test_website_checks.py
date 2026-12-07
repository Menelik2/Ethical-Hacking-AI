from app.website_checks import review_response


def review(status=200, headers=None, tls=None, body=b"", *, complete=True):
    rows = review_response(
        "example.org", "/docs", status, headers or {}, tls, body,
        complete_body=complete, audit_origin="https://ehai-audit.invalid",
    )
    assert len(rows) == 53
    assert len({row["id"] for row in rows}) == len(rows)
    return {row["id"]: row["status"] for row in rows}


def test_checks_cover_configuration_without_exporting_response_content():
    headers = {
        "strict-transport-security": "max-age=0",
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": "script-src https:; default-src 'self'",
        "access-control-allow-origin": "https://ehai-audit.invalid",
        "set-cookie": "__Host-session=fixture-value; Path=/docs; SameSite=None; Partitioned",
        "cache-control": "public, s-maxage=60",
    }
    body = b'''
      <script src="http://cdn.example.org/app.js"></script>
      <iframe src="/frame" sandbox="allow-scripts allow-same-origin"></iframe>
      <meta http-equiv="content-security-policy" content="frame-ancestors 'none'">
    '''
    statuses = review(headers=headers, tls={"protocol": "TLSv1.1", "certificate_days_remaining": 9}, body=body)
    for check in (
        "TLS-CERT-EXPIRING", "WEB-TLS-PROTOCOL", "WEB-HSTS-ZERO", "WEB-CSP-SCRIPTS-WILDCARD",
        "WEB-CSP-BASE", "WEB-CORS-VARY", "WEB-COOKIE-HOST-PREFIX", "WEB-COOKIE-PARTITIONED",
        "COOKIE-SHARED-CACHE", "WEB-HTML-HTTP-SCRIPT", "WEB-HTML-SCRIPT-INTEGRITY",
        "WEB-HTML-IFRAME-SANDBOX", "WEB-HTML-CSP-FRAMING-META",
    ):
        assert statuses[check] == "observed", check
    assert statuses["WEB-HSTS-SHORT"] == "clear"
    assert statuses["WEB-TLS-CIPHER"] == "not_applicable"
    rows = review_response("example.org", "/docs", 200, headers, None, body, complete_body=True, audit_origin="https://ehai-audit.invalid")
    assert "fixture-value" not in str(rows)
    assert "cdn.example.org" not in str(rows)


def test_redirect_observations_do_not_require_fetching_destination():
    statuses = review(status=302, headers={"location": "http://example.net/review?access_token=fixture"})
    assert statuses["WEB-REDIRECT-HTTP"] == "observed"
    assert statuses["WEB-REDIRECT-SENSITIVE-QUERY"] == "observed"
    assert statuses["WEB-REDIRECT-NO-LOCATION"] == "clear"
    assert review(status=307)["WEB-REDIRECT-NO-LOCATION"] == "observed"


def test_checks_distinguish_healthy_controls_and_unavailable_html():
    headers = {
        "strict-transport-security": "max-age=31536000",
        "content-type": "text/html",
        "x-content-type-options": "nosniff",
        "set-cookie": "__Host-session=fixture; Secure; HttpOnly; Path=/; SameSite=Lax",
        "cache-control": "private, no-store",
    }
    statuses = review(headers=headers, tls={"protocol": "TLSv1.3"}, body=b'<script src="http://cdn.example.org/file"></script>', complete=False)
    assert statuses["WEB-HSTS-ZERO"] == "clear"
    assert statuses["WEB-COOKIE-HOST-PREFIX"] == "clear"
    assert statuses["COOKIE-SHARED-CACHE"] == "clear"
    assert statuses["WEB-TLS-PROTOCOL"] == "clear"
    assert statuses["WEB-HTML-HTTP-SCRIPT"] == "not_applicable"
    assert review(headers={"strict-transport-security": ""})["WEB-HSTS-INVALID"] == "observed"
