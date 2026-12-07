from app.scanner import PageInspector, build_http_request, inspect_openapi_document, same_origin_crawl_path


def test_http_request_uses_crlf_and_closes_connection():
    request = build_http_request("example.org")
    assert request.startswith(b"GET / HTTP/1.1\r\nHost: example.org\r\n")
    assert b"Connection: close\r\n\r\n" in request
    assert b"Origin: https://ehai-audit.invalid\r\n" in request
    assert b"\\r\\n" not in request



def test_crawl_only_accepts_same_origin_https_urls():
    assert same_origin_crawl_path("example.org", "/", "/account") == "/account"
    assert same_origin_crawl_path("example.org", "/", "https://example.org/docs?q=1#top") == "/docs"
    assert same_origin_crawl_path("example.org", "/", "https://evil.example/") is None
    assert same_origin_crawl_path("example.org", "/", "http://example.org/") is None
    assert same_origin_crawl_path("example.org", "/", "https://example.org:8443/") is None
    assert same_origin_crawl_path("example.org", "/", "//127.0.0.1/admin") is None


def test_page_inspector_collects_links_forms_and_mixed_content():
    parser = PageInspector()
    parser.feed(
        '<a href="/about">About</a>'
        '<img src="http://cdn.example.org/image.png">'
        '<form action="/login" method="post"><input type="password"></form>'
    )
    assert parser.links == ["/about"]
    assert parser.mixed_content == ["http://cdn.example.org/image.png"]
    assert parser.forms == [{"action": "/login", "method": "post", "has_password": True}]


def test_http_request_rejects_crlf_path_injection():
    import pytest
    with pytest.raises(ValueError):
        build_http_request("example.org", "/\r\nHost: attacker.example")



def test_openapi_inventory_reports_operations_without_declared_security():
    result = inspect_openapi_document({
        'openapi': '3.0.3',
        'servers': [{'url': 'https://example.org'}],
        'components': {'securitySchemes': {'bearerAuth': {'type': 'http', 'scheme': 'bearer'}}},
        'security': [{'bearerAuth': []}],
        'paths': {
            '/private': {'get': {'responses': {'200': {'description': 'ok'}}}},
            '/public': {'get': {'security': [], 'responses': {'200': {'description': 'ok'}}}},
        },
    }, 'example.org')
    assert result['operation_count'] == 2
    assert result['security_scheme_names'] == ['bearerAuth']
    assert result['operations_without_declared_security_count'] == 1
    assert result['operations_without_declared_security'][0] == {'path': '/public', 'method': 'GET'}
    assert result['external_or_non_https_servers'] == []


def test_openapi_inventory_flags_non_https_or_external_server_urls():
    result = inspect_openapi_document({
        'swagger': '2.0',
        'schemes': ['http'],
        'host': 'api.example.net',
        'basePath': '/v1',
        'paths': {'/items': {'get': {'responses': {'200': {'description': 'ok'}}}}},
    }, 'example.org')
    assert result is not None
    assert result['operation_count'] == 1
    assert result['external_or_non_https_servers'] == ['http://api.example.net/v1']


def test_openapi_inventory_ignores_non_spec_json():
    assert inspect_openapi_document({'message': 'not an API schema'}, 'example.org') is None


def test_passive_assessment_adds_observed_findings_without_fetching_form_actions(monkeypatch):
    from app import scanner

    requests = []

    def fetch_page(hostname, path):
        assert hostname == "example.org"
        requests.append(path)
        if path == "/":
            return (
                200,
                {
                    "content-type": "text/html",
                    "set-cookie": "session=secure-httponly-marker; SameSite=None",
                    "cache-control": "public, max-age=120",
                },
                b'<a href="/gone">Gone</a><a href="/error">Error</a>'
                b'<form action="https://example.org:8443/login?secret=private-fixture"><input type="password"></form>',
                [],
                None,
            )
        return (500 if path == "/error" else 404), {}, b"", [], None

    monkeypatch.setattr(scanner, "fetch_page", fetch_page)
    report = scanner.run_passive_assessment("example.org")
    findings = {finding["id"]: finding for finding in report["findings"]}
    assert {
        "PAGE-NOT-FOUND", "PAGE-SERVER-ERROR", "HTML-FRAME-PROTECTION", "COOKIE-SHARED-CACHE",
        "COOKIE-SAMESITE-NONE-INSECURE", "COOKIE-ATTRIBUTES", "PASSWORD-FORM-GET", "PASSWORD-FORM-EXTERNAL",
    } <= findings.keys()
    assert "HttpOnly" in findings["COOKIE-ATTRIBUTES"]["evidence"]
    assert "Secure" in findings["COOKIE-ATTRIBUTES"]["evidence"]
    assert "secure-httponly-marker" not in str(findings)
    assert "private-fixture" not in str(findings)
    assert requests == ["/", "/gone", "/error", "/openapi.json", "/api/openapi.json", "/swagger.json"]


def test_protected_response_does_not_emit_new_configuration_findings():
    from app.scanner import inspect_cookie_attributes, inspect_page_response, inspect_password_form

    findings = []
    cookie = "session=value; sECure; HTTPOnly; SameSite=Lax"
    inspect_page_response(findings, "/", 200, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "cache-control": "s-maxage=120, private",
        "set-cookie": cookie,
    })
    assert inspect_cookie_attributes(findings, "/", cookie) == set()
    assert inspect_cookie_attributes(findings, "/", "") == set()
    inspect_password_form(findings, "example.org", "/", {"method": "post", "action": "https://example.org:443/login"})
    inspect_password_form(findings, "example.org", "/", {"method": "dialog", "action": ""})
    assert findings == []


def test_single_url_inspection_fetches_only_the_supplied_path(monkeypatch):
    from app import scanner

    requests = []

    def fetch_page(hostname, path):
        requests.append((hostname, path))
        return 200, {"content-type": "text/html"}, b'<a href="/other-page">Other</a>', [], None

    monkeypatch.setattr(scanner, "fetch_page", fetch_page)
    report = scanner.run_passive_assessment("example.org", entry_path="/docs")
    assert requests == [("example.org", "/docs")]
    assert report["entry_path"] == "/docs"
    assert report["crawl"]["pages_inspected"] == 1
    assert report["crawl"]["page_limit"] == 1
    assert report["crawl"]["crawl_truncated"] is False
    assert report["api_inventory"] is None
    assert len(report["website_checks"]) == 53
    assert sum(finding["id"] == "HEADER-STRICT-TRANSPORT-SECURITY" for finding in report["findings"]) == 1
    assert any(finding["id"] == "HTML-FRAME-PROTECTION" for finding in report["findings"])
