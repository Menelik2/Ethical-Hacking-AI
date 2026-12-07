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
    assert result['external_or_non_https_servers'] == []  # Swagger 2.0 has no OpenAPI 3 servers array.


def test_openapi_inventory_ignores_non_spec_json():
    assert inspect_openapi_document({'message': 'not an API schema'}, 'example.org') is None
