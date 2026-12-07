from app.scanner import PageInspector, build_http_request, same_origin_crawl_path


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
