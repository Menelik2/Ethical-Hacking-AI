from app.scanner import build_http_request


def test_http_request_uses_crlf_and_closes_connection():
    request = build_http_request("example.org")
    assert request.startswith(b"GET / HTTP/1.1\\r\\nHost: example.org\\r\\n")
    assert b"Connection: close\\r\\n\\r\\n" in request
    assert b"\\\\r\\\\n" not in request
