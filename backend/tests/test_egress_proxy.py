import pytest

from app.egress_proxy import parse_connect_target


def test_proxy_accepts_only_https_connect():
    assert parse_connect_target("CONNECT example.org:443 HTTP/1.1") == "example.org"


@pytest.mark.parametrize("request_text", [
    "GET https://example.org/ HTTP/1.1",
    "CONNECT example.org:80 HTTP/1.1",
    "CONNECT example.org:8443 HTTP/1.1",
    "CONNECT example.org HTTP/1.1",
    "CONNECT example.org:443 HTTP/2",
])
def test_proxy_rejects_non_https_or_malformed_requests(request_text):
    with pytest.raises(ValueError):
        parse_connect_target(request_text)
