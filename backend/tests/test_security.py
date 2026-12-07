import pytest

from app.security import normalize_hostname, resolve_public_addresses


def test_normalize_hostname_accepts_domain_and_url():
    assert normalize_hostname("HTTPS://Example.COM/path") == "example.com"
    assert normalize_hostname("example.com.") == "example.com"


@pytest.mark.parametrize("value", ["", "https://", "example.com:8443", "example.com/path"])
def test_normalize_hostname_rejects_invalid_input(value):
    with pytest.raises(ValueError):
        normalize_hostname(value)


def test_private_ip_targets_are_blocked():
    with pytest.raises(ValueError, match="non-public"):
        resolve_public_addresses("127.0.0.1")


def test_normalize_inspection_url_preserves_public_page_path():
    from app.security import normalize_inspection_url

    assert normalize_inspection_url("https://EXAMPLE.org:443/docs/café") == ("example.org", "/docs/caf%C3%A9")
    assert normalize_inspection_url("https://example.org") == ("example.org", "/")
