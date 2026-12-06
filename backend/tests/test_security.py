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
