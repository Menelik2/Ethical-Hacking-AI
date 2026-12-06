import pytest

from app.security import normalize_hostname


def test_normalize_hostname_accepts_domain_and_url():
    assert normalize_hostname("HTTPS://Example.COM/path") == "example.com"
    assert normalize_hostname("example.com.") == "example.com"


@pytest.mark.parametrize("value", ["", "https://", "example.com:8443", "example.com/path", "http://127.0.0.1"])
def test_normalize_hostname_rejects_invalid_or_non_hostname_input(value):
    with pytest.raises(ValueError):
        normalize_hostname(value)
