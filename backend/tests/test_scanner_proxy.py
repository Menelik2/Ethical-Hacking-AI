import socket

import pytest

from app import scanner


class FakeProxySocket:
    def __init__(self):
        self.sent = b""
        self.timeout = None
        self.closed = False

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        return (
            b"HTTP/1.1 200 Connection Established\r\n"
            b"X-Resolved-Address: 1.1.1.1\r\n\r\n"
        )

    def settimeout(self, value):
        self.timeout = value

    def close(self):
        self.closed = True


def test_scanner_uses_proxy_confirmed_public_ip(monkeypatch):
    fake = FakeProxySocket()
    monkeypatch.setenv("HTTPS_PROXY", "http://egress-proxy:3128")
    monkeypatch.setenv("REQUIRE_EGRESS_PROXY", "true")
    monkeypatch.setattr(socket, "create_connection", lambda address, timeout: fake)

    connection, addresses = scanner.open_target_socket("example.org")

    assert connection is fake
    assert addresses == ["1.1.1.1"]
    assert b"CONNECT example.org:443 HTTP/1.1\r\n" in fake.sent
    assert fake.timeout == 5


def test_scanner_requires_proxy_when_configured(monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.setenv("REQUIRE_EGRESS_PROXY", "true")

    with pytest.raises(OSError, match="required HTTPS egress proxy"):
        scanner.open_target_socket("example.org")


def test_scanner_rejects_nonpublic_proxy_confirmation(monkeypatch):
    fake = FakeProxySocket()
    monkeypatch.setenv("HTTPS_PROXY", "http://egress-proxy:3128")
    monkeypatch.setattr(socket, "create_connection", lambda address, timeout: fake)
    monkeypatch.setattr(fake, "recv", lambda size: (
        b"HTTP/1.1 200 Connection Established\r\nX-Resolved-Address: 224.0.0.1\r\n\r\n"
    ))

    with pytest.raises(OSError, match="public pinned destination"):
        scanner.open_target_socket("example.org")

    assert fake.closed
