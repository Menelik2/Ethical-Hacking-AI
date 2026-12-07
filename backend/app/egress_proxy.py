"""Minimal outbound CONNECT proxy for worker HTTPS traffic.

Only CONNECT host:443 is accepted. DNS answers must all be globally routable,
and the proxy connects to a validated, pinned address to avoid DNS rebinding.
"""
from __future__ import annotations

import select
import socket
import socketserver
from urllib.parse import urlsplit

from .security import normalize_hostname, resolve_public_addresses

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 3128
MAX_HEADER_BYTES = 16384
IDLE_TIMEOUT_SECONDS = 60


def parse_connect_target(request_line: str) -> str:
    parts = request_line.split()
    if len(parts) != 3 or parts[0].upper() != "CONNECT" or parts[2] not in {"HTTP/1.0", "HTTP/1.1"}:
        raise ValueError("Only HTTP CONNECT is supported.")
    authority = parts[1]
    if authority.count(":") != 1:
        raise ValueError("Only hostname:443 CONNECT targets are supported.")
    hostname, port = authority.rsplit(":", 1)
    if port != "443" or not hostname:
        raise ValueError("Only HTTPS port 443 is allowed.")
    return normalize_hostname(hostname)


class ConnectProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client = self.request
        client.settimeout(5)
        upstream = None
        try:
            raw_headers = bytearray()
            while b"\r\n\r\n" not in raw_headers:
                chunk = client.recv(2048)
                if not chunk:
                    return
                raw_headers.extend(chunk)
                if len(raw_headers) > MAX_HEADER_BYTES:
                    raise ValueError("Proxy request headers are too large.")
            header_text = bytes(raw_headers).split(b"\r\n\r\n", 1)[0].decode("ascii")
            lines = header_text.split("\r\n")
            hostname = parse_connect_target(lines[0])
            addresses = resolve_public_addresses(hostname)
            pinned_ip = addresses[0]
            upstream = socket.create_connection((pinned_ip, 443), timeout=5)
            upstream.settimeout(None)
            client.settimeout(None)
            client.sendall(
                f"HTTP/1.1 200 Connection Established\r\n"
                f"X-Resolved-Address: {pinned_ip}\r\n"
                "Connection: keep-alive\r\n\r\n".encode("ascii")
            )
            self._relay(client, upstream)
        except (ValueError, UnicodeError, OSError, TimeoutError):
            try:
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
        finally:
            if upstream is not None:
                upstream.close()

    @staticmethod
    def _relay(client: socket.socket, upstream: socket.socket) -> None:
        peers = (client, upstream)
        while True:
            readable, _, exceptional = select.select(peers, (), peers, IDLE_TIMEOUT_SECONDS)
            if exceptional or not readable:
                return
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                destination = upstream if source is client else client
                destination.sendall(data)


class ThreadedProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


def main() -> None:
    with ThreadedProxyServer((LISTEN_HOST, LISTEN_PORT), ConnectProxyHandler) as server:
        server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()
