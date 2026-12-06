"""Target verification and network safety policy for authorized passive assessments."""
from __future__ import annotations

import ipaddress
import secrets
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import dns.resolver


@dataclass(frozen=True)
class TargetChallenge:
    hostname: str
    token: str
    record_name: str


def normalize_hostname(value: str) -> str:
    raw = value.strip().lower()
    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Enter a valid HTTP or HTTPS website URL.")
        raw = parsed.hostname
    raw = raw.rstrip(".")
    if not raw or "/" in raw or ":" in raw or len(raw) > 253:
        raise ValueError("Enter a valid hostname without a port or path.")
    try:
        return raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Hostname is not valid IDNA.") from exc


def resolve_public_addresses(hostname: str) -> list[str]:
    """Resolve A/AAAA records and reject the host if any answer is non-public."""
    addresses: set[str] = set()
    try:
        for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM):
            addresses.add(item[4][0].split("%")[0])
    except socket.gaierror as exc:
        raise ValueError("Hostname did not resolve to an address.") from exc
    if not addresses:
        raise ValueError("Hostname has no usable address.")
    for value in addresses:
        ip = ipaddress.ip_address(value)
        if not ip.is_global:
            raise ValueError("Target resolves to a non-public IP address and is blocked.")
    return sorted(addresses)


def issue_challenge(hostname: str) -> TargetChallenge:
    token = secrets.token_urlsafe(32)
    return TargetChallenge(
        hostname=hostname,
        token=token,
        record_name=f"_ehai-verification.{hostname}",
    )


def verify_dns_challenge(challenge: TargetChallenge) -> bool:
    try:
        answers = dns.resolver.resolve(challenge.record_name, "TXT", lifetime=4)
        for answer in answers:
            value = b"".join(answer.strings).decode("utf-8", errors="replace")
            if secrets.compare_digest(value, challenge.token):
                return True
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout, dns.resolver.NoNameservers):
        return False
    return False
