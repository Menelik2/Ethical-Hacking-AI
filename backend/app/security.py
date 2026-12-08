"""Target verification and network safety policy for authorized passive assessments."""
from __future__ import annotations

import ipaddress
import re
import secrets
import socket
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit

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


def normalize_inspection_url(value: str) -> tuple[str, str]:
    """Accept a public HTTPS page address without credentials or private URL parameters."""
    raw = value.strip()
    if re.search(r"[\s\x00-\x1f\x7f\\?#]", raw):
        raise ValueError("Use an HTTPS URL without whitespace, query parameters, or a fragment.")
    try:
        parsed = urlsplit(raw)
        valid_origin = (
            parsed.scheme == "https" and parsed.hostname
            and parsed.username is None and parsed.password is None
            and parsed.port in (None, 443)
        )
    except ValueError:
        valid_origin = False
    if not valid_origin:
        raise ValueError("Use an HTTPS URL on port 443 without embedded credentials.")
    hostname = normalize_hostname(parsed.hostname)
    if not re.fullmatch(r"[a-z0-9.-]+", hostname):
        raise ValueError("Use a valid website hostname.")

    path = parsed.path or "/"
    if re.search(r"%(?![0-9a-fA-F]{2})", path):
        raise ValueError("The URL contains invalid percent encoding.")
    decoded = unquote(path)
    if (decoded.startswith("//") or re.search(r"[\x00-\x1f\x7f\\?#]", decoded)
            or any(part in {".", ".."} for part in decoded.split("/"))):
        raise ValueError("Use a direct, normalized page path.")
    encoded = quote(path, safe="/-._~!$&'()*+,;=:@%")
    if len(encoded) > 2048:
        raise ValueError("The URL path exceeds 2,048 characters.")
    return hostname, encoded


def is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        if address.is_site_local or address.scope_id is not None:
            return False
        address = address.ipv4_mapped or address
    return address.is_global and not (address.is_multicast or address.is_reserved)


def resolve_public_addresses(hostname: str) -> list[str]:
    """Resolve A/AAAA records and reject the host if any answer is non-public."""
    addresses: set[str] = set()
    try:
        for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM):
            addresses.add(item[4][0])
    except socket.gaierror as exc:
        raise ValueError("Hostname did not resolve to an address.") from exc
    if not addresses:
        raise ValueError("Hostname has no usable address.")
    for value in addresses:
        if not is_public_address(value):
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
