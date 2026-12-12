"""
Outbound-request guard (SSRF protection) and a hardened HTTP client.

An SSRF happens when the *server* is tricked into fetching a URL that points
back into the infrastructure: ``http://169.254.169.254/`` (cloud metadata),
``http://127.0.0.1:5432/`` (the database), or a private range.

The guard resolves the hostname first and checks the *resolved* IP, so a DNS
record pointing at 127.0.0.1 cannot be used to bypass a textual check.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
from urllib.parse import urlparse

from django.conf import settings

logger = logging.getLogger("django.security")


class SSRFError(Exception):
    """Raised when an outbound request is refused by the guard."""


# Ranges that must never be reachable from application code.
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),        # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),       # link-local + cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),             # unique local
    ipaddress.ip_network("fe80::/10"),            # link-local
    ipaddress.ip_network("ff00::/8"),             # multicast
]

_ALLOWED_SCHEMES = {"http", "https"}


def is_blocked_ip(ip: str) -> bool:
    """True when the address belongs to a forbidden range."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    for net in _BLOCKED_NETWORKS:
        if addr.version == net.version and addr in net:
            return True
    return False


def assert_safe_url(url: str) -> None:
    """
    Validate an outbound URL.

    Raises :class:`SSRFError` when the URL is malformed, uses a scheme other
    than http/https, points at a blocked address, or is not on the allowlist.
    """
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise SSRFError(f"Недопустимая схема: {scheme or '—'}")

    host = parsed.hostname
    if not host:
        raise SSRFError("В URL нет hostname")

    # explicit allowlist wins
    allowlist = [h.strip().lower() for h in getattr(settings, "OUTBOUND_ALLOWLIST", []) if h.strip()]
    if allowlist:
        if host.lower() not in allowlist:
            raise SSRFError(f"Хост {host} не в списке разрешённых")
        return

    # a literal IP is checked directly
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if is_blocked_ip(host):
            raise SSRFError(f"Адрес {host} указывает во внутреннюю сеть")
        return

    # a hostname is resolved and every returned address is checked
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSRFError(f"Не удалось разрешить {host}: {exc}") from exc

    for info in infos:
        ip = info[4][0]
        if is_blocked_ip(ip):
            raise SSRFError(f"{host} разрешается в {ip} — внутренний адрес")


def safe_get(url: str, timeout: float | None = None, **kwargs):
    """
    ``requests.get`` with the SSRF guard applied first.

    Redirects are disabled: a 302 to ``http://169.254.169.254/`` would
    otherwise slip past the check on the original URL.
    """
    import requests

    assert_safe_url(url)
    timeout = timeout if timeout is not None else float(getattr(settings, "OUTBOUND_TIMEOUT", 5))
    session = requests.Session()
    session.max_redirects = 0
    resp = session.get(url, timeout=timeout, allow_redirects=False, **kwargs)
    return resp
