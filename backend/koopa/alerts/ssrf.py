"""Refuse webhook targets that resolve to private / metadata addresses."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from koopa.config import get_settings


class UnsafeURL(ValueError):
    pass


def _is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or ip in ipaddress.ip_network("169.254.0.0/16")
        or ip in ipaddress.ip_network("fd00::/8")
    )


def validate_webhook_url(url: str) -> str:
    """Return the normalised URL or raise UnsafeURL."""
    settings = get_settings()
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("https", "http"):
        raise UnsafeURL("webhook URL must be http(s)")
    if parsed.scheme == "http" and not settings.alerts_allow_http:
        raise UnsafeURL("http webhooks are disabled (set KOOPA_ALERTS_ALLOW_HTTP=true for dev)")
    if not parsed.hostname:
        raise UnsafeURL("webhook URL has no hostname")
    host = parsed.hostname
    # Dev-only allowlist (e.g. docker compose service name); still requires ALLOW_HTTP for http.
    if host.lower() in settings.alert_dev_allow_host_set():
        return url.strip()
    try:
        # Literal IP in the URL
        ip = ipaddress.ip_address(host)
        if _is_blocked(ip):
            raise UnsafeURL(f"webhook host resolves to a blocked address: {ip}")
    except ValueError:
        # Hostname: resolve all A/AAAA records
        try:
            infos = socket.getaddrinfo(host, parsed.port or None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise UnsafeURL(f"cannot resolve webhook host: {host}") from exc
        if not infos:
            raise UnsafeURL(f"cannot resolve webhook host: {host}") from None
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if _is_blocked(ip):
                raise UnsafeURL(f"webhook host resolves to a blocked address: {ip}") from None
    return url.strip()
