"""Per-asset active-scan authorisation."""

from __future__ import annotations

import ipaddress
from typing import Any

ATTESTATION = "I own or am authorised to test this asset"

_SCAN_TYPES = frozenset({"domain", "ip_range"})


class NotAuthorized(Exception):
    """Raised when an active collector targets a non-authorised asset."""


def is_scan_authorized(asset: dict[str, Any]) -> bool:
    """Return True when ``asset`` has explicit scan consent."""
    if asset.get("type") not in _SCAN_TYPES:
        return False
    attrs = asset.get("attributes") or {}
    return bool(attrs.get("scan_authorized"))


def filter_authorized(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [a for a in assets if is_scan_authorized(a)]


def host_in_authorized_scope(
    hostname: str,
    addresses: list[str],
    authorized: list[dict[str, Any]],
    root_domain: str | None = None,
) -> bool:
    """True when ``hostname`` or resolved ``addresses`` fall under an authorised asset."""
    host = hostname.lower().strip().rstrip(".")
    root = (root_domain or host).lower()
    for asset in authorized:
        atype = asset.get("type")
        value = str(asset.get("value", "")).lower().strip()
        if atype == "domain":
            dom = value.lstrip(".")
            if host == dom or host.endswith("." + dom) or root == dom or root.endswith("." + dom):
                return True
        elif atype == "ip_range":
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                continue
            for addr in addresses:
                try:
                    if ipaddress.ip_address(addr) in net:
                        return True
                except ValueError:
                    continue
    return False


def require_active_auth(
    assets: list[dict[str, Any]],
    *,
    operation: str = "active scan",
) -> list[dict[str, Any]]:
    """Return authorised assets or raise ``NotAuthorized``."""
    authorized = filter_authorized(assets)
    if not authorized:
        raise NotAuthorized(f"skipped: not authorised for {operation}")
    return authorized
