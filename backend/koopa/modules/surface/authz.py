"""Per-asset active-scan authorisation."""

from __future__ import annotations

import ipaddress
from typing import Any

ATTESTATION = "I own or am authorised to test this asset"

_SCAN_TYPES = frozenset({"domain", "ip_range"})
_SCAN_ATTR_EXACT = frozenset(
    {
        "scan_authorized",
        "scan_authorized_at",
        "scan_authorized_by",
        "scan_attestation",
    }
)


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


def strip_scan_authorization(attributes: dict[str, Any] | None) -> dict[str, Any]:
    """Remove scan-consent keys so only the surface authorize API can set them."""
    out: dict[str, Any] = {}
    for key, value in (attributes or {}).items():
        if key in _SCAN_ATTR_EXACT or key.startswith("scan_authorized"):
            continue
        out[key] = value
    return out


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def host_ips(addresses: list[Any] | None) -> list[str]:
    """IPv4/IPv6 entries from a host ``addresses`` list (ignore CNAME strings)."""
    out: list[str] = []
    for item in addresses or []:
        s = str(item).strip()
        if s and _looks_like_ip(s):
            out.append(s)
    return out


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


def _authorized_domains(authorized: list[dict[str, Any]]) -> list[str]:
    return [
        str(a.get("value", "")).lower().strip().lstrip(".")
        for a in authorized
        if a.get("type") == "domain" and a.get("value")
    ]


def cname_targets_third_party(cname_chain: list[str] | None, authorized_domains: list[str]) -> bool:
    """True when any CNAME target sits outside authorised tenant domains."""
    if not cname_chain:
        return False
    for raw in cname_chain:
        target = str(raw).lower().strip().rstrip(".")
        if not target:
            continue
        if any(target == d or target.endswith("." + d) for d in authorized_domains if d):
            continue
        return True
    return False


def active_scan_allowed(
    *,
    fqdn: str,
    root_domain: str | None,
    addresses: list[Any] | None,
    cname_chain: list[str] | None,
    authorized: list[dict[str, Any]],
) -> bool:
    """Domain/IP scope plus third-party CNAME rule for active collectors."""
    ips = host_ips(addresses)
    if not host_in_authorized_scope(fqdn, ips, authorized, root_domain):
        return False
    domains = _authorized_domains(authorized)
    if not cname_targets_third_party(cname_chain, domains):
        return True
    # External CNAME (CDN/SaaS): active only when IPs sit in an authorised ip_range.
    ip_ranges = [a for a in authorized if a.get("type") == "ip_range"]
    if not ip_ranges:
        return False
    return host_in_authorized_scope(fqdn, ips, ip_ranges, root_domain)


def authorized_targets(
    hosts: list[Any],
    authorized: list[dict[str, Any]],
    *,
    scheme: str = "https",
    max_hosts: int = 200,
) -> list[str]:
    """Build active-scan URLs for hosts in authorised scope (shared by http-probe / vuln-scan)."""
    urls: list[str] = []
    for host in hosts:
        fqdn = getattr(host, "fqdn", None) or (host.get("fqdn") if isinstance(host, dict) else None)
        if not fqdn:
            continue
        root = getattr(host, "root_domain", None)
        if root is None and isinstance(host, dict):
            root = host.get("root_domain")
        addresses = getattr(host, "addresses", None)
        if addresses is None and isinstance(host, dict):
            addresses = host.get("addresses")
        chain = getattr(host, "cname_chain", None)
        if chain is None and isinstance(host, dict):
            chain = host.get("cname_chain")
        if not active_scan_allowed(
            fqdn=str(fqdn),
            root_domain=str(root) if root else None,
            addresses=list(addresses or []),
            cname_chain=list(chain or []),
            authorized=authorized,
        ):
            continue
        urls.append(f"{scheme}://{normalize_host(str(fqdn))}")
        if len(urls) >= max_hosts:
            break
    return urls


def normalize_host(fqdn: str) -> str:
    return fqdn.lower().strip().rstrip(".")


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
