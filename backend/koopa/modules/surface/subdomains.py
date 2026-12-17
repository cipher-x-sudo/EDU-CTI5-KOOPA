"""Domain / subdomain helpers (tenant scope, matching)."""

from __future__ import annotations

import asyncio
import socket
from typing import Any


def tenant_domains(assets: list[dict[str, Any]], *, include_vendor: bool = False) -> list[str]:
    """Root domains for passive discovery (tenant-owned only by default)."""
    domains: list[str] = []
    for a in assets:
        if a["type"] in ("domain", "email_domain"):
            v = a["value"].lower().strip().lstrip(".")
            if v and v not in domains:
                domains.append(v)
        if include_vendor and a["type"] == "vendor":
            for d in (a.get("attributes") or {}).get("domains", []):
                d = str(d).lower().strip()
                if d and d not in domains:
                    domains.append(d)
    return domains


def host_under_domain(fqdn: str, root: str) -> bool:
    fqdn = fqdn.lower().strip().rstrip(".")
    root = root.lower().strip().lstrip(".")
    return fqdn == root or fqdn.endswith("." + root)


def normalize_fqdn(name: str) -> str:
    return name.strip().lower().removeprefix("*.").rstrip(".")


def match_root_domain(fqdn: str, roots: list[str]) -> str | None:
    host = normalize_fqdn(fqdn)
    best: str | None = None
    for root in roots:
        r = normalize_fqdn(root)
        if host_under_domain(host, r) and (best is None or len(r) > len(best)):
            best = r
    return best


def crtsh_queries(roots: list[str]) -> list[str]:
    return [f"%.{r}" for r in roots]


def bootstrap_hostnames(roots: list[str]) -> list[str]:
    """Apex + www candidates for each tenant root (before DNS resolution)."""
    out: list[str] = []
    for root in roots:
        r = normalize_fqdn(root)
        if not r:
            continue
        for host in (r, f"www.{r}"):
            if host not in out:
                out.append(host)
    return out


async def resolve_bootstrap_hosts(roots: list[str]) -> dict[str, list[str]]:
    """Resolve apex and www.<root>; return only hosts that answer DNS."""
    loop = asyncio.get_running_loop()
    resolved: dict[str, list[str]] = {}
    for host in bootstrap_hostnames(roots):
        try:
            infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError:
            continue
        addrs = sorted({str(i[4][0]) for i in infos})
        if addrs:
            resolved[host] = addrs
    return resolved
