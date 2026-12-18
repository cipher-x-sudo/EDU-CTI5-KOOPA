"""Extra passive subdomain sources (HackerTarget, Anubis, Wayback CDX).

Each source has its own timeout; failures are recorded and do not abort the run.
AlienVault OTX is omitted until an API key is provided.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import httpx

log = logging.getLogger("koopa.surface.passive_dns")

DEFAULT_UA = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"


@dataclass
class PassiveSourceResult:
    source: str
    hosts: list[str] = field(default_factory=list)
    error: str | None = None


async def _get_text(
    url: str,
    *,
    timeout: float,
    user_agent: str,
    headers: dict[str, str] | None = None,
) -> tuple[str | None, str | None]:
    hdrs = {"User-Agent": user_agent, **(headers or {})}
    backoff = 1.0
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url, headers=hdrs)
            for _ in range(3):
                if resp.status_code != 429:
                    break
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)
                resp = await client.get(url, headers=hdrs)
            if resp.status_code >= 400:
                return None, f"HTTP {resp.status_code}"
            return resp.text, None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


async def _get_json(
    url: str,
    *,
    timeout: float,
    user_agent: str,
    headers: dict[str, str] | None = None,
) -> tuple[Any | None, str | None]:
    text, err = await _get_text(url, timeout=timeout, user_agent=user_agent, headers=headers)
    if err or text is None:
        return None, err
    import json

    try:
        return json.loads(text), None
    except ValueError as exc:
        return None, f"JSON: {exc}"


def _norm_host(raw: str, root: str) -> str | None:
    h = raw.strip().lower().removeprefix("*.")
    if not h or " " in h or "/" in h:
        return None
    if h == root or h.endswith("." + root):
        return h
    return None


async def hackertarget_hostsearch(
    root: str, *, timeout: float = 12.0, user_agent: str = DEFAULT_UA
) -> PassiveSourceResult:
    url = f"https://api.hackertarget.com/hostsearch/?q={quote(root)}"
    text, err = await _get_text(url, timeout=timeout, user_agent=user_agent)
    if err or text is None:
        return PassiveSourceResult("hackertarget", error=err or "empty")
    if "error" in text.lower()[:80] and "\n" not in text[:40]:
        return PassiveSourceResult("hackertarget", error=text.strip()[:200])
    hosts: list[str] = []
    for line in text.splitlines():
        part = line.split(",", 1)[0].strip()
        h = _norm_host(part, root)
        if h:
            hosts.append(h)
    return PassiveSourceResult("hackertarget", hosts=hosts)


async def anubis_subs(
    root: str, *, timeout: float = 12.0, user_agent: str = DEFAULT_UA
) -> PassiveSourceResult:
    url = f"https://jldc.me/anubis/subdomains/{quote(root)}"
    data, err = await _get_json(url, timeout=timeout, user_agent=user_agent)
    if err or data is None:
        return PassiveSourceResult("anubis", error=err or "empty")
    items = data if isinstance(data, list) else []
    hosts = []
    for item in items:
        h = _norm_host(str(item), root)
        if h:
            hosts.append(h)
    return PassiveSourceResult("anubis", hosts=hosts)


async def wayback_cdx(
    root: str, *, timeout: float = 15.0, user_agent: str = DEFAULT_UA, limit: int = 500
) -> PassiveSourceResult:
    # CDX: unique original URLs under *.{root}/*
    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url=*.{quote(root)}/*&output=json&fl=original&collapse=urlkey&limit={int(limit)}"
    )
    data, err = await _get_json(url, timeout=timeout, user_agent=user_agent)
    if err or data is None:
        return PassiveSourceResult("wayback", error=err or "empty")
    if not isinstance(data, list) or not data:
        return PassiveSourceResult("wayback", hosts=[])
    hosts: list[str] = []
    # First row is often the field header ["original"]
    for row in data[1:] if data and data[0] == ["original"] else data:
        if not row:
            continue
        original = row[0] if isinstance(row, list) else str(row)
        from urllib.parse import urlsplit

        host = (urlsplit(str(original)).hostname or "").lower()
        h = _norm_host(host, root)
        if h:
            hosts.append(h)
    return PassiveSourceResult("wayback", hosts=hosts)


async def gather_passive_subs(
    roots: list[str],
    *,
    timeout: float = 12.0,
    user_agent: str = DEFAULT_UA,
) -> tuple[list[str], list[str]]:
    """Run free passive sources for each root; return (hosts, notes)."""
    notes: list[str] = []
    hosts: list[str] = []
    for root in roots:
        results = await asyncio.gather(
            hackertarget_hostsearch(root, timeout=timeout, user_agent=user_agent),
            anubis_subs(root, timeout=timeout, user_agent=user_agent),
            wayback_cdx(root, timeout=max(timeout, 15.0), user_agent=user_agent),
        )
        for res in results:
            if res.error:
                notes.append(f"{res.source}/{root}: {res.error}")
            else:
                notes.append(f"{res.source}/{root}: {len(res.hosts)} hosts")
                hosts.extend(res.hosts)
    # Dedupe preserving order
    return list(dict.fromkeys(hosts)), notes
