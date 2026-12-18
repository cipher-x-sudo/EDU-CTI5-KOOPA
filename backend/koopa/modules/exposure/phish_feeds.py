"""Phishing URL community feeds (OpenPhish; URLhaus when Auth-Key is set)."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from koopa.core.pipeline.textmatch import skeleton
from koopa.modules.exposure.assets import brand_terms, registered_domain

log = logging.getLogger("koopa.exposure.phish_feeds")

DEFAULT_UA = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"
OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/"


@dataclass
class PhishHit:
    url: str
    host: str
    source: str
    matched_terms: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except Exception:
        return ""


def match_url_to_brands(url: str, terms: list[str]) -> list[str]:
    """Return brand terms that appear in the URL/host (exact, hyphen, or compact)."""
    host = _host_of(url)
    blob = f"{host} {url}".casefold()
    sk = skeleton(blob).replace("-", "")
    compact = re.sub(r"[\s\-_.]+", "", sk)
    found: list[str] = []
    for t in terms:
        t_cf = t.casefold().strip()
        if len(t_cf) < 3:
            continue
        t_sk = skeleton(t_cf).replace("-", "")
        t_compact = re.sub(r"[\s\-_.]+", "", t_sk)
        if (
            t_cf in blob
            or t_sk in sk
            or (len(t_compact) >= 4 and t_compact in compact)
            or f"-{t_cf}" in host
            or f"{t_cf}-" in host
        ):
            found.append(t)
    return found


async def fetch_openphish(
    *, timeout: float = 20.0, user_agent: str = DEFAULT_UA, limit: int = 5000
) -> tuple[list[str], str | None]:
    backoff = 1.0
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(
                OPENPHISH_URL, headers={"User-Agent": user_agent, "Accept": "text/plain"}
            )
            for _ in range(3):
                if resp.status_code != 429:
                    break
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)
                resp = await client.get(
                    OPENPHISH_URL, headers={"User-Agent": user_agent, "Accept": "text/plain"}
                )
            if resp.status_code >= 400:
                return [], f"openphish HTTP {resp.status_code}"
            lines = [ln.strip() for ln in resp.text.splitlines() if ln.strip().startswith("http")]
            return lines[:limit], None
    except Exception as exc:
        return [], f"openphish {type(exc).__name__}: {exc}"


async def fetch_urlhaus(
    *,
    auth_key: str,
    timeout: float = 20.0,
    user_agent: str = DEFAULT_UA,
    limit: int = 1000,
) -> tuple[list[str], str | None]:
    """URLhaus recent URLs — requires free Auth-Key from abuse.ch."""
    headers = {
        "User-Agent": user_agent,
        "Accept": "application/json",
        "Auth-Key": auth_key.strip(),
    }
    backoff = 1.0
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(URLHAUS_RECENT, headers=headers)
            for _ in range(3):
                if resp.status_code != 429:
                    break
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)
                resp = await client.get(URLHAUS_RECENT, headers=headers)
            if resp.status_code >= 400:
                return [], f"urlhaus HTTP {resp.status_code}"
            data = resp.json()
            urls_raw = data.get("urls") if isinstance(data, dict) else data
            if not isinstance(urls_raw, list):
                return [], "urlhaus: unexpected JSON"
            out: list[str] = []
            for item in urls_raw[:limit]:
                if isinstance(item, dict) and item.get("url"):
                    out.append(str(item["url"]))
                elif isinstance(item, str):
                    out.append(item)
            return out, None
    except Exception as exc:
        return [], f"urlhaus {type(exc).__name__}: {exc}"


async def collect_phish_hits(
    assets: list[dict[str, Any]],
    *,
    timeout: float = 20.0,
    user_agent: str = DEFAULT_UA,
    config: dict[str, Any] | None = None,
) -> tuple[list[PhishHit], list[str]]:
    """Fetch feeds and keep URLs that match tenant brand/alias/lookalike terms."""
    cfg = config or {}
    terms = brand_terms(assets)
    notes: list[str] = []
    hits: list[PhishHit] = []
    seen: set[str] = set()

    urls, err = await fetch_openphish(timeout=timeout, user_agent=user_agent)
    if err:
        notes.append(err)
    else:
        notes.append(f"openphish: {len(urls)} urls")
        for u in urls:
            matched = match_url_to_brands(u, terms)
            if not matched:
                continue
            key = u.casefold()
            if key in seen:
                continue
            seen.add(key)
            hits.append(
                PhishHit(url=u, host=_host_of(u), source="openphish", matched_terms=matched)
            )

    auth = str(
        cfg.get("urlhaus_auth_key") or os.environ.get("KOOPA_URLHAUS_AUTH_KEY") or ""
    ).strip()
    if auth:
        u_urls, u_err = await fetch_urlhaus(auth_key=auth, timeout=timeout, user_agent=user_agent)
        if u_err:
            notes.append(u_err)
        else:
            notes.append(f"urlhaus: {len(u_urls)} urls")
            for u in u_urls:
                matched = match_url_to_brands(u, terms)
                if not matched:
                    continue
                key = u.casefold()
                if key in seen:
                    continue
                seen.add(key)
                hits.append(
                    PhishHit(url=u, host=_host_of(u), source="urlhaus", matched_terms=matched)
                )
    else:
        notes.append("urlhaus: skipped (needs KOOPA_URLHAUS_AUTH_KEY)")

    # Drop URLs on owned domains
    from koopa.modules.exposure.assets import owned_domains

    owned = owned_domains(assets)
    filtered: list[PhishHit] = []
    for h in hits:
        reg = registered_domain(h.host) if h.host else None
        if reg and reg in owned:
            continue
        filtered.append(h)
    return filtered, notes
