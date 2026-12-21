"""Phishing community feeds: OpenPhish, destroylist, Phishing.Database, optional URLhaus."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

import httpx

from koopa.core.pipeline.textmatch import skeleton
from koopa.modules.exposure.assets import brand_terms, registered_domain

log = logging.getLogger("koopa.exposure.phish_feeds")

DEFAULT_UA = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"
OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
DESTROYLIST_URL = "https://raw.githubusercontent.com/phishdestroy/destroylist/main/list.txt"
PHISHING_DB_LINKS_URL = "https://phish.co.za/latest/phishing-links-ACTIVE.txt"
PHISHING_DB_DOMAINS_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
    "phishing-domains-ACTIVE.txt"
)
DEFAULT_FEEDS = ("openphish", "destroylist", "phishing-database")
MAX_FEED_BYTES = 15_000_000
MAX_FEED_LINES = 400_000


@dataclass
class PhishHit:
    entry: str  # URL or bare domain, depending on kind
    host: str
    source: str
    matched_terms: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    kind: str = "url"  # "url" | "domain"


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except Exception:
        return ""


_DIGIT_LOOKALIKE = str.maketrans("0134578@$|", "oleastbasl")


def _short_skeleton(text: str) -> str:
    """Digit/symbol lookalikes only; keeps letter 'i' distinct from 'l'."""
    return text.casefold().translate(_DIGIT_LOOKALIKE)


@lru_cache(maxsize=256)
def _term_forms(term: str) -> tuple[str, str, str]:
    """casefold, skeleton and compact forms of a term; cached because feeds hold ~400k entries."""
    t_cf = term.casefold().strip()
    t_sk = skeleton(t_cf).replace("-", "")
    return t_cf, t_sk, re.sub(r"[\s\-_.]+", "", t_sk)


def _match_host_path(host: str, path: str, term: str) -> bool:
    """Match a brand term against host + path only (query strings are noise)."""
    t_cf, t_sk, t_compact = _term_forms(term)
    if len(t_cf) < 3:
        return False
    if len(t_compact) < 4:
        # Short terms (HBL, UBL): boundary match on host labels / path tokens only.
        t_short = re.sub(r"[^0-9a-z]+", "", _short_skeleton(t_cf))
        host_tokens = re.split(r"[^0-9a-z]+", _short_skeleton(host))
        if any(
            tok and (tok == t_short or tok.startswith(t_short) or tok.endswith(t_short))
            for tok in host_tokens
        ):
            return True
        path_tokens = re.split(r"[^0-9a-z]+", _short_skeleton(path))
        return any(tok == t_short for tok in path_tokens if tok)
    host_sk = skeleton(host)
    path_sk = skeleton(path)
    blob = f"{host_sk} {path_sk}".replace("-", "")
    return t_cf in f"{host} {path}" or t_sk in blob or t_compact in re.sub(r"[\s\-_.]+", "", blob)


def match_url_to_brands(url: str, terms: list[str]) -> list[str]:
    """Return brand terms that appear in the host or path (exact, hyphen, or compact)."""
    raw = url if "://" in url else f"http://{url}"
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        path = (parts.path or "").lower()
    except Exception:
        host, path = "", ""
    return [t for t in terms if _match_host_path(host, path, t)]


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


async def _fetch_lines(
    url: str,
    *,
    label: str,
    timeout: float,
    user_agent: str,
    max_bytes: int = MAX_FEED_BYTES,
    max_lines: int = MAX_FEED_LINES,
) -> tuple[list[str], str | None]:
    """Fetch a plain-text feed with 429 backoff; returns (lines, error_or_None)."""
    headers = {"User-Agent": user_agent, "Accept": "text/plain"}
    backoff = 1.0
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url, headers=headers)
            for _ in range(3):
                if resp.status_code != 429:
                    break
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)
                resp = await client.get(url, headers=headers)
            if resp.status_code >= 400:
                return [], f"{label} HTTP {resp.status_code}"
            text = resp.content[:max_bytes].decode("utf-8", errors="ignore")
            lines = [
                ln.strip()
                for ln in text.splitlines()
                if ln.strip() and not ln.lstrip().startswith("#")
            ]
            return lines[:max_lines], None
    except Exception as exc:
        return [], f"{label} {type(exc).__name__}: {exc}"


async def fetch_destroylist(
    *, timeout: float = 20.0, user_agent: str = DEFAULT_UA
) -> tuple[list[str], str | None]:
    """phishdestroy/destroylist primary domain list (MIT)."""
    lines, err = await _fetch_lines(
        DESTROYLIST_URL, label="destroylist", timeout=timeout, user_agent=user_agent
    )
    return [ln for ln in lines if " " not in ln], err


async def fetch_phishing_database_links(
    *, timeout: float = 20.0, user_agent: str = DEFAULT_UA
) -> tuple[list[str], str | None]:
    """Phishing.Database active phishing links (MIT)."""
    lines, err = await _fetch_lines(
        PHISHING_DB_LINKS_URL,
        label="phishing-database-links",
        timeout=timeout,
        user_agent=user_agent,
    )
    return [ln for ln in lines if ln.lower().startswith(("http://", "https://"))], err


async def fetch_phishing_database_domains(
    *, timeout: float = 20.0, user_agent: str = DEFAULT_UA
) -> tuple[list[str], str | None]:
    """Phishing.Database active phishing domains (MIT)."""
    lines, err = await _fetch_lines(
        PHISHING_DB_DOMAINS_URL,
        label="phishing-database-domains",
        timeout=timeout,
        user_agent=user_agent,
    )
    return [ln.lower() for ln in lines if " " not in ln], err


async def collect_phish_hits(
    assets: list[dict[str, Any]],
    *,
    timeout: float = 20.0,
    user_agent: str = DEFAULT_UA,
    config: dict[str, Any] | None = None,
) -> tuple[list[PhishHit], list[str]]:
    """Fetch configured feeds and keep entries that match tenant brand/alias terms."""
    cfg = config or {}
    terms = brand_terms(assets)
    notes: list[str] = []
    hits: list[PhishHit] = []
    seen: set[str] = set()
    sources = [str(s).lower() for s in (cfg.get("phish_feeds") or DEFAULT_FEEDS)]

    def add(entries: list[str], *, source: str, kind: str) -> None:
        for entry in entries:
            probe = entry if kind == "url" else f"http://{entry}/"
            matched = match_url_to_brands(probe, terms)
            if not matched:
                continue
            host = _host_of(entry) if kind == "url" else entry.lower()
            if not host or host in seen:
                continue
            seen.add(host)  # one hit per host across feeds
            hits.append(
                PhishHit(entry=entry, host=host, source=source, matched_terms=matched, kind=kind)
            )

    # Download every feed at once: a few MB each, so sequential fetches overran the run limit.
    async def none() -> tuple[list[str], str | None]:
        return [], None

    want = {
        "openphish": "openphish" in sources,
        "destroylist": "destroylist" in sources,
        "phishing-database": "phishing-database" in sources,
    }
    (urls, err), (dl_domains, dl_err), (links, lerr), (pdb_domains, derr) = await asyncio.gather(
        fetch_openphish(timeout=timeout, user_agent=user_agent) if want["openphish"] else none(),
        fetch_destroylist(timeout=timeout, user_agent=user_agent)
        if want["destroylist"]
        else none(),
        fetch_phishing_database_links(timeout=timeout, user_agent=user_agent)
        if want["phishing-database"]
        else none(),
        fetch_phishing_database_domains(timeout=timeout, user_agent=user_agent)
        if want["phishing-database"]
        else none(),
    )

    if want["openphish"]:
        if err:
            notes.append(err)
        else:
            notes.append(f"openphish: {len(urls)} urls")
            add(urls, source="openphish", kind="url")

    if want["destroylist"]:
        if dl_err:
            notes.append(dl_err)
        else:
            notes.append(f"destroylist: {len(dl_domains)} domains")
            add(dl_domains, source="destroylist", kind="domain")

    if want["phishing-database"]:
        if lerr:
            notes.append(lerr)
        if derr:
            notes.append(derr)
        if not lerr or not derr:
            notes.append(f"phishing-database: {len(links)} urls, {len(pdb_domains)} domains")
        add(links, source="phishing-database", kind="url")
        add(pdb_domains, source="phishing-database", kind="domain")

    auth = str(
        cfg.get("urlhaus_auth_key") or os.environ.get("KOOPA_URLHAUS_AUTH_KEY") or ""
    ).strip()
    if auth:
        u_urls, u_err = await fetch_urlhaus(auth_key=auth, timeout=timeout, user_agent=user_agent)
        if u_err:
            notes.append(u_err)
        else:
            notes.append(f"urlhaus: {len(u_urls)} urls")
            add(u_urls, source="urlhaus", kind="url")
    else:
        notes.append("urlhaus: skipped (needs KOOPA_URLHAUS_AUTH_KEY)")

    # Drop entries on owned domains
    from koopa.modules.exposure.assets import owned_domains

    owned = owned_domains(assets)
    filtered: list[PhishHit] = []
    for h in hits:
        reg = registered_domain(h.host) if h.host else None
        if reg and reg in owned:
            continue
        filtered.append(h)
    return filtered, notes
