"""Optional Tor onion index crawler — metadata only, OFF by default."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from koopa.collectors import NotConfigured
from koopa.modules.darkweb.feed import VictimRecord, truncate_snippet
from koopa.modules.darkweb.settings import DarkwebSettings, effective_config

log = logging.getLogger("koopa.darkweb.onion")

_HTML_TYPES = ("text/html", "application/xhtml+xml", "text/plain")
_VICTIM_LINE = re.compile(
    r"(?P<name>[A-Za-z0-9][A-Za-z0-9 .,&'\-]{2,80})\s*[|/\-]\s*(?P<domain>[a-z0-9.-]+\.[a-z]{2,})",
    re.I,
)


@dataclass
class LeakSite:
    name: str
    onion: str
    parser: str = "list_items"


def load_leak_sites(path: str | Path | None = None) -> list[LeakSite]:
    if path:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    else:
        raw = (
            resources.files("koopa.modules.darkweb.data")
            .joinpath("leak_sites.json")
            .read_text(encoding="utf-8")
        )
        data = json.loads(raw)
    out: list[LeakSite] = []
    for row in data:
        out.append(
            LeakSite(
                name=str(row["name"]),
                onion=str(row["onion"]),
                parser=str(row.get("parser") or "list_items"),
            )
        )
    return out


def leak_sites_from_groups(groups: list[dict[str, Any]]) -> list[LeakSite]:
    """Live, enabled onion data-leak sites from ransomware.live ``/groups``."""
    out: list[LeakSite] = []
    seen: set[str] = set()
    for g in groups:
        for loc in g.get("locations") or []:
            fqdn = str(loc.get("fqdn") or "")
            if not (loc.get("available") and loc.get("enabled") and loc.get("type") == "DLS"):
                continue
            if not fqdn.endswith(".onion") or fqdn in seen:
                continue
            seen.add(fqdn)
            url = str(loc.get("slug") or f"http://{fqdn}/")
            out.append(LeakSite(name=str(g.get("name") or fqdn), onion=url))
    return out


async def fetch_leak_sites(settings: DarkwebSettings) -> list[LeakSite]:
    url = f"{settings.ransomware_base.rstrip('/')}/groups"
    headers = {"User-Agent": settings.user_agent, "Accept": "application/json"}
    async with httpx.AsyncClient(timeout=settings.http_timeout) as client:
        resp = await client.get(url, headers=headers)
        resp.raise_for_status()
        return leak_sites_from_groups(resp.json())


def _ensure_onion_url(url: str) -> str:
    host = urlparse(url).hostname or ""
    if not host.endswith(".onion"):
        raise ValueError(f"refusing non-onion URL: {url}")
    return url


def parse_index_html(
    html: str,
    *,
    group: str,
    parser: str = "list_items",
    snippet_max: int = 500,
) -> list[VictimRecord]:
    """Extract victim name/domain pairs from a plain HTML index (no JS)."""
    text = re.sub(r"(?is)<script.*?>.*?</script>", " ", html)
    text = re.sub(r"(?is)<style.*?>.*?</style>", " ", text)
    text = re.sub(r"(?is)<[^>]+>", "\n", text)
    text = re.sub(r"[ \t]+", " ", text)
    records: list[VictimRecord] = []
    seen: set[tuple[str, str]] = set()
    for line in text.splitlines():
        line = line.strip()
        if len(line) < 5:
            continue
        m = _VICTIM_LINE.search(line)
        if not m:
            continue
        name, domain = m.group("name").strip(), m.group("domain").lower()
        key = (name.casefold(), domain)
        if key in seen:
            continue
        seen.add(key)
        records.append(
            VictimRecord(
                victim=name,
                group=group,
                domain=domain,
                description=truncate_snippet(line, snippet_max),
                claim_url=None,
                source="onion-watch",
            )
        )
    return records


class OnionFetcher:
    """SOCKS-only HTML fetcher with size / content-type guards."""

    def __init__(self, settings: DarkwebSettings):
        if not settings.tor_enabled:
            raise NotConfigured("darkweb.onion-watch needs KOOPA_DARKWEB_TOR_ENABLED=true")
        self._settings = settings

    async def fetch_index(self, url: str) -> str:
        url = _ensure_onion_url(url)
        proxies = self._settings.tor_socks
        headers = {
            "User-Agent": self._settings.user_agent,
            "Accept": "text/html, text/plain;q=0.9",
        }
        # httpx 0.28+ uses proxy=; keep mount for broader versions via transport kwargs
        async with httpx.AsyncClient(
            timeout=self._settings.tor_timeout,
            proxy=proxies,
            follow_redirects=False,
            headers=headers,
        ) as client:
            resp = await client.get(url)
            ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
            if ctype and not any(ctype.startswith(t) for t in _HTML_TYPES):
                raise ValueError(f"refusing non-text content-type: {ctype}")
            body = resp.content
            if len(body) > self._settings.tor_max_bytes:
                raise ValueError("onion response exceeds size cap")
            resp.raise_for_status()
            return body.decode("utf-8", errors="replace")


class FakeOnionFetcher:
    """Offline: map onion URL → HTML fixture string."""

    def __init__(self, pages: dict[str, str] | None = None):
        self.pages = pages or {}

    async def fetch_index(self, url: str) -> str:
        _ensure_onion_url(url)
        if url not in self.pages:
            raise LookupError(f"no fixture for {url}")
        html = self.pages[url]
        if len(html.encode()) > 512_000:
            raise ValueError("onion response exceeds size cap")
        return html


def make_onion_fetcher(config: dict[str, Any] | None = None) -> OnionFetcher | FakeOnionFetcher:
    cfg = effective_config(config)
    if config and config.get("fake"):
        return FakeOnionFetcher(config.get("pages") or {})
    return OnionFetcher(cfg)
