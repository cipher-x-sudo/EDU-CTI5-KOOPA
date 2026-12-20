"""Ransomware.live (primary) and optional ransomwatch posts.json (legacy) clients."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote

import httpx

from koopa.modules.darkweb.settings import DarkwebSettings, effective_config

log = logging.getLogger("koopa.darkweb.feed")


@dataclass
class VictimRecord:
    victim: str
    group: str
    attackdate: datetime | None = None
    discovered: datetime | None = None
    domain: str | None = None
    country: str | None = None
    description: str = ""
    claim_url: str | None = None
    activity: str | None = None
    source: str = "ransomware.live"
    raw: dict[str, Any] = field(default_factory=dict)


class _RateLimiter:
    def __init__(self, limit: int, window: float):
        self._limit = limit
        self._window = window
        self._times: list[float] = []
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            cutoff = now - self._window
            self._times = [t for t in self._times if t > cutoff]
            if len(self._times) >= self._limit:
                sleep_for = self._times[0] + self._window - now
                if sleep_for > 0:
                    await asyncio.sleep(sleep_for)
            self._times.append(time.monotonic())


def _parse_dt(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).strip()
    with_context = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(with_context)
    except ValueError:
        for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(text[:19], fmt).replace(tzinfo=UTC)
                return dt
            except ValueError:
                continue
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def truncate_snippet(text: str, limit: int = 500) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def parse_victim_record(item: dict[str, Any], *, source: str, snippet_max: int) -> VictimRecord:
    victim = str(item.get("victim") or item.get("post_title") or item.get("name") or "").strip()
    group = str(item.get("group") or item.get("gang") or item.get("group_name") or "").strip()
    domain = item.get("domain") or item.get("website") or None
    if domain:
        domain = str(domain).lower().strip().removeprefix("https://").removeprefix("http://")
        domain = domain.split("/")[0] or None
    desc = str(item.get("description") or item.get("title") or item.get("post_title") or "")
    url = item.get("claim_url") or item.get("url") or item.get("link") or item.get("post_url")
    return VictimRecord(
        victim=victim,
        group=group,
        attackdate=_parse_dt(item.get("attackdate") or item.get("published") or item.get("date")),
        discovered=_parse_dt(item.get("discovered") or item.get("discovered_at")),
        domain=domain,
        country=(str(item["country"]).upper() if item.get("country") else None),
        description=truncate_snippet(desc, snippet_max),
        claim_url=str(url) if url else None,
        activity=str(item["activity"]) if item.get("activity") else None,
        source=source,
        raw={
            k: v
            for k, v in item.items()
            if k
            not in (
                "screenshot",
                "infostealer",  # never store stealer dumps / personal detail blobs
            )
        },
    )


@runtime_checkable
class RansomwareFeed(Protocol):
    async def recent_victims(self, limit: int = 100) -> list[VictimRecord]: ...

    async def search(self, keyword: str, limit: int = 50) -> list[VictimRecord]: ...


class HTTPRansomwareLive:
    def __init__(self, settings: DarkwebSettings):
        self._settings = settings
        self._limiter = _RateLimiter(settings.rate_limit, settings.rate_window_sec)

    async def _get(self, path: str) -> Any:
        await self._limiter.acquire()
        url = f"{self._settings.ransomware_base.rstrip('/')}/{path.lstrip('/')}"
        headers = {"User-Agent": self._settings.user_agent, "Accept": "application/json"}
        backoff = 1.0
        async with httpx.AsyncClient(timeout=self._settings.http_timeout) as client:
            resp = await client.get(url, headers=headers)
            for _ in range(5):
                if resp.status_code != 429:
                    break
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60.0)
                await self._limiter.acquire()
                resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            return resp.json()

    def _map(self, raw: Any) -> list[VictimRecord]:
        items = raw if isinstance(raw, list) else (raw.get("victims") or raw.get("data") or [])
        if not isinstance(items, list):
            return []
        out: list[VictimRecord] = []
        for item in items:
            if isinstance(item, dict):
                out.append(
                    parse_victim_record(
                        item,
                        source="ransomware.live",
                        snippet_max=self._settings.snippet_max_chars,
                    )
                )
        return out

    async def recent_victims(self, limit: int = 100) -> list[VictimRecord]:
        return self._map(await self._get("recentvictims"))[:limit]

    async def search(self, keyword: str, limit: int = 50) -> list[VictimRecord]:
        path = f"searchvictims/{quote(keyword.strip(), safe='')}"
        return self._map(await self._get(path))[:limit]


class FakeRansomwareFeed:
    def __init__(self, records: list[VictimRecord] | None = None):
        self.records = records or []

    async def recent_victims(self, limit: int = 100) -> list[VictimRecord]:
        return self.records[:limit]

    async def search(self, keyword: str, limit: int = 50) -> list[VictimRecord]:
        q = keyword.casefold()
        hits = [
            r
            for r in self.records
            if q in r.victim.casefold() or (r.domain and q in r.domain) or q in r.group.casefold()
        ]
        return hits[:limit]


class LegacyRansomwatchClient:
    """Optional mirror of joshhighet/ransomwatch posts.json (archived / legacy)."""

    def __init__(self, settings: DarkwebSettings):
        self._settings = settings

    async def fetch_posts(self, limit: int = 100) -> list[VictimRecord]:
        headers = {"User-Agent": self._settings.user_agent, "Accept": "application/json"}
        async with httpx.AsyncClient(timeout=self._settings.http_timeout) as client:
            resp = await client.get(self._settings.ransomwatch_posts_url, headers=headers)
            if resp.status_code >= 400:
                log.warning("ransomwatch posts.json unavailable: %s", resp.status_code)
                return []
            data = resp.json()
        items = data if isinstance(data, list) else []
        out: list[VictimRecord] = []
        for item in items[:limit]:
            if not isinstance(item, dict):
                continue
            # ransomwatch shape: post_title, group_name, discovered, …
            mapped = {
                "victim": item.get("post_title") or item.get("victim"),
                "group": item.get("group_name") or item.get("group"),
                "discovered": item.get("discovered"),
                "attackdate": item.get("discovered"),
                "url": item.get("post_url"),
            }
            out.append(
                parse_victim_record(
                    mapped,
                    source="ransomwatch-legacy",
                    snippet_max=self._settings.snippet_max_chars,
                )
            )
        return out


def parse_dls_posts(
    data: Any,
    *,
    snippet_max: int,
    recent_days: int,
    limit: int,
    now: datetime | None = None,
) -> tuple[list[VictimRecord], datetime | None]:
    """Parse dls-monitor posts.json; keep rows within ``recent_days``, newest first."""
    now = now or datetime.now(UTC)
    cutoff = now - timedelta(days=recent_days)
    out: list[VictimRecord] = []
    latest: datetime | None = None
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        mapped = {
            "victim": item.get("post_title") or item.get("victim"),
            "group": item.get("group_name") or item.get("group"),
            "discovered": item.get("discovered"),
            "attackdate": item.get("discovered"),
            "url": item.get("post_url"),
        }
        rec = parse_victim_record(mapped, source="dls-monitor", snippet_max=snippet_max)
        seen_at = rec.discovered or rec.attackdate
        if seen_at and (latest is None or seen_at > latest):
            latest = seen_at
        if not rec.victim or seen_at is None or seen_at < cutoff:
            continue
        out.append(rec)
    out.sort(
        key=lambda r: r.discovered or r.attackdate or datetime.min.replace(tzinfo=UTC),
        reverse=True,
    )
    return out[:limit], latest


class DlsMonitorClient:
    """cyberiskvision/dls-monitor posts.json (MIT; GitHub Actions leak-site feed)."""

    def __init__(self, settings: DarkwebSettings):
        self._settings = settings
        self.error: str | None = None
        self.latest: datetime | None = None

    async def fetch_posts(self, limit: int = 100) -> list[VictimRecord]:
        headers = {"User-Agent": self._settings.user_agent, "Accept": "application/json"}
        try:
            async with httpx.AsyncClient(timeout=self._settings.http_timeout) as client:
                resp = await client.get(self._settings.dls_monitor_posts_url, headers=headers)
            if resp.status_code >= 400:
                self.error = f"HTTP {resp.status_code}"
                log.warning("dls-monitor posts.json unavailable: %s", resp.status_code)
                return []
            data = json.loads(resp.content[: self._settings.dls_monitor_max_bytes])
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            log.warning("dls-monitor fetch failed: %s", exc)
            return []
        records, self.latest = parse_dls_posts(
            data,
            snippet_max=self._settings.snippet_max_chars,
            recent_days=self._settings.recent_days,
            limit=limit,
        )
        return records


class HTTPRansomLook:
    """RansomLook recent posts API (https://www.ransomlook.io/api)."""

    def __init__(self, settings: DarkwebSettings):
        self._settings = settings
        self._limiter = _RateLimiter(settings.rate_limit, settings.rate_window_sec)
        self.error: str | None = None

    async def recent_victims(self, limit: int = 100) -> list[VictimRecord]:
        await self._limiter.acquire()
        base = self._settings.ransomlook_base.rstrip("/")
        url = f"{base}/recent"
        headers = {"User-Agent": self._settings.user_agent, "Accept": "application/json"}
        backoff = 1.0
        try:
            async with httpx.AsyncClient(timeout=self._settings.http_timeout) as client:
                resp = await client.get(url, headers=headers)
                for _ in range(4):
                    if resp.status_code != 429:
                        break
                    await asyncio.sleep(backoff)
                    backoff = min(backoff * 2, 60.0)
                    await self._limiter.acquire()
                    resp = await client.get(url, headers=headers)
                if resp.status_code >= 400:
                    self.error = f"HTTP {resp.status_code}"
                    log.warning("ransomlook recent unavailable: %s", resp.status_code)
                    return []
                data = resp.json()
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            log.warning("ransomlook fetch failed: %s", exc)
            return []
        items = data if isinstance(data, list) else (data.get("posts") or data.get("data") or [])
        if not isinstance(items, list):
            return []
        out: list[VictimRecord] = []
        for item in items[:limit]:
            if not isinstance(item, dict):
                continue
            mapped = {
                "victim": item.get("post_title")
                or item.get("victim")
                or item.get("title")
                or item.get("name"),
                "group": item.get("group_name") or item.get("group") or item.get("gang"),
                "discovered": item.get("discovered") or item.get("date") or item.get("published"),
                "attackdate": item.get("attackdate") or item.get("discovered") or item.get("date"),
                "domain": item.get("website") or item.get("domain"),
                "url": item.get("post_url") or item.get("link") or item.get("url"),
                "description": item.get("description") or item.get("post_title") or "",
            }
            out.append(
                parse_victim_record(
                    mapped,
                    source="ransomlook",
                    snippet_max=self._settings.snippet_max_chars,
                )
            )
        return out


def dedupe_victims(records: list[VictimRecord]) -> list[VictimRecord]:
    """Collapse the same victim across sources (prefer ransomware.live over RansomLook)."""
    priority = {"ransomware.live": 0, "ransomlook": 1, "dls-monitor": 2, "ransomwatch-legacy": 3}
    best: dict[tuple[str, str, str, str], VictimRecord] = {}
    for r in records:
        key = (
            r.group.casefold(),
            r.victim.casefold(),
            (r.domain or "").casefold(),
            (r.attackdate or r.discovered or datetime.min.replace(tzinfo=UTC)).date().isoformat(),
        )
        prev = best.get(key)
        if prev is None or priority.get(r.source, 9) < priority.get(prev.source, 9):
            best[key] = r
    return list(best.values())


def make_feed(config: dict[str, Any] | None = None) -> RansomwareFeed:
    cfg = effective_config(config)
    if config and config.get("fake"):
        return FakeRansomwareFeed(config.get("records") or [])
    return HTTPRansomwareLive(cfg)
