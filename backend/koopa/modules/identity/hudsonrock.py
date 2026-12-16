"""Hudson Rock Cavalier OSINT API (free tier, no API key)."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote

import httpx

from koopa.modules.identity.settings import IdentitySettings, effective_config

log = logging.getLogger("koopa.identity.hudsonrock")


@dataclass
class DomainAggregate:
    domain: str
    total: int = 0
    employees: int = 0
    third_party: int = 0
    stealer_families: list[str] = field(default_factory=list)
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


@runtime_checkable
class HudsonRockClient(Protocol):
    async def search_by_domain(self, domain: str) -> DomainAggregate: ...

    async def search_by_email(self, email: str) -> dict[str, Any]: ...


def _parse_domain_payload(domain: str, data: dict[str, Any]) -> DomainAggregate:
    """Map API JSON to aggregate stats only (no per-victim rows stored)."""
    stats = data.get("data") if isinstance(data.get("data"), dict) else data
    if not isinstance(stats, dict):
        stats = {}
    total = int(stats.get("total") or stats.get("total_compromised") or stats.get("count") or 0)
    employees = int(
        stats.get("employees_compromised") or stats.get("employees") or stats.get("employee") or 0
    )
    third = int(
        stats.get("third_party_compromised")
        or stats.get("clients_compromised")
        or stats.get("users")
        or 0
    )
    families: list[str] = []
    for key in ("stealers", "top_stealers", "malware_families"):
        raw = stats.get(key)
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, str):
                    families.append(item)
                elif isinstance(item, dict) and item.get("name"):
                    families.append(str(item["name"]))
    return DomainAggregate(
        domain=domain,
        total=total,
        employees=employees,
        third_party=third,
        stealer_families=families[:20],
        raw={k: v for k, v in stats.items() if k not in ("users", "records", "results")},
    )


class HTTPHudsonRockClient:
    def __init__(self, settings: IdentitySettings | None = None):
        self._settings = settings or IdentitySettings()
        self._limiter = _RateLimiter(self._settings.rate_limit, self._settings.rate_window_sec)

    def _url(self, path: str, param: str, value: str) -> str:
        base = self._settings.hudsonrock_base.rstrip("/")
        return f"{base}/{path}?{param}={quote(value, safe='')}"

    async def _get(self, url: str) -> dict[str, Any]:
        await self._limiter.acquire()
        headers = {"User-Agent": self._settings.user_agent, "Accept": "application/json"}
        backoff = 1.0
        async with httpx.AsyncClient(timeout=self._settings.http_timeout) as client:
            resp = await client.get(url, headers=headers)
            for _attempt in range(5):
                if resp.status_code != 429:
                    break
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30.0)
                await self._limiter.acquire()
                resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            return resp.json()

    async def search_by_domain(self, domain: str) -> DomainAggregate:
        url = self._url("search-by-domain", "domain", domain.lower().strip())
        data = await self._get(url)
        return _parse_domain_payload(domain, data)

    async def search_by_email(self, email: str) -> dict[str, Any]:
        url = self._url("search-by-email", "email", email.strip().lower())
        data = await self._get(url)
        if isinstance(data.get("data"), dict):
            return data["data"]
        return data if isinstance(data, dict) else {"result": data}


class FakeHudsonRockClient:
    """Offline client for tests and dry runs."""

    def __init__(self, domains: dict[str, DomainAggregate] | None = None):
        self._domains = domains or {}

    async def search_by_domain(self, domain: str) -> DomainAggregate:
        d = domain.lower().strip()
        if d in self._domains:
            return self._domains[d]
        return DomainAggregate(
            domain=d, total=3, employees=1, third_party=2, stealer_families=["RedLine"]
        )

    async def search_by_email(self, email: str) -> dict[str, Any]:
        return {"compromised": True, "stealers": ["RedLine"], "email": email}


def make_client(config: dict[str, Any] | None = None) -> HudsonRockClient:
    if config and config.get("fake"):
        return FakeHudsonRockClient(config.get("domains"))
    return HTTPHudsonRockClient(effective_config(config))
