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

# How many URL examples to keep (masked) from each list in ``data``.
_URL_EXAMPLE_LIMIT = 3


@dataclass
class DomainAggregate:
    domain: str
    total: int = 0
    employees: int = 0
    users: int = 0
    third_party: int = 0
    total_urls: int = 0
    stealer_families: list[str] = field(default_factory=list)
    stealer_family_counts: dict[str, int] = field(default_factory=dict)
    last_employee_compromised: str | None = None
    last_user_compromised: str | None = None
    employee_passwords: dict[str, int] = field(default_factory=dict)
    user_passwords: dict[str, int] = field(default_factory=dict)
    url_counts: dict[str, int] = field(default_factory=dict)
    url_examples: dict[str, list[str]] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    def as_evidence(self) -> dict[str, Any]:
        """Compact evidence blob: aggregates only (no full URL dumps)."""
        out: dict[str, Any] = {
            "domain": self.domain,
            "total_compromised": self.total,
            "employees": self.employees,
            "users": self.users,
            "third_party": self.third_party,
            "total_urls": self.total_urls,
            "stealer_families": self.stealer_families,
            "stealer_family_counts": self.stealer_family_counts,
        }
        if self.last_employee_compromised:
            out["last_employee_compromised"] = self.last_employee_compromised
        if self.last_user_compromised:
            out["last_user_compromised"] = self.last_user_compromised
        if self.employee_passwords:
            out["employee_passwords"] = self.employee_passwords
        if self.user_passwords:
            out["user_passwords"] = self.user_passwords
        if self.url_counts:
            out["url_counts"] = self.url_counts
        if self.url_examples:
            out["url_examples"] = self.url_examples
        return out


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


def _as_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _mask_url(url: str) -> str:
    """Keep scheme + host; redact path/query beyond a short prefix."""
    text = str(url).strip()
    if not text:
        return ""
    if "://" in text:
        scheme, rest = text.split("://", 1)
        host, _, path = rest.partition("/")
        if not path:
            return f"{scheme}://{host}"
        return f"{scheme}://{host}/…"
    if len(text) <= 40:
        return text
    return text[:24] + "…"


def _parse_stealer_families(raw: Any) -> tuple[list[str], dict[str, int]]:
    """``stealerFamilies`` is a dict of name → count (plus optional ``total``)."""
    counts: dict[str, int] = {}
    if isinstance(raw, dict):
        for name, n in raw.items():
            if str(name).lower() == "total":
                continue
            counts[str(name)] = _as_int(n)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                counts[item] = counts.get(item, 0) + 1
            elif isinstance(item, dict) and item.get("name"):
                counts[str(item["name"])] = _as_int(item.get("count"), 1)
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
    return [name for name, _ in ordered[:20]], dict(ordered)


def _password_buckets(raw: Any) -> dict[str, int]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): _as_int(v) for k, v in raw.items()}


def _url_list_summary(data_block: Any) -> tuple[dict[str, int], dict[str, list[str]]]:
    """Count URL lists under ``data``; keep a few masked examples only."""
    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}
    if not isinstance(data_block, dict):
        return counts, examples
    for key, value in data_block.items():
        if not isinstance(value, list):
            continue
        counts[str(key)] = len(value)
        samples: list[str] = []
        for item in value[:_URL_EXAMPLE_LIMIT]:
            if isinstance(item, str):
                samples.append(_mask_url(item))
            elif isinstance(item, dict):
                url = item.get("url") or item.get("Uri") or item.get("host") or ""
                if url:
                    samples.append(_mask_url(str(url)))
        if samples:
            examples[str(key)] = samples
    return counts, examples


def _parse_domain_payload(domain: str, payload: dict[str, Any]) -> DomainAggregate:
    """Map Cavalier ``search-by-domain`` JSON to aggregate stats.

    Real schema (top-level counts; ``data`` holds URL lists only)::

        {
          "total": 827,
          "employees": 98,
          "users": 448,
          "third_parties": 281,
          "totalUrls": 136,
          "last_employee_compromised": "...",
          "last_user_compromised": "...",
          "stealerFamilies": {"total": n, "RedLine": n, ...},
          "data": {"employees_urls": [...], "clients_urls": [...], "all_urls": [...]},
          "stats": {"totalEmployees": ..., "totalUsers": ...},
          "employeePasswords": {...},
          "userPasswords": {...},
          ...
        }
    """
    if not isinstance(payload, dict):
        payload = {}

    families, family_counts = _parse_stealer_families(payload.get("stealerFamilies"))
    url_counts, url_examples = _url_list_summary(payload.get("data"))

    # Prefer top-level keys; fall back to stats.* only when top-level missing.
    stats = payload.get("stats") if isinstance(payload.get("stats"), dict) else {}
    employees = _as_int(payload.get("employees"))
    if employees == 0 and stats:
        employees = _as_int(stats.get("totalEmployees"))
    users = _as_int(payload.get("users"))
    if users == 0 and stats:
        users = _as_int(stats.get("totalUsers"))

    total = _as_int(payload.get("total"))
    third_party = _as_int(payload.get("third_parties"))
    total_urls = _as_int(payload.get("totalUrls"))
    if total_urls == 0 and url_counts:
        total_urls = sum(url_counts.values())

    # Compact raw: drop large URL lists; keep other scalar/dict aggregates.
    skip = {"data"}
    compact_raw: dict[str, Any] = {}
    for key, value in payload.items():
        if key in skip:
            continue
        if isinstance(value, list) and len(value) > 20:
            compact_raw[key] = {"_count": len(value)}
        else:
            compact_raw[key] = value

    return DomainAggregate(
        domain=domain.lower().strip(),
        total=total,
        employees=employees,
        users=users,
        third_party=third_party,
        total_urls=total_urls,
        stealer_families=families,
        stealer_family_counts=family_counts,
        last_employee_compromised=(
            str(payload["last_employee_compromised"])
            if payload.get("last_employee_compromised")
            else None
        ),
        last_user_compromised=(
            str(payload["last_user_compromised"]) if payload.get("last_user_compromised") else None
        ),
        employee_passwords=_password_buckets(payload.get("employeePasswords")),
        user_passwords=_password_buckets(payload.get("userPasswords")),
        url_counts=url_counts,
        url_examples=url_examples,
        raw=compact_raw,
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
            domain=d,
            total=3,
            employees=1,
            users=2,
            third_party=2,
            total_urls=4,
            stealer_families=["RedLine"],
            stealer_family_counts={"RedLine": 3},
        )

    async def search_by_email(self, email: str) -> dict[str, Any]:
        return {"compromised": True, "stealers": ["RedLine"], "email": email}


def make_client(config: dict[str, Any] | None = None) -> HudsonRockClient:
    if config and config.get("fake"):
        return FakeHudsonRockClient(config.get("domains"))
    return HTTPHudsonRockClient(effective_config(config))
