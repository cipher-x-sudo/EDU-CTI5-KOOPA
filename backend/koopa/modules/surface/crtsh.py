"""Passive subdomain discovery via crt.sh (local copy of exposure CT client pattern)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

log = logging.getLogger("koopa.surface.crtsh")


@dataclass
class CrtshEntry:
    domains: list[str]
    fingerprint: str
    issuer: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def parse_crtsh_row(row: dict[str, Any]) -> CrtshEntry | None:
    names: list[str] = []
    for key in ("common_name", "name_value"):
        raw = row.get(key)
        if not raw:
            continue
        for part in str(raw).replace(",", "\n").splitlines():
            part = part.strip().lower().removeprefix("*.")
            if part and part not in names:
                names.append(part)
    if not names:
        return None
    fp = str(row.get("sha256") or "").replace(":", "").lower()
    if not fp:
        material = f"{row.get('id')}:{row.get('serial_number')}:{names[0]}"
        fp = hashlib.sha256(material.encode()).hexdigest()
    not_before = None
    not_after = None
    for key, target in (("not_before", "not_before"), ("not_after", "not_after")):
        nb = row.get(key)
        if nb:
            with contextlib.suppress(ValueError):
                dt = datetime.fromisoformat(str(nb).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                if target == "not_before":
                    not_before = dt
                else:
                    not_after = dt
    return CrtshEntry(
        domains=names,
        fingerprint=fp,
        issuer=str(row.get("issuer_name") or ""),
        not_before=not_before,
        not_after=not_after,
        extra={"crtsh_id": row.get("id")},
    )


class CrtshClient:
    """crt.sh JSON search with backoff and optional ``after_id`` incremental polling."""

    def __init__(
        self,
        queries: list[str],
        *,
        limit: int = 50,
        timeout: float = 20.0,
        after_id: int | None = None,
        user_agent: str = "KOOPA/0.1",
        base_url: str = "https://crt.sh/",
        client: Any | None = None,
    ):
        self.queries = [q for q in queries if q]
        self.limit = max(1, limit)
        self.timeout = timeout
        self.after_id = int(after_id) if after_id is not None else None
        self.user_agent = user_agent
        self.base_url = base_url.rstrip("/") + "/"
        self._client = client
        self.high_water_id: int | None = self.after_id
        self.ok = False
        self.error: str | None = None
        self.rows_new = 0

    async def entries(self) -> AsyncIterator[CrtshEntry]:
        import httpx

        yielded = 0
        seen_fp: set[str] = set()
        own_client = self._client is None
        client = self._client or httpx.AsyncClient(
            timeout=self.timeout,
            headers={"User-Agent": self.user_agent, "Accept": "application/json"},
            follow_redirects=True,
        )
        try:
            for q in self.queries:
                if yielded >= self.limit:
                    break
                delay = 1.0
                for attempt in range(4):
                    try:
                        resp = await client.get(self.base_url, params={"q": q, "output": "json"})
                        if resp.status_code in (429, 502, 503):
                            self.error = f"crt.sh HTTP {resp.status_code} for {q!r}"
                            await asyncio.sleep(delay)
                            delay = min(delay * 2, 30.0)
                            continue
                        if resp.status_code == 404:
                            self.ok = True
                            self.error = None
                            break
                        resp.raise_for_status()
                        rows = resp.json()
                        if not isinstance(rows, list):
                            raise ValueError("crt.sh JSON was not a list")
                        self.ok = True
                        self.error = None
                        for row in rows:
                            if not isinstance(row, dict):
                                continue
                            rid = row.get("id")
                            try:
                                rid_i = int(rid) if rid is not None else None
                            except (TypeError, ValueError):
                                rid_i = None
                            if rid_i is not None:
                                if self.high_water_id is None or rid_i > self.high_water_id:
                                    self.high_water_id = rid_i
                                if self.after_id is not None and rid_i <= self.after_id:
                                    continue
                            entry = parse_crtsh_row(row)
                            if entry is None or entry.fingerprint in seen_fp:
                                continue
                            seen_fp.add(entry.fingerprint)
                            self.rows_new += 1
                            yielded += 1
                            yield entry
                            if yielded >= self.limit:
                                return
                        break
                    except Exception as exc:
                        log.warning("crt.sh query %r failed (attempt %s): %s", q, attempt + 1, exc)
                        self.error = f"{type(exc).__name__}: {exc}"
                        await asyncio.sleep(delay)
                        delay = min(delay * 2, 30.0)
                else:
                    # retries exhausted without a successful JSON response
                    if not self.ok:
                        self.error = self.error or f"crt.sh query {q!r} failed after retries"
        finally:
            if own_client:
                await client.aclose()
            if not self.ok and self.error is None and self.queries:
                self.error = "crt.sh did not return a successful response"
