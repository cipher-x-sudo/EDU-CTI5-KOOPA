"""Certificate Transparency input.

A ``CTSource`` yields ``CTEntry`` objects. ``CertstreamSource`` reads a certstream-compatible
websocket (calidog certstream-server, certstream-server-go); ``FakeCTSource`` replays a list
for tests. ``BrandFilter`` picks the certificate names that concern a tenant, using the
core ``AssetMatcher`` behind a cheap pre-filter.
"""

import asyncio
import contextlib
import json
import logging
import random
from collections import OrderedDict
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

import idna

from koopa.core.models.enums import EntityType
from koopa.core.pipeline.matcher import AssetMatcher, Match
from koopa.core.pipeline.normalize import InvalidObservable, domain_parts, normalize
from koopa.core.pipeline.textmatch import AhoCorasick, skeleton

log = logging.getLogger("koopa.exposure.ct")


@dataclass
class CTEntry:
    domains: list[str]
    fingerprint: str  # SHA-256 (preferred) or SHA-1, hex without colons
    issuer: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    seen: datetime | None = None
    log: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class CTSource(Protocol):
    def entries(self) -> AsyncIterator[CTEntry]: ...


def _ts(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    try:
        return datetime.fromtimestamp(float(value), UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def parse_certstream(message: dict[str, Any] | str | bytes) -> CTEntry | None:
    """Parse one certstream ``certificate_update`` message; ``None`` for anything else."""
    if isinstance(message, str | bytes):
        try:
            message = json.loads(message)
        except ValueError:
            return None
    if not isinstance(message, dict) or message.get("message_type") != "certificate_update":
        return None
    data = message.get("data") or {}
    leaf = data.get("leaf_cert") or {}
    domains = [str(d) for d in leaf.get("all_domains") or [] if d]
    fp = leaf.get("sha256") or leaf.get("fingerprint") or leaf.get("sha1") or ""
    fp = str(fp).replace(":", "").lower()
    if not domains or not fp:
        return None
    issuer = leaf.get("issuer") or {}
    issuer_name = issuer.get("O") or issuer.get("CN") or issuer.get("aggregated") or ""
    source = data.get("source") or {}
    return CTEntry(
        domains=domains,
        fingerprint=fp,
        issuer=str(issuer_name),
        not_before=_ts(leaf.get("not_before")),
        not_after=_ts(leaf.get("not_after")),
        seen=_ts(data.get("seen")),
        log=str(source.get("name") or source.get("url") or ""),
        extra={"cert_index": data.get("cert_index"), "update_type": data.get("update_type")},
    )


class FakeCTSource:
    """Replays prepared entries (or raw certstream messages)."""

    def __init__(self, items: Iterable[CTEntry | dict[str, Any] | str]):
        self.items = list(items)

    async def entries(self) -> AsyncIterator[CTEntry]:
        for item in self.items:
            entry = item if isinstance(item, CTEntry) else parse_certstream(item)
            if entry is not None:
                yield entry


class CertstreamSource:
    """Websocket client for a certstream-compatible server, with reconnect and backoff.

    ``max_reconnects=None`` reconnects forever (streaming collectors run until cancelled).
    """

    def __init__(
        self,
        url: str,
        max_reconnects: int | None = None,
        backoff: float = 1.0,
        max_backoff: float = 60.0,
        open_timeout: float = 15.0,
    ):
        self.url = url
        self.max_reconnects = max_reconnects
        self.backoff = backoff
        self.max_backoff = max_backoff
        self.open_timeout = open_timeout

    async def entries(self) -> AsyncIterator[CTEntry]:
        from websockets.asyncio.client import connect  # optional dependency
        from websockets.exceptions import WebSocketException

        attempt = 0
        delay = self.backoff
        while True:
            try:
                async with connect(
                    self.url, open_timeout=self.open_timeout, max_size=2**22, ping_interval=20
                ) as ws:
                    delay = self.backoff
                    async for raw in ws:
                        entry = parse_certstream(raw)
                        if entry is not None:
                            yield entry
            except (OSError, TimeoutError, WebSocketException) as exc:
                log.warning("certstream connection to %s failed: %s", self.url, exc)
            attempt += 1
            if self.max_reconnects is not None and attempt > self.max_reconnects:
                return
            await asyncio.sleep(delay + random.uniform(0, delay / 2))
            delay = min(delay * 2, self.max_backoff)


def parse_crtsh_row(row: dict[str, Any]) -> CTEntry | None:
    """Parse one crt.sh JSON row into a CTEntry."""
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
    # crt.sh may not always return a sha256; derive a stable id from the row.
    import hashlib

    fp = str(row.get("sha256") or "").replace(":", "").lower()
    if not fp:
        material = f"{row.get('id')}:{row.get('serial_number')}:{names[0]}"
        fp = hashlib.sha256(material.encode()).hexdigest()
    nb = row.get("not_before")
    na = row.get("not_after")
    not_before = None
    not_after = None
    if nb:
        with contextlib.suppress(ValueError):
            not_before = datetime.fromisoformat(str(nb).replace("Z", "+00:00"))
            if not_before.tzinfo is None:
                not_before = not_before.replace(tzinfo=UTC)
    if na:
        with contextlib.suppress(ValueError):
            not_after = datetime.fromisoformat(str(na).replace("Z", "+00:00"))
            if not_after.tzinfo is None:
                not_after = not_after.replace(tzinfo=UTC)
    return CTEntry(
        domains=names,
        fingerprint=fp,
        issuer=str(row.get("issuer_name") or ""),
        not_before=not_before,
        not_after=not_after,
        seen=not_before,
        log="crt.sh",
        extra={"crtsh_id": row.get("id")},
    )


class CrtshSource:
    """Passive CT via crt.sh JSON search (fallback when certstream is unavailable).

    Queries are crt.sh ``q=`` values (e.g. ``%.example.com``). Results are capped and
    rate-limit friendly (single request per query, short timeout, backoff on 429).
    """

    def __init__(
        self,
        queries: list[str],
        *,
        limit: int = 50,
        timeout: float = 20.0,
        user_agent: str = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)",
        base_url: str = "https://crt.sh/",
    ):
        self.queries = [q for q in queries if q]
        self.limit = max(1, limit)
        self.timeout = timeout
        self.user_agent = user_agent
        self.base_url = base_url.rstrip("/") + "/"

    async def entries(self) -> AsyncIterator[CTEntry]:
        import httpx

        yielded = 0
        seen_fp: set[str] = set()
        async with httpx.AsyncClient(
            timeout=self.timeout,
            headers={"User-Agent": self.user_agent, "Accept": "application/json"},
            follow_redirects=True,
        ) as client:
            for q in self.queries:
                if yielded >= self.limit:
                    break
                delay = 1.0
                for attempt in range(4):
                    try:
                        resp = await client.get(self.base_url, params={"q": q, "output": "json"})
                        if resp.status_code in (429, 502, 503):
                            await asyncio.sleep(delay)
                            delay = min(delay * 2, 30.0)
                            continue
                        if resp.status_code == 404:
                            break  # no results for this query
                        resp.raise_for_status()
                        # crt.sh sometimes returns HTML error bodies with 200
                        ctype = resp.headers.get("content-type", "")
                        if "json" not in ctype and not resp.text.lstrip().startswith(("[", "{")):
                            raise ValueError(f"non-JSON response ({ctype or 'unknown'})")
                        rows = resp.json()
                        if not isinstance(rows, list):
                            break
                        for row in rows:
                            if not isinstance(row, dict):
                                continue
                            entry = parse_crtsh_row(row)
                            if entry is None or entry.fingerprint in seen_fp:
                                continue
                            seen_fp.add(entry.fingerprint)
                            yielded += 1
                            yield entry
                            if yielded >= self.limit:
                                return
                        break
                    except Exception as exc:
                        log.warning("crt.sh query %r failed (attempt %s): %s", q, attempt + 1, exc)
                        await asyncio.sleep(delay)
                        delay = min(delay * 2, 30.0)


class LRUSet:
    """Bounded set of recently seen keys (certificates are logged to many CT logs)."""

    def __init__(self, size: int):
        self.size = max(1, size)
        self._d: OrderedDict[str, None] = OrderedDict()

    def add(self, key: str) -> bool:
        """Add ``key``; return False when it was already present."""
        if key in self._d:
            self._d.move_to_end(key)
            return False
        self._d[key] = None
        if len(self._d) > self.size:
            self._d.popitem(last=False)
        return True


class BrandFilter:
    """Decides quickly whether a certificate name concerns the tenant.

    Pre-filter (cheap): the name's skeleton contains a brand term (Aho-Corasick), or its
    registrable label is about as long as an official label (typosquat candidates).
    Only those names reach ``AssetMatcher.match``; official names are rejected.
    """

    def __init__(self, matcher: AssetMatcher, terms: Iterable[str], min_score: float = 0.80):
        self.matcher = matcher
        self.min_score = min_score
        compact = {skeleton("".join(t.split())).replace("-", "") for t in terms}
        self._terms = sorted(t for t in compact if len(t) >= 3)
        self._ac = AhoCorasick(self._terms)
        self._label_lengths = {
            len(skeleton(lbl))
            for t in terms
            if (lbl := "".join(t.split())) and "." not in lbl and len(lbl) >= 4
        }

    @property
    def empty(self) -> bool:
        return not self._terms

    def _prefilter(self, host: str, label: str) -> bool:
        sk = skeleton(host).replace("-", "")
        if self._ac.search(sk):
            return True
        n = len(skeleton(label).replace("-", ""))
        return any(abs(n - m) <= 2 for m in self._label_lengths)

    def check(self, name: str) -> tuple[str, Match] | None:
        """Return ``(ascii_host, match)`` when ``name`` looks like the tenant's brand."""
        host = name.strip().lower().removeprefix("*.").rstrip(".")
        try:
            ascii_host, _, attrs = normalize(EntityType.DOMAIN, host)
        except InvalidObservable:
            return None
        uni = attrs.get("unicode", ascii_host)
        label = attrs.get("label") or domain_parts(ascii_host)["label"]
        if label.startswith("xn--"):
            with contextlib.suppress(idna.IDNAError, UnicodeError):
                label = idna.decode(label)
        if not self._prefilter(uni, label):
            return None
        m = self.matcher.match(EntityType.DOMAIN, ascii_host, attrs)
        if m is None or m.is_official or m.score < self.min_score:
            return None
        return ascii_host, m
