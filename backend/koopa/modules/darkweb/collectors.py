"""Dark Web collectors."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import re
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from koopa.collectors import CollectorContext, NotConfigured, SourceFailed, register
from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.core.pipeline.processor import load_matcher
from koopa.db import tenant_session
from koopa.modules.darkweb import service
from koopa.modules.darkweb.feed import (
    DlsMonitorClient,
    HTTPRansomLook,
    LegacyRansomwatchClient,
    dedupe_victims,
    make_feed,
)
from koopa.modules.darkweb.import_parse import parse_import_bytes
from koopa.modules.darkweb.onion import (
    fetch_leak_sites,
    load_leak_sites,
    make_onion_fetcher,
    parse_index_html,
)
from koopa.modules.darkweb.settings import effective_config, telegram_creds

log = logging.getLogger("koopa.darkweb.collectors")


def matcher_from_snapshot(assets: list[dict[str, Any]]) -> AssetMatcher:
    refs = [
        AssetRef(
            uuid.UUID(str(a["id"])),
            a["type"],
            a["value"],
            int(a.get("criticality", 3)),
            a.get("attributes") or {},
        )
        for a in assets
    ]
    return AssetMatcher(refs)


@register
class RansomwareFeedCollector:
    name = "darkweb.ransomware-feed"
    module = Module.DARKWEB
    schedule = "0 */6 * * *"

    def __init__(self) -> None:
        self.notes: list[str] = []

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings = effective_config(ctx.config)
        feed = make_feed(ctx.config)
        matcher = matcher_from_snapshot(ctx.assets)
        limit = int(ctx.config.get("limit", 100))
        records = await feed.recent_victims(limit=limit)
        self.notes = []

        # RansomLook as a second free source; same victim is deduped below.
        if settings.ransomlook_enabled and not (ctx.config or {}).get("fake"):
            rl = HTTPRansomLook(settings)
            try:
                extra = await rl.recent_victims(limit=limit)
                records.extend(extra)
                if rl.error:
                    self.notes.append(f"ransomlook: {rl.error}")
                else:
                    self.notes.append(f"ransomlook: {len(extra)} rows")
            except Exception as exc:
                self.notes.append(f"ransomlook: {type(exc).__name__}: {exc}")
                log.warning("ransomlook fetch failed", exc_info=True)

        # dls-monitor GitHub Actions feed (third source; fresh rows only)
        if settings.dls_monitor_enabled and not (ctx.config or {}).get("fake"):
            dm = DlsMonitorClient(settings)
            try:
                extra = await dm.fetch_posts(limit=limit)
                records.extend(extra)
                if dm.error:
                    self.notes.append(f"dls-monitor: {dm.error}")
                elif dm.latest is not None and not extra:
                    self.notes.append(f"dls-monitor: 0 recent rows (latest {dm.latest.date()})")
                else:
                    self.notes.append(f"dls-monitor: {len(extra)} rows")
            except Exception as exc:
                self.notes.append(f"dls-monitor: {type(exc).__name__}: {exc}")
                log.warning("dls-monitor fetch failed", exc_info=True)

        # Optional legacy ransomwatch fallback (explicitly enabled)
        if settings.ransomwatch_enabled or ctx.config.get("ransomwatch"):
            legacy = LegacyRansomwatchClient(settings)
            try:
                records.extend(await legacy.fetch_posts(limit=min(50, limit)))
            except Exception:
                log.warning("ransomwatch legacy fetch failed", exc_info=True)

        records = dedupe_victims(records)[:limit]

        async with tenant_session(ctx.tenant_id) as session:
            high = await service.get_high_water(session, ctx.tenant_id, self.name)
            if high:
                filtered = []
                for r in records:
                    mark = r.discovered or r.attackdate
                    if mark is None or mark > high:
                        filtered.append(r)
                records = filtered
            stats = await service.ingest_records(
                session, ctx.tenant_id, records, matcher, emit_events=True
            )
            newest = None
            for r in records:
                mark = r.discovered or r.attackdate
                if mark and (newest is None or mark > newest):
                    newest = mark
            if newest:
                await service.set_high_water(session, ctx.tenant_id, self.name, newest)
            await session.commit()
        for ev in stats.events:
            yield ev


@register
class OnionWatchCollector:
    """Fetch live ransomware leak-site indexes over Tor and match victims to assets.

    Sites: ``config.sites_path`` (JSON list) or, by default, ransomware.live's group list.
    """

    name = "darkweb.onion-watch"
    module = Module.DARKWEB
    schedule = "30 */4 * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings = effective_config(ctx.config)
        if not settings.tor_enabled and not (ctx.config or {}).get("fake"):
            raise NotConfigured(
                "darkweb.onion-watch needs KOOPA_DARKWEB_TOR_ENABLED=true and a SOCKS proxy"
            )
        cfg = ctx.config or {}
        fetcher = make_onion_fetcher(cfg)
        if cfg.get("sites_path") or cfg.get("fake"):
            sites = load_leak_sites(cfg.get("sites_path"))
        else:
            sites = await fetch_leak_sites(settings)
        if len(sites) > settings.onion_max_sites:
            sites = random.sample(sites, settings.onion_max_sites)
        matcher = matcher_from_snapshot(ctx.assets)
        all_records = []
        sem = asyncio.Semaphore(max(1, settings.onion_concurrency))

        async def _one(site) -> None:
            async with sem:
                try:
                    html = await fetcher.fetch_index(site.onion)
                except Exception as exc:
                    log.info("onion fetch failed for %s: %s", site.name, type(exc).__name__)
                    return
            all_records.extend(
                parse_index_html(
                    html,
                    group=site.name,
                    parser=site.parser,
                    snippet_max=settings.snippet_max_chars,
                )
            )

        # Hard deadline: slow onions are dropped, what came back is still ingested.
        tasks = [asyncio.create_task(_one(s)) for s in sites]
        _, pending = await asyncio.wait(tasks, timeout=settings.onion_deadline)
        for t in pending:
            t.cancel()
        log.info("onion-watch: %d/%d sites finished in time", len(tasks) - len(pending), len(tasks))
        async with tenant_session(ctx.tenant_id) as session:
            stats = await service.ingest_records(
                session, ctx.tenant_id, all_records, matcher, emit_events=True
            )
            await session.commit()
        for ev in stats.events:
            yield ev


@register
class DarkwebTelegramCollector:
    name = "darkweb.telegram"
    module = Module.DARKWEB
    schedule = "15 */4 * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        api_id, api_hash = telegram_creds(ctx.config)
        chats = ctx.config.get("chats") or []
        if not api_id or not api_hash:
            raise NotConfigured(
                "darkweb.telegram needs KOOPA_TELEGRAM_API_ID / KOOPA_TELEGRAM_API_HASH"
            )
        if not chats and ctx.config.get("source") != "jsonl":
            raise NotConfigured("darkweb.telegram needs config.chats")

        # Reuse fraud Telethon / jsonl sources when available
        keywords = [
            a["value"] for a in ctx.assets if a["type"] in ("brand", "domain", "vendor", "keyword")
        ]
        keywords += [
            d
            for a in ctx.assets
            if a["type"] == "vendor"
            for d in (a.get("attributes") or {}).get("domains") or []
        ]
        keywords = [k for k in keywords if k]

        from koopa.modules.darkweb.feed import VictimRecord, truncate_snippet
        from koopa.modules.fraud.sources import JsonlMessageSource, TelethonSource

        source_kind = ctx.config.get("source", "telethon")
        if source_kind == "jsonl":
            path = ctx.config.get("path")
            if not path:
                raise NotConfigured("darkweb.telegram jsonl needs config.path")
            msg_source = JsonlMessageSource(path)
        else:
            msg_source = TelethonSource(
                api_id=int(api_id),
                api_hash=api_hash,
                session=ctx.config.get("session") or "koopa-darkweb",
            )

        limit = int(ctx.config.get("limit", 100))
        records: list[VictimRecord] = []
        async for msg in msg_source.messages(chats=list(chats), since=None, limit=limit):
            text = msg.text or ""
            if not text:
                continue
            low = text.casefold()
            if keywords and not any(str(k).casefold() in low for k in keywords):
                continue
            hit = next((k for k in keywords if str(k).casefold() in low), "keyword-hit")
            records.append(
                VictimRecord(
                    victim=str(hit),
                    group=str(msg.chat or ctx.config.get("channel") or "telegram"),
                    description=truncate_snippet(text, 500),
                    claim_url=msg.url,
                    source="telegram",
                )
            )

        matcher = matcher_from_snapshot(ctx.assets)
        async with tenant_session(ctx.tenant_id) as session:
            stats = await service.ingest_records(
                session, ctx.tenant_id, records, matcher, emit_events=True
            )
            await session.commit()
        for ev in stats.events:
            yield ev


@register
class KeywordFeedCollector:
    name = "darkweb.keyword-feed"
    module = Module.DARKWEB
    schedule = "0 5 * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        path = ctx.config.get("path")
        if not path:
            raise NotConfigured("darkweb.keyword-feed needs config.path")
        data = Path(path).read_bytes()
        settings = effective_config(ctx.config)
        records = parse_import_bytes(
            data, filename=Path(path).name, snippet_max=settings.snippet_max_chars
        )
        matcher = matcher_from_snapshot(ctx.assets)
        async with tenant_session(ctx.tenant_id) as session:
            # Prefer DB matcher when available
            try:
                db_matcher = await load_matcher(session)
                matcher = db_matcher
            except Exception:
                pass
            stats = await service.ingest_records(
                session, ctx.tenant_id, records, matcher, emit_events=True
            )
            await session.commit()
        for ev in stats.events:
            yield ev


@register
class OnionSearchCollector:
    """Search dark web search engines for brand terms over Tor (several engines at once).

    Default runner: ``search_engines.MultiEngineSearch`` (Torch, Tor66, OnionLand, Tordex,
    ... plus Ahmia). ``runner: onionsearch`` uses the old CLI (``onionsearch_path``,
    ``onionsearch_limit``). Config: ``onionsearch_timeout``, ``onionsearch_max_queries``,
    ``queries`` (extra terms). Category: ``darkweb-chatter``.
    """

    name = "darkweb.onion-search"
    module = Module.DARKWEB
    schedule = "45 4 * * *"

    def __init__(self, runner: Any | None = None) -> None:
        self.runner = runner
        self.notes: list[str] = []
        self.stats: dict[str, int] = {"queries": 0, "hits": 0}
        self.source_ok: bool = False
        self.source_error: str | None = None

    @staticmethod
    def _queries(
        assets: list[dict[str, Any]], extra: list[str], limit: int
    ) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        seen: set[str] = set()

        def add(term: str, asset_id: str) -> None:
            t = " ".join(str(term).split()).strip()
            key = re.sub(r"[^a-z0-9]+", "", t.casefold())
            if len(key) < 3 or key in seen:
                return
            seen.add(key)
            out.append((t, asset_id))

        for a in assets:
            if a.get("type") == "brand":
                attrs = a.get("attributes") or {}
                for term in [str(a.get("value") or ""), *(attrs.get("aliases") or [])]:
                    add(term, str(a.get("id") or ""))
        for raw in extra:
            add(str(raw), "")
        return out[: max(1, limit)]

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings = effective_config(ctx.config)
        if not settings.tor_enabled and not (ctx.config or {}).get("fake"):
            raise NotConfigured(
                "darkweb.onion-search needs KOOPA_DARKWEB_TOR_ENABLED=true and a Tor SOCKS proxy"
            )
        from koopa.modules.darkweb.onionsearch import OnionSearchRunner
        from koopa.modules.darkweb.search_engines import MultiEngineSearch

        if self.runner is not None:
            runner = self.runner
        elif (ctx.config or {}).get("runner") == "onionsearch":
            runner = OnionSearchRunner(
                str(settings.onionsearch_path),
                proxy=settings.tor_socks.replace("socks5h://", "").replace("socks5://", ""),
                limit=int(settings.onionsearch_limit),
                timeout=float(settings.onionsearch_timeout),
            )
        else:
            runner = MultiEngineSearch(
                proxy=settings.tor_socks, timeout=float(settings.onionsearch_timeout)
            )
        extra = [str(x) for x in (ctx.config.get("queries") or [])]
        queries = self._queries(ctx.assets, extra, int(settings.onionsearch_max_queries))
        if not queries:
            self.notes.append("no brand terms to search")
            self.source_ok = True
            return
        self.notes = []
        results: list[tuple[str, str, list[Any]]] = []
        failures = 0
        for term, asset_id in queries:
            self.stats["queries"] += 1
            try:
                hits = await runner.search(term)
            except Exception as exc:
                failures += 1
                self.notes.append(f"{term}: {type(exc).__name__}: {exc}")
                continue
            per_engine = getattr(getattr(runner, "last", None), "per_engine", None)
            self.notes.append(
                f"{term}: {len(hits)} hits" + (f" {per_engine}" if per_engine else "")
            )
            results.append((term, asset_id, hits))
        if failures and not results:
            self.source_ok = False
            self.source_error = "; ".join(self.notes)[:500] or "onionsearch failed"
            raise SourceFailed(self.source_error)
        self.source_ok = True
        for term, asset_id, hits in results:
            aid = None
            if asset_id:
                with contextlib.suppress(ValueError):
                    aid = uuid.UUID(asset_id)
            seen_links: set[str] = set()
            for hit in hits:
                if hit.link in seen_links:
                    continue
                seen_links.add(hit.link)
                self.stats["hits"] += 1
                yield RawEvent(
                    source=self.name,
                    module=Module.DARKWEB,
                    category="darkweb-chatter",
                    title=f"Onion search hit for '{term}': {hit.link[:120]}",
                    description=(
                        f"OnionSearch engine {hit.engine} returned {hit.link} for query '{term}'; "
                        "verify relevance."
                    ),
                    observables=[ObservableIn(type=EntityType.URL, value=hit.link)],
                    evidence={
                        "engine": hit.engine,
                        "link": hit.link,
                        "domain": hit.domain,
                        "query": term,
                        "snippet": getattr(hit, "snippet", ""),
                    },
                    confidence=0.5,
                    asset_id=aid,
                )
