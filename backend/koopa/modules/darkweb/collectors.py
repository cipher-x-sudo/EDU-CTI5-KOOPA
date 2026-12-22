"""Dark Web collectors."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import random
import re
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm.attributes import flag_modified

from koopa.bus import publish_finding_change
from koopa.collectors import CollectorContext, NotConfigured, SourceFailed, register
from koopa.core.models import Finding
from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.core.pipeline.processor import load_matcher
from koopa.db import tenant_session
from koopa.modules.darkweb import leakpost, service
from koopa.modules.darkweb.feed import (
    DlsMonitorClient,
    HTTPRansomLook,
    HTTPRansomwareLive,
    LegacyRansomwatchClient,
    dedupe_victims,
    make_feed,
)
from koopa.modules.darkweb.import_parse import parse_import_bytes
from koopa.modules.darkweb.models import DarkwebMention
from koopa.modules.darkweb.onion import (
    fetch_leak_sites,
    load_leak_sites,
    make_onion_fetcher,
    parse_index_html,
)
from koopa.modules.darkweb.settings import effective_config, telegram_creds
from koopa.usage import MeteredProvider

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
        events: list[RawEvent] = []
        async with tenant_session(ctx.tenant_id) as session:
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
                    snippet = getattr(hit, "snippet", "")
                    mid = await service.store_search_hit(
                        session,
                        ctx.tenant_id,
                        term=term,
                        link=hit.link,
                        engine=hit.engine,
                        snippet=snippet,
                        asset_id=aid,
                    )
                    events.append(self._event(term, hit, snippet, aid, mid))
            await session.commit()
        for ev in events:
            yield ev

    def _event(self, term, hit, snippet, aid, mid) -> RawEvent:
        return RawEvent(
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
                "snippet": snippet,
                "mention_id": str(mid),
            },
            confidence=0.5,
            asset_id=aid,
        )


@register
class LeakPostInspectCollector:
    """darkweb.inspect: download the tracker's screenshot of each matched leak post, show it
    in the finding drawer and let the AI rate it; the AI risk sets the finding's score.

    Mentions without a stored ``screenshot_url`` (older rows, RansomLook/DLS rows) are
    looked up on ransomware.live by victim name. Emits no new findings.
    """

    name = "darkweb.inspect"
    module = Module.DARKWEB
    schedule = "20 */6 * * *"

    def __init__(self, provider=None, http=None, feed=None) -> None:
        self.provider = provider
        self.http = http
        self.feed = feed
        self.stats: dict[str, int] = {"checked": 0, "no_screenshot": 0, "failed": 0, "raised": 0}

    async def _screenshot_url(
        self, evidence: dict[str, Any], victim: str, group: str
    ) -> str | None:
        url = evidence.get("screenshot_url")
        if leakpost.allowed_url(url):
            return url
        if not victim:
            return None
        for r in await self.feed.search(victim, limit=20):
            same_group = not group or r.group.casefold() == group.casefold()
            if r.victim.casefold() == victim.casefold() and same_group:
                shot = r.raw.get("screenshot")
                if leakpost.allowed_url(shot):
                    return shot
        return None

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        from koopa.modules.triage.collectors import OPEN, _default_provider, apply_ai_verdict

        cfg = ctx.config or {}
        settings = effective_config(cfg)
        self.feed = self.feed or HTTPRansomwareLive(settings)
        provider = self.provider if self.provider is not None else _default_provider()
        if provider is not None:
            provider = MeteredProvider(provider, ctx.tenant_id)
        limit = int(cfg.get("max_mentions", 10))
        recheck = datetime.now(UTC) - timedelta(days=float(cfg.get("recheck_days", 7)))
        M = DarkwebMention
        async with tenant_session(ctx.tenant_id) as s:
            rows = (
                await s.execute(
                    select(Finding.id, Finding.evidence)
                    .where(
                        Finding.module == Module.DARKWEB.value,
                        Finding.status.in_(OPEN),
                        Finding.evidence.has_key("mention_id"),
                        # onion-search hits have no tracker screenshot; Lacus captures those
                        Finding.category != "darkweb-chatter",
                    )
                    .order_by(Finding.risk_score.desc(), Finding.last_seen.desc())
                )
            ).all()
            todo = []
            for fid, fev in rows:
                checked = ((fev or {}).get("inspection") or {}).get("checked_at")
                if checked and datetime.fromisoformat(checked) > recheck:
                    continue
                with contextlib.suppress(ValueError):
                    m = await s.get(M, uuid.UUID(fev["mention_id"]))
                    if m is not None:
                        todo.append(
                            (
                                m.id,
                                fid,
                                m.victim_name,
                                m.victim_domain,
                                m.group_name,
                                m.snippet,
                                m.leak_url,
                                dict(m.evidence or {}),
                                m.matched_asset_id,
                                m.observed_at,
                            )
                        )
                if len(todo) >= limit:
                    break
        assets = {str(a.get("id")): a.get("value", "") for a in ctx.assets}
        escalated = []
        own_http = self.http is None
        http = self.http or httpx.AsyncClient(
            timeout=settings.http_timeout, headers={"User-Agent": settings.user_agent}
        )
        try:
            for mid, fid, victim, vdomain, group, snippet, leak_url, mev, aid, seen in todo:
                record: dict[str, Any] = {
                    "source": "leak-post",
                    "checked_at": datetime.now(UTC).isoformat(),
                    "title": f"{group or 'Leak site'} post: {victim or vdomain}",
                    "final_url": leak_url,
                }
                shot = None
                try:
                    shot = await self._screenshot_url(mev or {}, victim, group)
                    if shot is None:
                        record["status"] = "no_screenshot"
                        self.stats["no_screenshot"] += 1
                    else:
                        image, ctype = await leakpost.fetch_image(shot, client=http)
                        record |= {
                            "status": "ok",
                            "url": shot,
                            "screenshot": f"data:{ctype};base64,"
                            + base64.b64encode(image).decode(),
                        }
                        self.stats["checked"] += 1
                        if provider is not None:
                            meta = {
                                "customer": assets.get(str(aid), ""),
                                "victim_name": victim,
                                "victim_domain": vdomain,
                                "group": group,
                                "tracker_description": snippet,
                                "listed_at": seen.isoformat() if seen else None,
                            }
                            try:
                                record["ai"] = await leakpost.rate(image, ctype, meta, provider)
                            except Exception as exc:  # noqa: BLE001
                                log.warning("leak-post rating failed for %s", mid, exc_info=True)
                                record["ai_error"] = str(exc)[:300]
                except Exception as exc:  # noqa: BLE001 - one bad post must not stop the run
                    self.stats["failed"] += 1
                    record |= {"status": "unreachable", "error": str(exc)[:300]}
                async with tenant_session(ctx.tenant_id) as s:
                    f = await s.get(Finding, fid)
                    m = await s.get(DarkwebMention, mid)
                    if f is None:
                        continue
                    f.evidence = {**(f.evidence or {}), "inspection": record}
                    flag_modified(f, "evidence")
                    if record.get("ai") and apply_ai_verdict(f, record["ai"]):
                        escalated.append(fid)
                        self.stats["raised"] += 1
                    if m is not None:
                        m.finding_id = fid
                    if m is not None and shot:
                        extra = {"screenshot_url": shot}
                        if record.get("ai"):
                            extra["ai_risk"] = record["ai"]["risk"]
                        m.evidence = {**(m.evidence or {}), **extra}
                        flag_modified(m, "evidence")
                    await s.commit()
        finally:
            if own_http:
                await http.aclose()
        for fid in escalated:
            await publish_finding_change(ctx.tenant_id, fid, "escalated")
        return
        yield  # async generator with no new events
