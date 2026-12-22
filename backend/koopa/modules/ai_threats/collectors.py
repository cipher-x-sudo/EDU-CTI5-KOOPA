"""AI Threats collectors.

* ``ai_threats.model-watch`` rescans the tenant's watched Hugging Face repositories and
  searches the Hub for repositories named after the tenant's brands.
* ``ai_threats.package-watch`` rescans the tenant's watched PyPI / npm packages (a
  hijacked release shows up here), probes their typosquats (optionally also the built-in
  popular AI packages) and packages named after the tenant's brands, deep-scanning every
  one that exists.

A run stops starting new scans after ``run_budget_sec`` (below the scheduler's run
timeout); the rest wait for the next run, typosquat/brand scans in shuffled order so all
get covered over time. A failing target is logged and skipped, never the whole run.

Both store each scan and emit a pipeline event for malicious or suspicious results.
Watchlist hits are relevant to the tenant by definition (``require_match=False``);
brand-search hits must match a tenant asset in the pipeline.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import re
import time
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any, ClassVar

from sqlalchemy import select

from koopa.collectors import CollectorContext, register
from koopa.core.models.enums import Module
from koopa.core.pipeline.events import RawEvent
from koopa.db import tenant_session
from koopa.modules.ai_threats import analysis, names, service
from koopa.modules.ai_threats.models import AIWatchItem
from koopa.modules.ai_threats.settings import AIThreatSettings, effective_config
from koopa.modules.ai_threats.sources import (
    HTTPRegistry,
    HuggingFaceHub,
    ModelHub,
    PackageRegistry,
    SourceError,
)

log = logging.getLogger("koopa.ai_threats")


def brand_terms(assets: list[dict[str, Any]]) -> list[str]:
    """Searchable brand names from the asset snapshot (brands, keywords, domain labels)."""
    terms: list[str] = []
    for a in assets:
        if a["type"] in ("brand", "keyword"):
            terms.append(a["value"])
            terms += (a.get("attributes") or {}).get("aliases", [])
        elif a["type"] == "domain":
            terms.append(a["value"].split(".")[0])
    out = []
    for t in terms:
        t = re.sub(r"[^a-z0-9]+", "-", str(t).lower()).strip("-")
        if len(t) >= 4 and t not in out:
            out.append(t)
    return out[:10]


async def _watch(ctx: CollectorContext, ecosystems: tuple[str, ...]) -> list[AIWatchItem]:
    async with tenant_session(ctx.tenant_id) as s:
        rows = await s.execute(select(AIWatchItem).where(AIWatchItem.ecosystem.in_(ecosystems)))
        return list(rows.scalars().all())


async def _record(
    ctx: CollectorContext, report: dict[str, Any], source: str, require_match: bool
) -> RawEvent | None:
    """Persist a scan (unless ``persist_scans=false``) and optionally emit a pipeline event."""
    persist = bool(ctx.config.get("persist_scans", True))
    if persist:
        async with tenant_session(ctx.tenant_id) as s:
            await service.store_scan(s, ctx.tenant_id, report["type"], report, origin=source)
            await service.mark_watch(s, report["ecosystem"], report["target"], report["verdict"])
    return service.build_event(report, source=source, require_match=require_match)


class _Budget:
    def __init__(self, seconds: float):
        self.deadline = time.monotonic() + seconds
        self.skipped = 0

    def over(self) -> bool:
        return time.monotonic() > self.deadline


@register
class ModelWatchCollector:
    name: ClassVar[str] = "ai_threats.model-watch"
    module: ClassVar[Module] = Module.AI_THREATS
    schedule: ClassVar[str | None] = "0 */6 * * *"

    def __init__(self, hub: ModelHub | None = None):
        self.hub = hub
        self.stats: dict[str, int] = {"scanned": 0, "failed": 0, "skipped": 0}

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings: AIThreatSettings = effective_config(ctx.config)
        hub = self.hub or HuggingFaceHub(settings)
        watched = {w.name: w for w in await _watch(ctx, ("huggingface",))}
        repos: list[tuple[str, bool]] = [(r, False) for r in watched]
        if settings.brand_search:
            for term in brand_terms(ctx.assets):
                try:
                    found = await asyncio.to_thread(hub.search, term, settings.brand_search_limit)
                except SourceError as exc:
                    log.warning("hub search failed for %s: %s", term, exc)
                    continue
                for m in found:
                    rid = m.get("id") or m.get("modelId")
                    if rid and rid not in watched and (rid, True) not in repos:
                        repos.append((rid, True))
        budget = _Budget(settings.run_budget_sec)
        watched_first, found = repos[: len(watched)], repos[len(watched) :]
        random.shuffle(found)
        for i, (repo, from_search) in enumerate(watched_first + found):
            if budget.over():
                self.stats["skipped"] = len(repos) - i
                log.info(
                    "model-watch: time budget used, %d repos left for next run", len(repos) - i
                )
                break
            try:
                report = await asyncio.to_thread(analysis.scan_model_repo, hub, repo, settings)
            except Exception as exc:  # noqa: BLE001 - one bad repo must not stop the run
                self.stats["failed"] += 1
                log.warning("model scan failed for %s: %s", repo, exc)
                continue
            self.stats["scanned"] += 1
            if report["verdict"] == "not_found":
                continue
            event = await _record(ctx, report, self.name, require_match=from_search)
            if event is not None:
                yield event


@register
class PackageWatchCollector:
    name: ClassVar[str] = "ai_threats.package-watch"
    module: ClassVar[Module] = Module.AI_THREATS
    schedule: ClassVar[str | None] = "30 */6 * * *"

    def __init__(self, registry: PackageRegistry | None = None):
        self.registry = registry
        self.stats: dict[str, int] = {"scanned": 0, "failed": 0, "skipped": 0}

    def _existing(
        self, registry: PackageRegistry, eco: str, cands: list[str], workers: int
    ) -> list[str]:
        def probe(n: str) -> str | None:
            try:
                return n if registry.info(eco, n) is not None else None
            except Exception:  # noqa: BLE001 - unknown means "not found" for probing
                return None

        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            return [n for n in pool.map(probe, cands) if n]

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings: AIThreatSettings = effective_config(ctx.config)
        registry = self.registry or HTTPRegistry(settings)
        watched = await _watch(ctx, ("pypi", "npm"))
        targets: dict[str, list[str]] = {"pypi": [], "npm": []}
        for w in watched:
            targets[w.ecosystem].append(w.name)
        if settings.include_popular:
            for eco in targets:
                targets[eco] += [p for p in names.POPULAR[eco] if p not in targets[eco]]

        budget = _Budget(settings.run_budget_sec)
        # The watched packages themselves first: a compromised release of one of them.
        own: list[tuple[str, str, bool]] = [(w.ecosystem, w.name, False) for w in watched]
        jobs: list[tuple[str, str, bool]] = []  # (ecosystem, name, require_match)
        for eco, tlist in targets.items():
            for t in tlist:
                if budget.over():
                    break
                cands = [c["name"] for c in names.candidates(eco, t, settings.typosquat_candidates)]
                live = await asyncio.to_thread(
                    self._existing, registry, eco, cands, settings.concurrency
                )
                jobs += [(eco, n, False) for n in live if n not in tlist]
        if settings.brand_search:
            for term in brand_terms(ctx.assets):
                if budget.over():
                    break
                guesses = [
                    term,
                    f"{term}-sdk",
                    f"{term}-api",
                    f"{term}-client",
                    f"py{term}",
                    f"{term}-python",
                    f"{term}-ai",
                    f"{term}-bot",
                ]
                for eco in ("pypi", "npm"):
                    found = await asyncio.to_thread(
                        self._existing, registry, eco, guesses, settings.concurrency
                    )
                    with contextlib.suppress(SourceError):
                        found += await asyncio.to_thread(
                            registry.search, eco, term, settings.brand_search_limit
                        )
                    jobs += [(eco, n, True) for n in dict.fromkeys(found)]

        random.shuffle(jobs)
        jobs = own + jobs
        seen: set[tuple[str, str]] = set()
        for i, (eco, pkg, require_match) in enumerate(jobs):
            key = (eco, names.normalize(eco, pkg))
            if key in seen:
                continue
            seen.add(key)
            if budget.over():
                self.stats["skipped"] = len(jobs) - i
                log.info(
                    "package-watch: time budget used, %d scans left for next run", len(jobs) - i
                )
                break
            # Own packages are checked as themselves, not as typosquats of the watch list.
            squat_targets = [] if (eco, pkg, False) in own else targets[eco]
            try:
                report = await asyncio.to_thread(
                    analysis.scan_package, registry, eco, pkg, settings, None, True, squat_targets
                )
            except Exception as exc:  # noqa: BLE001 - one bad package must not stop the run
                self.stats["failed"] += 1
                log.warning("package scan failed for %s:%s: %s", eco, pkg, exc)
                continue
            self.stats["scanned"] += 1
            if report["verdict"] == "not_found":
                continue
            event = await _record(ctx, report, self.name, require_match=require_match)
            if event is not None:
                yield event
