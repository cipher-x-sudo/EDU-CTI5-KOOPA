"""Identity Exposure collectors.

* ``identity.hudsonrock`` queries Hudson Rock aggregates for each tenant domain asset.
* ``identity.stealer-import`` imports stealer logs from ``config.path`` (file or zip).
* ``identity.hibp`` stub — always ``NotConfigured``.
* ``identity.secret-leaks`` searches GitHub code for tenant domains and secret patterns.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from koopa.collectors import CollectorContext, NotConfigured, register
from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.core.pipeline.processor import load_matcher
from koopa.db import tenant_session
from koopa.modules.identity import service
from koopa.modules.identity.github_secrets import make_search
from koopa.modules.identity.hudsonrock import make_client
from koopa.modules.identity.settings import effective_config
from koopa.modules.identity.stealer_parse import service_domain

log = logging.getLogger("koopa.identity.collectors")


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


def tenant_domains(assets: list[dict[str, Any]]) -> list[str]:
    domains: list[str] = []
    for a in assets:
        if a["type"] in ("domain", "email_domain"):
            v = a["value"].lower().strip()
            if v and v not in domains:
                domains.append(v)
        if a["type"] == "vendor":
            for d in (a.get("attributes") or {}).get("domains", []):
                d = str(d).lower().strip()
                if d and d not in domains:
                    domains.append(d)
    return domains


@register
class HudsonRockCollector:
    name = "identity.hudsonrock"
    module = Module.IDENTITY
    schedule = "0 6 * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        domains = tenant_domains(ctx.assets)
        if not domains:
            return
        client = make_client(ctx.config)
        matcher = matcher_from_snapshot(ctx.assets)
        min_total = int(ctx.config.get("min_total", 1))
        for domain in domains:
            try:
                agg = await client.search_by_domain(domain)
            except Exception:
                log.warning("Hudson Rock lookup failed for domain", exc_info=True)
                continue
            if agg.total < min_total:
                continue
            m = matcher.match(EntityType.DOMAIN, domain, {})
            if m is None:
                continue
            evidence = {"hudsonrock": agg.as_evidence()}
            # Customers' infected PCs with saved logins exist for every big consumer site; only
            # employee and vendor infections put the tenant's own access at risk. The aggregate
            # has no infection dates, so no recency signal.
            staff = agg.employees + agg.third_party
            if staff:
                category = "infostealer-infection"
                title = (
                    f"Infostealer: {agg.employees} employee(s), {agg.third_party} vendor(s) "
                    f"infected for {domain}"
                )
            else:
                category = "customer-infostealer-exposure"
                title = f"Infostealer: {agg.users} customer device(s) with {domain} logins"
            yield RawEvent(
                source=self.name,
                module=Module.IDENTITY,
                category=category,
                observables=[ObservableIn(type=EntityType.DOMAIN, value=domain)],
                title=title,
                description=(
                    f"Hudson Rock: {agg.employees} employee, {agg.third_party} third-party and "
                    f"{agg.users} customer infection(s) linked to {domain}"
                ),
                evidence=evidence,
                signals={},
                confidence=0.75,
                asset_id=m.asset.id,
                require_match=False,
                observed_at=datetime.now(UTC),
            )


@register
class StealerImportCollector:
    name = "identity.stealer-import"
    module = Module.IDENTITY
    schedule = "30 2 * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        path = ctx.config.get("path")
        if not path:
            raise NotConfigured("identity.stealer-import needs config.path")
        data = Path(path).read_bytes()
        require_match = bool(ctx.config.get("require_match", True))
        async with tenant_session(ctx.tenant_id) as session:
            matcher = await load_matcher(session)
            stats = await service.import_stealer_bytes(
                session,
                ctx.tenant_id,
                data,
                filename=Path(path).name,
                source=self.name,
                matcher=matcher,
                require_match=require_match,
                emit_events=True,
            )
            await session.commit()
        for ev in stats.events:
            yield ev


@register
class HIBPCollector:
    name = "identity.hibp"
    module = Module.IDENTITY
    schedule = "0 3 * * 0"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        raise NotConfigured("identity.hibp: HIBP integration is not configured in KOOPA")
        yield  # pragma: no cover


@register
class SecretLeaksCollector:
    name = "identity.secret-leaks"
    module = Module.IDENTITY
    schedule = "0 4 * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        settings = effective_config(ctx.config)
        if not settings.github_token and not ctx.config.get("fake"):
            raise NotConfigured("identity.secret-leaks needs KOOPA_GITHUB_TOKEN")
        search = make_search(ctx.config)
        domains = tenant_domains(ctx.assets)
        if not domains:
            return
        matcher = matcher_from_snapshot(ctx.assets)
        limit = int(ctx.config.get("limit", 15))
        for domain in domains:
            hits = await search.search_domain(domain, limit=limit)
            m = matcher.match(EntityType.DOMAIN, domain, {})
            if m is None:
                continue
            for hit in hits:
                yield RawEvent(
                    source=self.name,
                    module=Module.IDENTITY,
                    category="secret-leak",
                    observables=[
                        ObservableIn(type=EntityType.URL, value=hit.html_url),
                        ObservableIn(
                            type=EntityType.DOMAIN, value=service_domain(hit.html_url) or domain
                        ),
                    ],
                    title=f"Possible secret leak referencing {domain}",
                    description=hit.snippet_masked,
                    evidence={
                        "github": {
                            "repository": hit.repository,
                            "path": hit.path,
                            "pattern": hit.pattern,
                        }
                    },
                    signals={"corporate_sso_url": False},
                    confidence=0.7,
                    asset_id=m.asset.id,
                    require_match=False,
                    observed_at=datetime.now(UTC),
                )
