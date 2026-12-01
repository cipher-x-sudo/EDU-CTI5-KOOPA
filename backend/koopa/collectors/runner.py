"""Run a registered collector for one tenant and send its events to the pipeline."""

import uuid

from sqlalchemy import select

from koopa.bus import publish_raw
from koopa.collectors import CollectorContext, registry
from koopa.core.models import Asset, Tenant
from koopa.db import admin_session, tenant_session
from koopa.modules import discover


async def tenant_id_for(slug: str) -> uuid.UUID:
    async with admin_session() as s:
        tenant = (await s.execute(select(Tenant).where(Tenant.slug == slug))).scalar_one_or_none()
    if tenant is None:
        raise LookupError(f"tenant not found: {slug}")
    return tenant.id


async def build_context(tenant_id: uuid.UUID, config: dict | None = None) -> CollectorContext:
    async with tenant_session(tenant_id) as s:
        assets = (await s.execute(select(Asset))).scalars().all()
    snapshot = [
        {
            "id": str(a.id),
            "type": a.type,
            "value": a.value,
            "attributes": a.attributes or {},
            "criticality": a.criticality,
        }
        for a in assets
    ]
    return CollectorContext(tenant_id=tenant_id, assets=snapshot, config=config or {})


async def run_collector(
    name: str, tenant_id: uuid.UUID, config: dict | None = None, limit: int | None = None
) -> int:
    """Run collector ``name`` once; returns the number of events published."""
    discover()
    cls = registry().get(name)
    if cls is None:
        raise LookupError(f"unknown collector: {name}; known: {sorted(registry())}")
    ctx = await build_context(tenant_id, config)
    sent = 0
    async for event in cls().run(ctx):
        await publish_raw(tenant_id, event)
        sent += 1
        if limit and sent >= limit:
            break
    return sent
