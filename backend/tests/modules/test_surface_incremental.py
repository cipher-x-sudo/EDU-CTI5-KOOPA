"""Subdomain ingest and stale marking."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from koopa.core.models import Asset
from koopa.db import tenant_session
from koopa.modules.surface import service
from koopa.modules.surface.models import SurfaceHost


async def test_ingest_subdomains_new_then_stale_mark(client):
    tenant_id = client.tenant_id
    domain = "demobank.com.pk"
    async with tenant_session(tenant_id) as session:
        session.add(
            Asset(tenant_id=tenant_id, type="domain", value=domain, criticality=5, attributes={})
        )
        await session.flush()
        asset = (await session.execute(select(Asset).where(Asset.value == domain))).scalar_one()
        asset_id = asset.id
        roots = [domain]
        asset_map = {domain: asset_id}

        s1 = await service.ingest_subdomains(
            session,
            tenant_id,
            ["portal.demobank.com.pk", "vpn.demobank.com.pk"],
            roots,
            asset_map,
        )
        await session.flush()
        assert s1.hosts_new >= 2

        old_host = (
            await session.execute(
                select(SurfaceHost).where(SurfaceHost.fqdn == "vpn.demobank.com.pk")
            )
        ).scalar_one()
        old_host.last_seen = datetime.now(UTC) - timedelta(days=45)
        await session.flush()

        await service.ingest_subdomains(
            session,
            tenant_id,
            ["portal.demobank.com.pk"],
            roots,
            asset_map,
        )
        await session.flush()

        vpn = (
            await session.execute(
                select(SurfaceHost).where(SurfaceHost.fqdn == "vpn.demobank.com.pk")
            )
        ).scalar_one()
        assert vpn.stale is True
