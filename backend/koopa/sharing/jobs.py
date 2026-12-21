"""Scheduled MISP push: keeps each opted-in tenant's daily MISP event current."""

from __future__ import annotations

import logging

from sqlalchemy import select

from koopa.core.models import Tenant
from koopa.db import admin_session, tenant_session
from koopa.sharing.push import decrypt_misp_key, push_misp_event
from koopa.sharing.query import load_findings
from koopa.sharing.settings import get_sharing_settings, tenant_sharing

log = logging.getLogger("koopa.sharing.jobs")


async def push_misp_all_tenants(push=push_misp_event) -> dict[str, int]:
    """Push each tenant with MISP push on, a URL and a key; one failure doesn't stop the rest."""
    counts = {"pushed": 0, "failed": 0}
    if not get_sharing_settings().misp_push_enabled:
        return counts
    async with admin_session() as s:
        tenants = (await s.execute(select(Tenant))).scalars().all()
    for tenant in tenants:
        sharing = tenant_sharing(tenant.settings)
        token = ((tenant.settings or {}).get("sharing_secrets") or {}).get("misp_api_key")
        if not (sharing["misp_push_enabled"] and sharing["misp_url"] and token):
            continue
        try:
            async with tenant_session(tenant.id) as session:
                bundles = await load_findings(
                    session,
                    tenant_default_tlp=sharing["default_tlp"],
                    limit=2000,
                )
            # HTTP outside the tenant transaction.
            result = await push(
                misp_url=sharing["misp_url"],
                api_key=decrypt_misp_key(token),
                bundles=bundles,
                tenant_id=tenant.id,
                tenant_name=tenant.name,
                default_tlp=sharing["default_tlp"],
                verify_ssl=sharing["misp_verify_ssl"],
            )
            counts["pushed"] += 1
            log.info(
                "MISP push %s for %s (%d findings)", result["action"], tenant.name, len(bundles)
            )
        except Exception:
            counts["failed"] += 1
            log.exception("MISP push failed for tenant %s", tenant.id)
    return counts
