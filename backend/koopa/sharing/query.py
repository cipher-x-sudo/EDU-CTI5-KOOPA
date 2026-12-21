"""Load findings + entities for sharing exports (always excludes TLP:RED)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.models import Asset, Entity, Finding, FindingEntity, Tenant
from koopa.core.models.enums import TLP, Severity
from koopa.sharing.settings import (
    INDICATOR_MIN_CONFIDENCE,
    INDICATOR_MIN_SEVERITY,
    RESOLVED_STATUSES,
    finding_tlp,
    is_exportable_tlp,
    tenant_sharing,
)

CollectionKind = Literal["all", "indicators"]


@dataclass
class FindingBundle:
    finding: Finding
    entities: list[Entity] = field(default_factory=list)
    primary: Entity | None = None
    asset: Asset | None = None
    tlp: str = TLP.AMBER.value


def _base_query(
    *,
    since: datetime | None = None,
    severity_min: str | None = None,
    modules: list[str] | None = None,
    status: list[str] | None = None,
) -> Select[tuple[Finding]]:
    # NULL inherits tenant default and must still export; only explicit RED is held back.
    q = select(Finding).where(Finding.tlp.is_distinct_from(TLP.RED.value))
    if since is not None:
        q = q.where(Finding.last_seen >= since)
    if modules:
        q = q.where(Finding.module.in_(modules))
    if status:
        q = q.where(Finding.status.in_(status))
    if severity_min:
        order = [s.value for s in Severity]
        try:
            idx = order.index(severity_min)
            allowed = order[idx:]
            q = q.where(Finding.severity.in_(allowed))
        except ValueError:
            pass
    return q


def indicators_filter(q: Select[tuple[Finding]]) -> Select[tuple[Finding]]:
    """Default ``koopa-indicators`` membership."""
    return q.where(
        Finding.severity.in_(list(INDICATOR_MIN_SEVERITY)),
        Finding.confidence >= INDICATOR_MIN_CONFIDENCE,
        Finding.status.notin_(list(RESOLVED_STATUSES)),
    )


async def load_tenant_meta(session: AsyncSession, tenant_id: uuid.UUID) -> tuple[Tenant, dict]:
    tenant = await session.get(Tenant, tenant_id)
    if tenant is None:
        # Tenant row is global; may need admin — caller usually has it via principal.
        raise LookupError("tenant not found")
    return tenant, tenant_sharing(tenant.settings)


async def load_findings(
    session: AsyncSession,
    *,
    tenant_default_tlp: str,
    collection: CollectionKind = "all",
    since: datetime | None = None,
    severity_min: str | None = None,
    modules: list[str] | None = None,
    status: list[str] | None = None,
    limit: int | None = None,
    offset: int = 0,
    finding_ids: list[uuid.UUID] | None = None,
) -> list[FindingBundle]:
    q = _base_query(since=since, severity_min=severity_min, modules=modules, status=status)
    if collection == "indicators":
        q = indicators_filter(q)
    if finding_ids is not None:
        q = q.where(Finding.id.in_(finding_ids))
    q = q.order_by(Finding.last_seen.desc(), Finding.id.desc())
    if offset:
        q = q.offset(offset)
    if limit is not None:
        q = q.limit(limit)
    findings = list((await session.execute(q)).scalars().all())
    if not findings:
        return []

    fids = [f.id for f in findings]
    links = (
        (await session.execute(select(FindingEntity).where(FindingEntity.finding_id.in_(fids))))
        .scalars()
        .all()
    )
    entity_ids = {link.entity_id for link in links}
    for f in findings:
        if f.primary_entity_id:
            entity_ids.add(f.primary_entity_id)
    entities_by_id: dict[uuid.UUID, Entity] = {}
    if entity_ids:
        rows = (
            (await session.execute(select(Entity).where(Entity.id.in_(entity_ids)))).scalars().all()
        )
        entities_by_id = {e.id: e for e in rows}
    by_finding: dict[uuid.UUID, list[Entity]] = {fid: [] for fid in fids}
    for link in links:
        ent = entities_by_id.get(link.entity_id)
        if ent is not None:
            by_finding[link.finding_id].append(ent)

    asset_ids = {f.asset_id for f in findings if f.asset_id}
    assets: dict[uuid.UUID, Asset] = {}
    if asset_ids:
        for a in (
            (await session.execute(select(Asset).where(Asset.id.in_(asset_ids)))).scalars().all()
        ):
            assets[a.id] = a

    out: list[FindingBundle] = []
    for f in findings:
        tlp = finding_tlp(f.tlp, tenant_default_tlp)
        if not is_exportable_tlp(tlp):
            continue
        ents = list(by_finding.get(f.id) or [])
        primary = entities_by_id.get(f.primary_entity_id) if f.primary_entity_id else None
        if primary is None and ents:
            primary = ents[0]
        out.append(
            FindingBundle(
                finding=f,
                entities=ents,
                primary=primary,
                asset=assets.get(f.asset_id) if f.asset_id else None,
                tlp=tlp,
            )
        )
    return out


def sanitize_public_evidence(evidence: dict[str, Any] | None) -> dict[str, Any]:
    """Drop secrets, notes, and bulky raw bodies from anything that leaves KOOPA."""
    if not evidence:
        return {}
    blocked = {
        "raw",
        "body",
        "html",
        "content",
        "notes",
        "analyst_notes",
        "internal_notes",
        "password",
        "secret",
        "token",
        "api_key",
        "cookie",
        "authorization",
        "screenshot",
    }
    out: dict[str, Any] = {}
    for k, v in evidence.items():
        lk = str(k).lower()
        if lk in blocked or any(b in lk for b in ("secret", "password", "token", "note")):
            continue
        if isinstance(v, dict):
            out[k] = sanitize_public_evidence(v)
        elif isinstance(v, str) and len(v) > 2000:
            out[k] = v[:2000] + "…"
        else:
            out[k] = v
    return out
