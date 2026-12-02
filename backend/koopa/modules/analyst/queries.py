"""Read-only queries over the caller's tenant data.

Every function takes a tenant-scoped session (``koopa.db.tenant_session`` /
``koopa.api.deps.get_session``): PostgreSQL row-level security decides what is visible,
so these helpers cannot read another tenant's rows even when given its IDs.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.graph.graph import Graph, load_graph
from koopa.core.models import Case, Entity, Finding, FindingEntity, Relationship

OPEN_STATUSES = ("new", "triaged", "in_progress")


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def finding_summary(f: Finding) -> dict[str, Any]:
    return {
        "id": str(f.id),
        "title": f.title,
        "module": f.module,
        "category": f.category,
        "severity": f.severity,
        "risk_score": f.risk_score,
        "status": f.status,
        "case_id": str(f.case_id) if f.case_id else None,
        "first_seen": _iso(f.first_seen),
        "last_seen": _iso(f.last_seen),
        "occurrences": f.occurrences,
    }


def entity_summary(e: Entity) -> dict[str, Any]:
    return {
        "id": str(e.id),
        "type": e.type,
        "value": e.value,
        "sightings": e.sightings,
        "first_seen": _iso(e.first_seen),
        "last_seen": _iso(e.last_seen),
    }


async def search_findings(
    session: AsyncSession,
    *,
    query: str | None = None,
    module: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    min_risk: int = 0,
    since_days: int | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    q = select(Finding).where(Finding.risk_score >= min_risk)
    if query:
        like = f"%{query}%"
        q = q.where(
            or_(
                Finding.title.ilike(like),
                Finding.description.ilike(like),
                Finding.category.ilike(like),
            )
        )
    if module:
        q = q.where(Finding.module == module)
    if severity:
        q = q.where(Finding.severity == severity)
    if status == "open":
        q = q.where(Finding.status.in_(OPEN_STATUSES))
    elif status:
        q = q.where(Finding.status == status)
    if since_days:
        q = q.where(Finding.last_seen >= datetime.now(UTC) - timedelta(days=since_days))
    total = await session.scalar(select(func.count()).select_from(q.subquery()))
    rows = await session.execute(
        q.order_by(Finding.risk_score.desc(), Finding.last_seen.desc(), Finding.id).limit(limit)
    )
    return {"total": total, "findings": [finding_summary(f) for f in rows.scalars()]}


async def finding_entities(session: AsyncSession, finding_ids: list[uuid.UUID]) -> list[Entity]:
    if not finding_ids:
        return []
    rows = await session.execute(
        select(Entity)
        .join(FindingEntity, FindingEntity.entity_id == Entity.id)
        .where(FindingEntity.finding_id.in_(finding_ids))
        .distinct()
        .order_by(Entity.type, Entity.value)
    )
    return list(rows.scalars())


async def relationships_among(
    session: AsyncSession, entity_ids: list[uuid.UUID], limit: int = 2_000
) -> list[Relationship]:
    if not entity_ids:
        return []
    rows = await session.execute(
        select(Relationship)
        .where(Relationship.source_id.in_(entity_ids), Relationship.target_id.in_(entity_ids))
        .order_by(Relationship.weight.desc(), Relationship.id)
        .limit(limit)
    )
    return list(rows.scalars())


async def get_finding(session: AsyncSession, finding_id: uuid.UUID) -> dict[str, Any] | None:
    f = await session.get(Finding, finding_id)
    if f is None:
        return None
    entities = await finding_entities(session, [f.id])
    by_id = {e.id: e for e in entities}
    rels = await relationships_among(session, list(by_id), limit=200)
    out = finding_summary(f)
    out.update(
        {
            "description": f.description,
            "confidence": f.confidence,
            "asset_id": str(f.asset_id) if f.asset_id else None,
            "primary_entity_id": str(f.primary_entity_id) if f.primary_entity_id else None,
            "match": f.match,
            "risk_factors": f.risk_factors,
            "evidence": f.evidence,
            "entities": [entity_summary(e) for e in entities],
            "relationships": [
                {
                    "source_id": str(r.source_id),
                    "target_id": str(r.target_id),
                    "type": r.type,
                    "weight": r.weight,
                }
                for r in rels
            ],
        }
    )
    return out


async def search_entities(
    session: AsyncSession, *, query: str | None = None, type: str | None = None, limit: int = 20
) -> dict[str, Any]:
    q = select(Entity)
    if type:
        q = q.where(Entity.type == type)
    if query:
        like = f"%{query}%"
        q = q.where(or_(Entity.value.ilike(like), Entity.key.ilike(like)))
    total = await session.scalar(select(func.count()).select_from(q.subquery()))
    rows = await session.execute(q.order_by(Entity.last_seen.desc(), Entity.id).limit(limit))
    entities = list(rows.scalars())
    linked = await findings_for_entities(session, [e.id for e in entities])
    items = []
    for e in entities:
        item = entity_summary(e)
        item["finding_ids"] = linked.get(e.id, [])[:10]
        items.append(item)
    return {"total": total, "entities": items}


async def findings_for_entities(
    session: AsyncSession, entity_ids: list[uuid.UUID]
) -> dict[uuid.UUID, list[str]]:
    if not entity_ids:
        return {}
    rows = await session.execute(
        select(FindingEntity.entity_id, FindingEntity.finding_id)
        .where(FindingEntity.entity_id.in_(entity_ids))
        .order_by(FindingEntity.entity_id, FindingEntity.finding_id)
    )
    out: dict[uuid.UUID, list[str]] = {}
    for eid, fid in rows:
        out.setdefault(eid, []).append(str(fid))
    return out


class GraphCache:
    """Loads the tenant graph once per request (several tools may need it)."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self._graph: Graph | None = None

    async def get(self) -> Graph:
        if self._graph is None:
            self._graph = await load_graph(self.session)
        return self._graph


async def expand_entity(
    graphs: GraphCache, entity_id: uuid.UUID, depth: int = 1, max_nodes: int = 50
) -> dict[str, Any] | None:
    graph = await graphs.get()
    if entity_id not in graph.nodes:
        return None
    sub = graph.expand(entity_id, depth, max_nodes)
    linked = await findings_for_entities(graphs.session, list(sub.nodes))
    nodes = []
    for n in sorted(sub.nodes.values(), key=lambda n: (n.id != entity_id, n.type, n.value)):
        nodes.append(
            {
                "id": str(n.id),
                "type": n.type,
                "value": n.value,
                "finding_ids": linked.get(n.id, [])[:10],
            }
        )
    edges = [
        {"source_id": str(e.source), "target_id": str(e.target), "type": e.type, "weight": e.weight}
        for e in sub.edges
    ]
    return {"entity_id": str(entity_id), "depth": depth, "nodes": nodes, "edges": edges}


async def clusters(
    graphs: GraphCache,
    *,
    min_weight: float = 0.6,
    min_size: int = 3,
    limit: int = 10,
    since: datetime | None = None,
) -> list[dict[str, Any]]:
    """Strongly linked groups of entities (candidate campaigns), largest first.

    With ``since``, only clusters that contain at least one entity first seen after it.
    """
    graph = await graphs.get()
    groups = graph.clusters(min_weight, min_size)
    first_seen: dict[uuid.UUID, datetime] = {}
    if since is not None and groups:
        ids = [n for g in groups for n in g]
        rows = await graphs.session.execute(
            select(Entity.id, Entity.first_seen).where(Entity.id.in_(ids))
        )
        first_seen = dict(rows.all())
    out = []
    for group in groups:
        if since is not None and not any(
            first_seen.get(n) and first_seen[n] >= since for n in group
        ):
            continue
        ordered = sorted(group, key=lambda n: (graph.nodes[n].type, graph.nodes[n].value))
        types: dict[str, int] = {}
        for n in ordered:
            types[graph.nodes[n].type] = types.get(graph.nodes[n].type, 0) + 1
        linked = await findings_for_entities(graphs.session, ordered)
        finding_ids = sorted({f for fs in linked.values() for f in fs})
        out.append(
            {
                "size": len(group),
                "types": dict(sorted(types.items())),
                "entities": [
                    {"id": str(n), "type": graph.nodes[n].type, "value": graph.nodes[n].value}
                    for n in ordered[:25]
                ],
                "finding_ids": finding_ids[:25],
                "new_entities": (
                    sum(1 for n in group if first_seen.get(n) and first_seen[n] >= since)
                    if since is not None
                    else None
                ),
            }
        )
        if len(out) >= limit:
            break
    return out


async def list_cases(
    session: AsyncSession, *, status: str | None = None, limit: int = 20
) -> dict[str, Any]:
    q = select(Case)
    if status:
        q = q.where(Case.status == status)
    total = await session.scalar(select(func.count()).select_from(q.subquery()))
    cases = list(
        (await session.execute(q.order_by(Case.created_at.desc(), Case.id).limit(limit))).scalars()
    )
    counts: dict[uuid.UUID, int] = {}
    if cases:
        rows = await session.execute(
            select(Finding.case_id, func.count())
            .where(Finding.case_id.in_([c.id for c in cases]))
            .group_by(Finding.case_id)
        )
        counts = dict(rows.all())
    return {
        "total": total,
        "cases": [
            {
                "id": str(c.id),
                "title": c.title,
                "status": c.status,
                "severity": c.severity,
                "assignee": c.assignee,
                "finding_count": counts.get(c.id, 0),
                "created_at": _iso(c.created_at),
                "updated_at": _iso(c.updated_at),
            }
            for c in cases
        ],
    }
