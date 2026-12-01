import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.api.schemas import EntityOut, Page
from koopa.core.graph.graph import load_graph
from koopa.core.models import Entity
from koopa.core.models.enums import EntityType, Role
from koopa.security import Principal

router = APIRouter(tags=["graph"])


@router.get("/v1/entities", response_model=Page[EntityOut])
async def search_entities(
    type: EntityType | None = None,
    q: str | None = Query(None, description="substring of value"),
    limit: int = Query(50, le=500),
    offset: int = 0,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    query = select(Entity)
    if type:
        query = query.where(Entity.type == type.value)
    if q:
        query = query.where(or_(Entity.value.ilike(f"%{q}%"), Entity.key.ilike(f"%{q}%")))
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.execute(
        query.order_by(Entity.last_seen.desc()).limit(limit).offset(offset)
    )
    return {"items": rows.scalars().all(), "total": total, "limit": limit, "offset": offset}


@router.get("/v1/entities/{entity_id}", response_model=EntityOut)
async def get_entity(
    entity_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> Entity:
    entity = await session.get(Entity, entity_id)
    if entity is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "entity not found")
    return entity


@router.get("/v1/graph/expand/{entity_id}")
async def expand(
    entity_id: uuid.UUID,
    depth: int = Query(2, ge=1, le=4),
    max_nodes: int = Query(300, le=2000),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    graph = await load_graph(session)
    if entity_id not in graph.nodes:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "entity not found")
    return graph.expand(entity_id, depth, max_nodes).to_dict()


@router.get("/v1/graph/path")
async def path(
    source: uuid.UUID,
    target: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    graph = await load_graph(session)
    ids = graph.shortest_path(source, target)
    return {
        "path": [
            {"id": str(i), "type": graph.nodes[i].type, "value": graph.nodes[i].value} for i in ids
        ]
    }


@router.get("/v1/graph/clusters")
async def clusters(
    min_weight: float = Query(0.6, ge=0, le=1),
    min_size: int = Query(3, ge=2),
    limit: int = Query(50, le=500),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Groups of entities joined by strong links: candidate campaigns / actors."""
    graph = await load_graph(session)
    out = []
    for group in graph.clusters(min_weight, min_size)[:limit]:
        types: dict[str, int] = {}
        for n in group:
            types[graph.nodes[n].type] = types.get(graph.nodes[n].type, 0) + 1
        out.append(
            {
                "size": len(group),
                "types": types,
                "entities": [
                    {"id": str(n), "type": graph.nodes[n].type, "value": graph.nodes[n].value}
                    for n in group[:100]
                ],
            }
        )
    return {"clusters": out}
