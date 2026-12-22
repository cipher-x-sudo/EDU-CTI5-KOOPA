"""Dark Web API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.bus import commit_and_publish_changes
from koopa.core.models.enums import Role
from koopa.core.pipeline.processor import load_matcher, process_event
from koopa.modules.darkweb import service
from koopa.modules.darkweb.feed import make_feed
from koopa.modules.darkweb.import_parse import parse_import_bytes
from koopa.modules.darkweb.models import DarkwebMention
from koopa.modules.darkweb.settings import get_darkweb_settings
from koopa.security import Principal

router = APIRouter(prefix="/v1/darkweb", tags=["darkweb"])

MAX_UPLOAD_MB = 8


class ImportResult(BaseModel):
    seen: int
    matched: int
    created: int
    duplicates: int
    rejected: int
    rejected_near_misses: list[dict[str, str]]


_SOURCE_COLLECTORS = {
    "ransomware_feed": "darkweb.ransomware-feed",
    "onion_watch": "darkweb.onion-watch",
    "onion_search": "darkweb.onion-search",
    "telegram": "darkweb.telegram",
    "keyword_feed": "darkweb.keyword-feed",
}


async def _sources_status(session: AsyncSession) -> dict[str, Any]:
    """On = enabled for this tenant and configured (same readiness check as Collectors)."""
    from koopa.collectors.readiness import collector_need
    from koopa.core.models import CollectorSchedule

    settings = get_darkweb_settings()
    rows = await session.execute(
        select(
            CollectorSchedule.collector_name, CollectorSchedule.enabled, CollectorSchedule.config
        ).where(CollectorSchedule.collector_name.in_(_SOURCE_COLLECTORS.values()))
    )
    live = {
        name
        for name, on, cfg in rows.all()
        if on and collector_need(name, config=dict(cfg or {})) is None
    }
    out: dict[str, Any] = {key: name in live for key, name in _SOURCE_COLLECTORS.items()}
    out["ransomwatch_legacy"] = settings.ransomwatch_enabled
    out["tor_enabled"] = settings.tor_enabled
    out["min_confidence"] = settings.min_confidence
    return out


@router.get("/status")
async def darkweb_status(
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    return {"sources": await _sources_status(session)}


@router.get("/mentions")
async def list_mentions(
    category: str | None = None,
    group: str | None = None,
    since: datetime | None = None,
    min_confidence: float | None = Query(None, ge=0.0, le=1.0),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    filters = []
    if category:
        filters.append(DarkwebMention.category == category)
    if group:
        filters.append(DarkwebMention.group_name == group)
    if since:
        filters.append(DarkwebMention.observed_at >= since)
    if min_confidence is not None:
        filters.append(DarkwebMention.confidence >= min_confidence)
    total = (
        await session.scalar(select(func.count()).select_from(DarkwebMention).where(*filters)) or 0
    )
    rows = (
        (
            await session.execute(
                select(DarkwebMention)
                .where(*filters)
                .order_by(DarkwebMention.observed_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    await service.link_findings(session, list(rows))
    await session.commit()
    return {"total": total, "items": [service.mention_out(r) for r in rows]}


@router.get("/mentions/{mention_id}")
async def get_mention(
    mention_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    row = await session.get(DarkwebMention, mention_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "mention not found")
    await service.link_findings(session, [row])
    await session.commit()
    return service.mention_out(row)


@router.get("/groups")
async def list_groups(
    limit: int = Query(50, ge=1, le=200),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    q = (
        select(
            DarkwebMention.group_name,
            func.count().label("mentions"),
            func.min(DarkwebMention.observed_at).label("first_seen"),
            func.max(DarkwebMention.observed_at).label("last_seen"),
        )
        .where(DarkwebMention.group_name != "")
        .group_by(DarkwebMention.group_name)
        .order_by(func.max(DarkwebMention.observed_at).desc())
        .limit(limit)
    )
    rows = (await session.execute(q)).all()
    items = []
    for name, count, first, last in rows:
        cats = (
            (
                await session.execute(
                    select(func.distinct(DarkwebMention.category)).where(
                        DarkwebMention.group_name == name
                    )
                )
            )
            .scalars()
            .all()
        )
        items.append(
            {
                "group": name,
                "mentions": count,
                "first_seen": first.isoformat() if first else None,
                "last_seen": last.isoformat() if last else None,
                "categories": list(cats),
            }
        )
    return {"total": len(items), "items": items}


@router.post("/search")
async def search_preview(
    q: str = Query(..., min_length=2, max_length=200),
    limit: int = Query(25, ge=1, le=100),
    _: Principal = Depends(require(Role.ANALYST)),
) -> dict[str, Any]:
    """Preview ransomware.live search — never stores results."""
    feed = make_feed({})
    records = await feed.search(q, limit=limit)
    return {
        "query": q,
        "total": len(records),
        "items": [
            {
                "victim": r.victim,
                "group": r.group,
                "domain": r.domain,
                "country": r.country,
                "attackdate": r.attackdate.isoformat() if r.attackdate else None,
                "snippet": r.description,
                "leak_url": r.claim_url,
                "source": r.source,
            }
            for r in records
        ],
        "stored": False,
    }


@router.post("/import", response_model=ImportResult, status_code=status.HTTP_201_CREATED)
async def import_mentions(
    request: Request,
    filename: str = Query("mentions.json", min_length=1, max_length=300),
    process: bool = Query(True),
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> ImportResult:
    limit = MAX_UPLOAD_MB * 1024 * 1024
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "upload too large")
    settings = get_darkweb_settings()
    records = parse_import_bytes(
        bytes(buf), filename=filename, snippet_max=settings.snippet_max_chars
    )
    matcher = await load_matcher(session)
    stats = await service.ingest_records(
        session, principal.tenant_id, records, matcher, emit_events=process
    )
    if process and stats.events:
        results = [
            await process_event(session, principal.tenant_id, ev, matcher) for ev in stats.events
        ]
        await commit_and_publish_changes(session, principal.tenant_id, results)
    else:
        await session.commit()
    return ImportResult(
        seen=stats.seen,
        matched=stats.matched,
        created=stats.created,
        duplicates=stats.duplicates,
        rejected=stats.rejected,
        rejected_near_misses=stats.rejected_near_misses[:20],
    )
