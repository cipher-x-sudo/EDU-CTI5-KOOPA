"""Fraud Intelligence API: scam complaints, per-number reporting, message analysis."""

import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, null, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.bus import commit_and_publish_changes, publish_raw
from koopa.core.models.enums import EntityType, Role
from koopa.core.pipeline.normalize import InvalidObservable, normalize_phone
from koopa.core.pipeline.processor import load_matcher, process_event
from koopa.modules.fraud.analysis import analyze
from koopa.modules.fraud.classify import LABELS
from koopa.modules.fraud.extract import classify_phone
from koopa.modules.fraud.models import Channel, FraudReport
from koopa.modules.fraud.schemas import (
    AnalyzeIn,
    NumberPage,
    ReportIn,
    ReportOut,
    ReportPage,
    SubmitResult,
)
from koopa.modules.fraud.service import ReportInput, ingest_reports, summary
from koopa.security import Principal

router = APIRouter(prefix="/v1/fraud", tags=["fraud"])

MAX_BATCH = 1000
SYNC_MAX_EVENTS = 100  # "auto" mode processes inline up to this many events
SOURCE = "fraud.api"


def _canonical_number(raw: str) -> str:
    if c := classify_phone(raw):
        return c[0]
    try:
        return normalize_phone(raw)
    except InvalidObservable as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/reports", response_model=SubmitResult, status_code=status.HTTP_201_CREATED)
async def submit_reports(
    reports: list[ReportIn] = Body(..., max_length=MAX_BATCH),
    mode: Literal["auto", "sync", "async"] = Query(
        "auto", description="sync: process events inline; async: queue them; auto: by size"
    ),
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Bulk-submit scam complaints (call, SMS, WhatsApp, Telegram, Facebook, web).

    Each report is redacted, analysed and stored, then turned into pipeline events
    (``scam-number`` per phone number, ``scam-campaign`` per link or handle).
    """
    matcher = await load_matcher(session)
    outcomes = await ingest_reports(
        session,
        principal.tenant_id,
        [ReportInput(**r.model_dump()) for r in reports],
        source=SOURCE,
        matcher=matcher,
    )
    n_events = sum(len(o.events) for o in outcomes)
    run_sync = mode == "sync" or (mode == "auto" and n_events <= SYNC_MAX_EVENTS)
    results = []
    queued = 0
    sync_results = []
    for o in outcomes:
        row = summary(o)
        findings = []
        for ev in o.events:
            if run_sync:
                res = await process_event(session, principal.tenant_id, ev, matcher)
                sync_results.append(res)
                findings.append(
                    {
                        "category": ev.category,
                        "primary": ev.observables[0].value,
                        **res.model_dump(mode="json", exclude={"entity_ids"}),
                    }
                )
            else:
                await publish_raw(principal.tenant_id, ev)
                queued += 1
        results.append({**row, "findings": findings})
    if sync_results:
        # Commit before publish (cannot defer: FastAPI background tasks run before teardown).
        await commit_and_publish_changes(session, principal.tenant_id, sync_results)
    return {
        "mode": "sync" if run_sync else "async",
        "stored": sum(1 for o in outcomes if not o.duplicate),
        "duplicates": sum(1 for o in outcomes if o.duplicate),
        "events": n_events,
        "queued": queued,
        "results": results,
    }


@router.get("/reports", response_model=ReportPage)
async def list_reports(
    label: str | None = Query(None, description=f"scam type: {', '.join(LABELS)}"),
    channel: Channel | None = None,
    number: str | None = Query(None, description="phone number in any common format"),
    since: datetime | None = Query(None, description="reported at or after"),
    until: datetime | None = Query(None, description="reported before"),
    scam_only: bool = False,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    query = select(FraudReport)
    if label:
        if label not in LABELS:
            raise HTTPException(422, f"unknown label: {label}")
        query = query.where(FraudReport.scam_label == label)
    if scam_only:
        query = query.where(FraudReport.scam_label.is_not(None))
    if channel:
        query = query.where(FraudReport.channel == channel.value)
    if number:
        query = query.where(FraudReport.numbers.contains([_canonical_number(number)]))
    if since:
        query = query.where(FraudReport.reported_at >= since)
    if until:
        query = query.where(FraudReport.reported_at < until)
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.execute(
        query.order_by(FraudReport.reported_at.desc(), FraudReport.id).limit(limit).offset(offset)
    )
    return {"items": rows.scalars().all(), "total": total, "limit": limit, "offset": offset}


@router.get("/reports/{report_id}", response_model=ReportOut)
async def get_report(
    report_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> FraudReport:
    report = await session.get(FraudReport, report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "report not found")
    return report


@router.get("/numbers", response_model=NumberPage)
async def reported_numbers(
    since: datetime | None = Query(None, description="only reports at or after"),
    label: str | None = None,
    min_reports: int = Query(1, ge=1),
    q: str | None = Query(None, description="digits contained in the number"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Reporting per phone number, most reported first."""
    base = select(
        FraudReport.id,
        FraudReport.reported_at,
        FraudReport.scam_label,
        FraudReport.channel,
        FraudReport.matched_asset_id,
        func.unnest(FraudReport.numbers).label("number"),
    )
    if since:
        base = base.where(FraudReport.reported_at >= since)
    if label:
        base = base.where(FraudReport.scam_label == label)
    sub = base.subquery()
    reports = func.count(sub.c.id.distinct())
    grouped = select(
        sub.c.number,
        reports.label("reports"),
        func.min(sub.c.reported_at).label("first_seen"),
        func.max(sub.c.reported_at).label("last_seen"),
        func.array_remove(func.array_agg(sub.c.scam_label.distinct()), null()).label("labels"),
        func.array_agg(sub.c.channel.distinct()).label("channels"),
        func.array_remove(func.array_agg(sub.c.matched_asset_id.distinct()), null()).label(
            "impersonated_asset_ids"
        ),
    ).group_by(sub.c.number)
    if min_reports > 1:
        grouped = grouped.having(reports >= min_reports)
    if q:
        digits = "".join(c for c in q if c.isdigit())
        grouped = grouped.where(sub.c.number.contains(digits))
    total = await session.scalar(select(func.count()).select_from(grouped.subquery()))
    rows = await session.execute(
        grouped.order_by(reports.desc(), func.max(sub.c.reported_at).desc(), sub.c.number)
        .limit(limit)
        .offset(offset)
    )
    items = [dict(r._mapping) for r in rows]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.post("/analyze")
async def analyze_text(
    body: AnalyzeIn,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Analyse one message without storing it: indicators, scam type, impersonated asset."""
    matcher = await load_matcher(session)
    return analyze(body.text, matcher, [body.number] if body.number else None).as_dict()


@router.post("/apk/scan")
async def scan_apk(
    request: Request,
    filename: str = Query("app.apk", min_length=1, max_length=200),
    _: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Send raw APK bytes to the configured MobSF service and return the static-analysis summary."""
    from koopa.modules.fraud.mobsf import (
        MobSFClient,
        MobSFError,
        MobSFNotConfigured,
        mobsf_settings,
    )

    limit = 128 * 1024 * 1024
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise HTTPException(
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "APK too large (max 128 MB)"
            )
    if not buf:
        raise HTTPException(422, "empty APK upload")
    try:
        url, key = mobsf_settings()
    except MobSFNotConfigured as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    try:
        scan = await MobSFClient(url, key).scan_apk(bytes(buf), filename)
    except MobSFError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    matcher = await load_matcher(session)
    match = None
    if scan.package_name:
        m = matcher.match(EntityType.MOBILE_APP, scan.package_name, {"name": scan.app_name or ""})
        if m is not None:
            match = m.as_dict()
    return {**scan.as_dict(), "match": match}
