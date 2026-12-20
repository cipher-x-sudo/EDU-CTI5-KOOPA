"""Triage API: explainable URL, .eml email and IOC lookup, sources, screenshot."""

from __future__ import annotations

import contextlib
import email.utils
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.bus import commit_and_publish_changes
from koopa.core.models import Asset
from koopa.core.models.enums import EntityType, Module, Role
from koopa.core.pipeline.events import ObservableIn, RawEvent
from koopa.core.pipeline.processor import load_matcher, process_event
from koopa.modules.triage import screenshot
from koopa.modules.triage.email_triage import triage_email
from koopa.modules.triage.ioc import triage_ioc
from koopa.modules.triage.settings import get_triage_settings
from koopa.modules.triage.url import triage_url
from koopa.security import Principal

router = APIRouter(prefix="/v1/triage", tags=["triage"])


class UrlIn(BaseModel):
    url: str = Field(min_length=4, max_length=4096)


class IocIn(BaseModel):
    value: str = Field(min_length=2, max_length=4096)


async def _assets(session: AsyncSession) -> list[dict[str, Any]]:
    rows = (await session.execute(select(Asset))).scalars().all()
    return [
        {
            "id": str(a.id),
            "type": a.type,
            "value": a.value,
            "attributes": a.attributes or {},
            "criticality": a.criticality,
        }
        for a in rows
    ]


def _brand_terms(assets: list[dict[str, Any]]) -> list[str]:
    from koopa.core.pipeline.normalize import domain_parts

    terms: list[str] = []
    for a in assets:
        t, attrs = a.get("type"), a.get("attributes") or {}
        value = str(a.get("value") or "")
        if t == "brand":
            terms += [value, *(attrs.get("aliases") or []), *(attrs.get("keywords") or [])]
        elif t == "keyword":
            terms.append(value)
        elif t == "domain":
            with contextlib.suppress(Exception):
                terms.append(domain_parts(value)["label"])
    out: list[str] = []
    for term in terms:
        n = " ".join(str(term).split()).strip()
        if len(n) >= 3 and n.casefold() not in [x.casefold() for x in out]:
            out.append(n)
    return out


def _official_domains(assets: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for a in assets:
        if a.get("type") in ("domain", "email_domain"):
            out.append(str(a.get("value") or "").lower())
        elif a.get("type") == "vendor":
            out.extend(str(d).lower() for d in (a.get("attributes") or {}).get("domains") or [])
    return out


@router.get("/sources")
async def triage_sources(_: Principal = Depends(require(Role.VIEWER))) -> dict[str, Any]:
    return {"configured": get_triage_settings().configured()}


@router.post("/url")
async def triage_url_route(
    body: UrlIn,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    assets = await _assets(session)
    return await triage_url(
        body.url, brand_terms=_brand_terms(assets), official_domains=_official_domains(assets)
    )


@router.post("/ioc")
async def triage_ioc_route(
    body: IocIn,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    assets = await _assets(session)
    return await triage_ioc(
        body.value,
        brand_terms=_brand_terms(assets),
        official_domains=_official_domains(assets),
    )


@router.post("/email")
async def triage_email_route(
    request: Request,
    filename: str = Query("message.eml", max_length=200),
    submit: bool = False,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    limit = 25 * 1024 * 1024
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise HTTPException(
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "email too large (max 25 MB)"
            )
    if not buf:
        raise HTTPException(422, "empty .eml upload")
    assets = await _assets(session)
    res = await triage_email(
        bytes(buf),
        brand_terms=_brand_terms(assets),
        official_domains=_official_domains(assets),
    )
    submitted = None
    if submit and res.get("verdict") in ("malicious", "suspicious"):
        matcher = await load_matcher(session)
        sender = email.utils.parseaddr(res.get("from") or "")[1].lower()
        obs: ObservableIn | None = None
        if sender and "@" in sender:
            obs = ObservableIn(type=EntityType.EMAIL, value=sender)
        elif res.get("urls"):
            obs = ObservableIn(type=EntityType.URL, value=res["urls"][0]["url"])
        if obs is not None:
            match = matcher.match_text(f"{res.get('subject', '')} {res.get('from', '')}")
            asset_id = match.asset.id if match else None
            event = RawEvent(
                source="triage.email",
                module=Module.BRAND,
                category="phishing-email",
                title=f"Phishing email: {res.get('subject') or filename}"[:500],
                description=(
                    f"Email triage verdict {res.get('verdict')} (score {res.get('score')}); "
                    f"from {res.get('from_domain') or 'unknown'}"
                )[:500],
                observables=[obs],
                evidence={"triage": res},
                confidence=min(0.95, round(0.5 + int(res.get("score") or 0) / 200, 2)),
                asset_id=asset_id,
                require_match=False,
            )
            submitted = await process_event(session, principal.tenant_id, event, matcher)
            await commit_and_publish_changes(session, principal.tenant_id, [submitted])
    return {
        **res,
        "submitted": (
            submitted.model_dump(mode="json", exclude={"entity_ids"}) if submitted else None
        ),
    }


class ShotIn(BaseModel):
    url: str = Field(min_length=4, max_length=4096)


@router.post("/screenshot")
async def screenshot_route(body: ShotIn, _: Principal = Depends(require(Role.ANALYST))) -> Response:
    try:
        png = await screenshot.capture_screenshot(body.url, settings=get_triage_settings())
    except screenshot.ScreenshotError as exc:
        code = 503 if "not configured" in str(exc) else 400
        raise HTTPException(code, str(exc)) from exc
    return Response(content=png, media_type="image/png")
