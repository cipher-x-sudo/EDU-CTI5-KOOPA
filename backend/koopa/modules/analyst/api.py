"""AI Analyst API: threat reports → IOCs/TTPs/STIX, STIX export, Ask, briefings."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, HttpUrl, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_principal, get_session, require
from koopa.bus import publish_changes, publish_raw
from koopa.core.models import Case, Finding, FindingEntity
from koopa.core.models.enums import Role
from koopa.core.pipeline.processor import load_matcher, process_event
from koopa.db import tenant_session
from koopa.modules.analyst import briefing as briefing_mod
from koopa.modules.analyst import queries, reports, stix
from koopa.modules.analyst.agent import ask as run_ask
from koopa.modules.analyst.extract import ExtractOptions, extract
from koopa.modules.analyst.fetch import FetchError, HttpxReportFetcher, ReportFetcher
from koopa.modules.analyst.llm import (
    LLMError,
    LLMProvider,
    LLMRefusal,
    LLMUnavailable,
    build_provider,
)
from koopa.modules.analyst.settings import AnalystSettings, get_analyst_settings
from koopa.security import Principal
from koopa.usage import MeteredProvider

router = APIRouter(prefix="/v1/analyst", tags=["analyst"])

STIX_MEDIA_TYPE = "application/stix+json;version=2.1"
NO_LLM = (
    "AI Analyst LLM is not configured: set KOOPA_ANTHROPIC_API_KEY for provider 'anthropic'; "
    "or for an OpenAI-compatible endpoint set KOOPA_ANALYST_PROVIDER=openai, "
    "KOOPA_ANALYST_MODEL, KOOPA_OPENAI_BASE_URL and KOOPA_OPENAI_API_KEY; or use "
    "KOOPA_ANALYST_PROVIDER=litellm with KOOPA_ANALYST_LITELLM_API_KEY; and make sure "
    "KOOPA_ANALYST_PROVIDER is not 'none'"
)


# ---------------------------------------------------------------- injectable dependencies


def get_settings() -> AnalystSettings:
    return get_analyst_settings()


_providers: dict[int, LLMProvider | None] = {}


def _provider_for(settings: AnalystSettings) -> LLMProvider | None:
    # one client per settings object (settings are cached, so normally one per process)
    key = id(settings)
    if key not in _providers:
        _providers[key] = build_provider(settings)
    return _providers[key]


def get_llm_provider() -> LLMProvider | None:
    """The configured LLM provider or ``None``; override in tests."""
    settings = get_analyst_settings()
    if not settings.llm_enabled:
        return None
    return _provider_for(settings)


async def get_metered_provider(
    principal: Principal = Depends(get_principal),
    provider: LLMProvider | None = Depends(get_llm_provider),
) -> LLMProvider | None:
    """The provider, counting each call against the workspace's daily LLM budget."""
    return MeteredProvider(provider, principal.tenant_id) if provider is not None else None


def get_report_fetcher() -> ReportFetcher | None:
    """URL fetcher for reports (``None`` unless fetching is enabled); override in tests."""
    settings = get_analyst_settings()
    return HttpxReportFetcher(settings) if settings.fetch_enabled else None


def _llm_http_error(exc: LLMError) -> HTTPException:
    if isinstance(exc, LLMUnavailable):
        return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
    if isinstance(exc, LLMRefusal):
        return HTTPException(422, str(exc))
    code = status.HTTP_503_SERVICE_UNAVAILABLE if exc.retryable else status.HTTP_502_BAD_GATEWAY
    return HTTPException(code, str(exc))


def _stix_or_503() -> None:
    try:
        stix.lib()
    except stix.StixUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


# ---------------------------------------------------------------- status


@router.get("/status")
async def analyst_status(
    _: Principal = Depends(require(Role.VIEWER)),
    provider: LLMProvider | None = Depends(get_llm_provider),
    settings: AnalystSettings = Depends(get_settings),
) -> dict[str, Any]:
    """Which LLM features are available (never returns the key)."""
    return {
        "llm": {
            "configured": provider is not None,
            "provider": getattr(provider, "name", None),
            "model": getattr(provider, "model", None),
        },
        "fetch_enabled": settings.fetch_enabled,
        "limits": {
            "max_tool_iterations": settings.max_tool_iterations,
            "max_total_tokens": settings.max_total_tokens,
            "report_max_chars": settings.report_max_chars,
        },
    }


# ---------------------------------------------------------------- reports


class ReportIn(BaseModel):
    text: str | None = Field(default=None, description="report text (plain text or Markdown)")
    title: str | None = Field(default=None, max_length=300)
    source_url: HttpUrl | None = None
    fetch: bool = Field(default=False, description="fetch source_url when no text is given")
    enrich: bool = Field(default=True, description="LLM summary, actors, malware, TTP mapping")
    submit: bool = Field(default=False, description="send the IOCs into the core pipeline")
    mode: Literal["async", "sync"] = Field(
        default="async", description="submission: queue on the bus, or process now"
    )

    @model_validator(mode="after")
    def _source(self) -> ReportIn:
        if not (self.text and self.text.strip()) and not (self.fetch and self.source_url):
            raise ValueError("provide text, or source_url with fetch=true")
        return self


@router.post("/reports")
async def ingest_report(
    body: ReportIn,
    principal: Principal = Depends(require(Role.ANALYST)),
    provider: LLMProvider | None = Depends(get_metered_provider),
    fetcher: ReportFetcher | None = Depends(get_report_fetcher),
    settings: AnalystSettings = Depends(get_settings),
) -> dict[str, Any]:
    """Extract IOCs and TTPs from a threat report and return a STIX 2.1 bundle.

    With an LLM configured (and ``enrich``), also a summary, threat actors, malware and an
    ATT&CK mapping with justifications. With ``submit``, every IOC goes into the core
    pipeline as a ``threat-report-ioc`` event (``module=core``), linked to the other IOCs
    of the report and to its actors, malware, techniques and CVEs.
    """
    _stix_or_503()
    source_url = str(body.source_url) if body.source_url else None
    text = body.text or ""
    title = body.title
    fetched = None
    if not text.strip():
        if fetcher is None:
            raise HTTPException(
                422,
                "URL fetching is disabled (KOOPA_ANALYST_FETCH_ENABLED); send the text instead",
            )
        try:
            fetched = await fetcher.fetch(source_url)  # type: ignore[arg-type]
        except FetchError as exc:
            raise HTTPException(422, str(exc)) from exc
        text = fetched.text
        title = title or fetched.title
    if len(text) > settings.report_max_chars:
        raise HTTPException(
            413,
            f"report is {len(text)} characters; the limit is {settings.report_max_chars} "
            "(KOOPA_ANALYST_REPORT_MAX_CHARS). Split the report.",
        )
    title = (title or "").strip() or "Untitled threat report"

    options = ExtractOptions.build(
        settings.allowlist_domains, settings.use_default_allowlist, settings.include_private_ips
    )
    extraction = extract(text, options)

    enrichment: dict[str, Any] | None = None
    llm: dict[str, Any] = {"used": False}
    if body.enrich and provider is not None:
        try:
            enrichment, usage = await reports.enrich(
                provider, title=title, text=text, extraction=extraction
            )
        except LLMError as exc:
            raise _llm_http_error(exc) from exc
        llm = {"used": True, **usage}
    elif body.enrich:
        llm["reason"] = "no LLM configured"

    bundle = stix.report_bundle(
        title=title, extraction=extraction, enrichment=enrichment, source_url=source_url
    )
    report_id = next(o["id"] for o in bundle["objects"] if o["type"] == "report")

    submission: dict[str, Any] | None = None
    if body.submit:
        events = reports.build_events(
            title=title,
            extraction=extraction,
            enrichment=enrichment,
            report_id=report_id,
            source_url=source_url,
            max_iocs=settings.max_submit_iocs,
        )
        skipped = len(extraction.iocs) - len(events)
        if body.mode == "sync":
            results = []
            async with tenant_session(principal.tenant_id) as session:
                matcher = await load_matcher(session)
                for ev in events:
                    results.append(await process_event(session, principal.tenant_id, ev, matcher))
            await publish_changes(principal.tenant_id, results)
            submission = {
                "mode": "sync",
                "events": len(events),
                "not_submitted": skipped,
                "findings": sorted({str(r.finding_id) for r in results if r.finding_id}),
                "entities": len({e for r in results for e in r.entity_ids}),
                "results": [r.model_dump(mode="json") for r in results],
            }
        else:
            ids = [await publish_raw(principal.tenant_id, ev) for ev in events]
            submission = {
                "mode": "async",
                "events": len(events),
                "not_submitted": skipped,
                "queued": ids,
            }

    return {
        "title": title,
        "source_url": source_url,
        "fetched": (
            {"url": fetched.url, "content_type": fetched.content_type} if fetched else None
        ),
        "counts": extraction.counts(),
        "iocs": [i.as_dict() for i in extraction.iocs],
        "ttps": [i.as_dict() for i in extraction.ttps],
        "cves": [i.as_dict() for i in extraction.cves],
        "enrichment": enrichment,
        "llm": llm,
        "stix": bundle,
        "submission": submission,
    }


# ---------------------------------------------------------------- STIX export


@router.get("/stix")
async def export_stix(
    finding_id: list[uuid.UUID] = Query(default=[], max_length=500),
    case_id: uuid.UUID | None = None,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> JSONResponse:
    """Export findings (by ID, repeatable) or a case as a STIX 2.1 bundle."""
    _stix_or_503()
    if not finding_id and case_id is None:
        raise HTTPException(422, "give finding_id or case_id")
    case = None
    findings: dict[uuid.UUID, Finding] = {}
    if case_id is not None:
        case = await session.get(Case, case_id)
        if case is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "case not found")
        rows = await session.execute(
            select(Finding).where(Finding.case_id == case_id).order_by(Finding.id).limit(1000)
        )
        findings.update((f.id, f) for f in rows.scalars())
    if finding_id:
        rows = await session.execute(select(Finding).where(Finding.id.in_(finding_id)))
        findings.update((f.id, f) for f in rows.scalars())
        missing = set(finding_id) - set(findings)
        if missing:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"finding not found: {', '.join(sorted(map(str, missing)))}",
            )
    ordered = sorted(findings.values(), key=lambda f: (-f.risk_score, str(f.id)))
    links = await session.execute(
        select(FindingEntity.finding_id, FindingEntity.entity_id).where(
            FindingEntity.finding_id.in_([f.id for f in ordered])
        )
    )
    by_finding: dict[uuid.UUID, list[uuid.UUID]] = {}
    for fid, eid in links.all():
        by_finding.setdefault(fid, []).append(eid)
    entities = await queries.finding_entities(session, [f.id for f in ordered])
    relationships = await queries.relationships_among(session, [e.id for e in entities])
    bundle, skipped = stix.findings_bundle(
        findings=ordered,
        entities=entities,
        relationships=relationships,
        finding_entities=by_finding,
        case=case,
    )
    headers = {"X-KOOPA-Skipped-Entities": str(len(skipped))}
    return JSONResponse(bundle, media_type=STIX_MEDIA_TYPE, headers=headers)


# ---------------------------------------------------------------- ask


class AskIn(BaseModel):
    question: str = Field(min_length=3)


@router.post("/ask")
async def ask(
    body: AskIn,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
    provider: LLMProvider | None = Depends(get_metered_provider),
    settings: AnalystSettings = Depends(get_settings),
) -> dict[str, Any]:
    """Answer a question about the organisation's data, citing finding and entity IDs."""
    if provider is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, NO_LLM)
    question = body.question.strip()
    if len(question) > settings.question_max_chars:
        raise HTTPException(
            422,
            f"question is longer than {settings.question_max_chars} characters",
        )
    try:
        result = await run_ask(question, session=session, provider=provider, settings=settings)
    except LLMError as exc:
        raise _llm_http_error(exc) from exc
    return result.as_dict()


# ---------------------------------------------------------------- briefing


class BriefingIn(BaseModel):
    days: int = Field(default=7, ge=1, le=90)
    narrative: bool = True


@router.post("/briefing")
async def briefing(
    body: BriefingIn,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
    provider: LLMProvider | None = Depends(get_metered_provider),
) -> dict[str, Any]:
    """Digest of the last ``days`` days; with an LLM, plus an executive summary of it."""
    digest = await briefing_mod.digest(session, body.days)
    narrative: dict[str, Any] | None = None
    if body.narrative and provider is not None:
        try:
            narrative = await briefing_mod.narrative(provider, digest)
        except LLMError as exc:
            raise _llm_http_error(exc) from exc
    return {"digest": digest, "narrative": narrative, "llm_configured": provider is not None}
