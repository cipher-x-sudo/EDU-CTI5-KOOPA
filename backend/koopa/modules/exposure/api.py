"""Exposure API: permutation preview, on-demand typosquat scan, single-URL page analysis."""

from collections import Counter
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.bus import commit_and_publish_changes, publish_changes, publish_raw
from koopa.collectors.runner import build_context
from koopa.core.models import Asset
from koopa.core.models.enums import Role
from koopa.core.pipeline.events import ProcessResult
from koopa.core.pipeline.processor import load_matcher, process_event
from koopa.db import tenant_session
from koopa.modules.exposure.collectors import (
    PageCheckCollector,
    TyposquatCollector,
    analyze_candidate,
    build_analyzer,
    permutation_config,
    phishing_event,
)
from koopa.modules.exposure.page import PageFetcher, build_fetcher
from koopa.modules.exposure.permutations import FUZZERS, generate
from koopa.modules.exposure.resolver import Resolver, build_resolver
from koopa.modules.exposure.settings import effective_config
from koopa.security import Principal

router = APIRouter(prefix="/v1/exposure", tags=["exposure"])

FuzzerName = Literal[FUZZERS]  # type: ignore[valid-type]


# ---------------------------------------------------------------- injectable dependencies


def get_resolver() -> Resolver:
    """DNS resolver used by ``/scan``; override with ``app.dependency_overrides`` in tests."""
    return build_resolver(effective_config(None))


def get_page_fetcher() -> PageFetcher:
    """Page fetcher used by ``/analyze-url``; override in tests."""
    return build_fetcher(effective_config(None))


# ---------------------------------------------------------------- schemas


class PermutationRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)
    max_candidates: int = Field(default=500, ge=1, le=10_000)
    fuzzers: list[FuzzerName] | None = None
    tlds: list[str] | None = Field(default=None, max_length=500)
    dictionary: list[str] | None = Field(default=None, max_length=500)


class PermutationOut(BaseModel):
    domain: str
    unicode: str | None = None
    kind: str


class PermutationResponse(BaseModel):
    domain: str
    count: int
    by_type: dict[str, int]
    candidates: list[PermutationOut]


class ScanRequest(BaseModel):
    domains: list[str] | None = Field(
        default=None, max_length=50, description="restrict to these domains (default: all)"
    )
    max_candidates: int | None = Field(default=None, ge=1, le=10_000)
    fuzzers: list[FuzzerName] | None = None
    tlds: list[str] | None = Field(default=None, max_length=500)
    mode: Literal["async", "sync"] = Field(
        default="async", description="async queues events on the bus; sync processes them now"
    )


class ScanResponse(BaseModel):
    domains: int
    candidates: int
    registered: int
    queued: int = 0
    results: list[ProcessResult] = Field(default_factory=list)


class AnalyzeRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    submit: bool = Field(default=False, description="send a phishing verdict to the pipeline")
    compare_official: bool = Field(
        default=True, description="fetch the official site(s) to compare favicon and HTML"
    )


class AnalyzeResponse(BaseModel):
    url: str
    is_phishing: bool
    confidence: float
    signals: dict[str, Any]
    analysis: dict[str, Any]
    submitted: ProcessResult | None = None


# ---------------------------------------------------------------- routes


def _config(**overrides: Any) -> dict[str, Any]:
    return effective_config({k: v for k, v in overrides.items() if v is not None})


@router.post("/permutations", response_model=PermutationResponse)
async def permutations(
    req: PermutationRequest, _: Principal = Depends(require(Role.VIEWER))
) -> PermutationResponse:
    """Preview the lookalike candidates generated for a domain (no DNS lookups)."""
    cfg = _config(
        max_candidates=req.max_candidates,
        fuzzers=req.fuzzers,
        tlds=req.tlds,
        dictionary=req.dictionary,
    )
    try:
        perms = generate(req.domain, permutation_config(cfg))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return PermutationResponse(
        domain=req.domain.strip().lower(),
        count=len(perms),
        by_type=dict(Counter(p.kind for p in perms)),
        candidates=[PermutationOut(**p.as_dict()) for p in perms],
    )


@router.post("/scan", response_model=ScanResponse)
async def scan(
    req: ScanRequest,
    principal: Principal = Depends(require(Role.ADMIN)),
    resolver: Resolver = Depends(get_resolver),
) -> ScanResponse:
    """Run the ``exposure.typosquat`` collector for the caller's tenant now."""
    config = {
        k: v
        for k, v in {
            "domains": req.domains,
            "max_candidates": req.max_candidates,
            "fuzzers": req.fuzzers,
            "tlds": req.tlds,
        }.items()
        if v is not None
    }
    ctx = await build_context(principal.tenant_id, config)
    collector = TyposquatCollector(resolver)
    if not collector.targets(ctx, effective_config(config)):
        raise HTTPException(422, "no domain assets to scan; add a domain asset")
    out = ScanResponse(domains=0, candidates=0, registered=0)
    if req.mode == "sync":
        async with tenant_session(principal.tenant_id) as session:
            matcher = await load_matcher(session)
            async for event in collector.run(ctx):
                out.results.append(
                    await process_event(session, principal.tenant_id, event, matcher)
                )
        await publish_changes(principal.tenant_id, out.results)
    else:
        async for event in collector.run(ctx):
            await publish_raw(principal.tenant_id, event)
            out.queued += 1
    out.domains = collector.stats["domains"]
    out.candidates = collector.stats["candidates"]
    out.registered = collector.stats["registered"]
    return out


@router.post("/analyze-url", response_model=AnalyzeResponse)
async def analyze_url(
    req: AnalyzeRequest,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
    fetcher: PageFetcher = Depends(get_page_fetcher),
) -> AnalyzeResponse:
    """Analyse one URL for phishing; optionally submit a positive verdict to the pipeline."""
    rows = (await session.execute(select(Asset))).scalars().all()
    assets = [
        {
            "id": str(a.id),
            "type": a.type,
            "value": a.value,
            "attributes": a.attributes or {},
            "criticality": a.criticality,
        }
        for a in rows
    ]
    cfg = _config(fetch_official=req.compare_official)
    analyzer = await build_analyzer(fetcher, assets, cfg)
    res = await analyze_candidate(analyzer, req.url)
    submitted = None
    if req.submit and res.is_phishing:
        event = phishing_event(PageCheckCollector.name, res, req.url)
        submitted = await process_event(session, principal.tenant_id, event)
        # Commit before publish (cannot defer: FastAPI background tasks run before teardown).
        await commit_and_publish_changes(session, principal.tenant_id, [submitted])
    return AnalyzeResponse(
        url=req.url,
        is_phishing=res.is_phishing,
        confidence=res.confidence,
        signals=res.signals(),
        analysis=res.evidence(),
        submitted=submitted,
    )
