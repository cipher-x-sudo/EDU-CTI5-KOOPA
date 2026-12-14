"""Intel-to-Detection API: rule generation, stored rules and ATT&CK coverage."""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.core.models.enums import Role
from koopa.modules.detection import coverage as cov
from koopa.modules.detection import engine, service
from koopa.modules.detection.attack import AttackCatalog, get_catalog, normalize_technique_id
from koopa.modules.detection.models import FORMATS, LEVELS, DetectionRule, RuleStatus
from koopa.modules.detection.settings import DetectionSettings, get_detection_settings
from koopa.security import Principal

router = APIRouter(prefix="/v1/detection", tags=["detection"])

Format = Literal["sigma", "yara", "kql", "spl"]
Level = Literal["info", "low", "medium", "high", "critical"]
MAX_IDS = 500
MAX_COVERAGE_ENTRIES = 5_000
PLAIN_TYPES = {
    "sigma": "application/yaml",
    "yara": "text/plain",
    "kql": "text/plain",
    "spl": "text/plain",
}


def get_settings() -> DetectionSettings:
    return get_detection_settings()


def catalog_dep() -> AttackCatalog:
    return get_catalog()


# --- schemas ------------------------------------------------------------------------------


class IOCLists(BaseModel):
    domains: list[str] = Field(default_factory=list, max_length=20_000)
    urls: list[str] = Field(default_factory=list, max_length=20_000)
    ips: list[str] = Field(default_factory=list, max_length=20_000)
    hashes: list[str] = Field(default_factory=list, max_length=20_000)
    emails: list[str] = Field(default_factory=list, max_length=20_000)
    phones: list[str] = Field(default_factory=list, max_length=20_000)
    wallets: list[str] = Field(default_factory=list, max_length=20_000)
    strings: list[str] = Field(default_factory=list, max_length=20_000)


class GenerateIn(BaseModel):
    finding_ids: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_IDS)
    case_ids: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_IDS)
    iocs: IOCLists = Field(default_factory=IOCLists)
    techniques: list[str] = Field(default_factory=list, max_length=200)
    formats: list[Format] | None = Field(default=None, min_length=1)
    name: str | None = Field(default=None, max_length=120)
    severity: Level | None = None
    chunk_size: int | None = Field(default=None, ge=1, le=1_000)
    references: list[str] = Field(default_factory=list, max_length=50)
    store: bool = True
    include_content: bool = True


class RulePatch(BaseModel):
    status: RuleStatus


class CoverageEntry(BaseModel):
    technique_id: str = Field(max_length=32)
    source: str = Field(default="manual", min_length=1, max_length=64)
    rule_name: str = Field(default="", max_length=300)


class CoverageIn(BaseModel):
    entries: list[CoverageEntry] = Field(max_length=MAX_COVERAGE_ENTRIES)
    replace_sources: bool = Field(
        default=False, description="delete existing entries of the sources being uploaded first"
    )


def _rule_out(row: DetectionRule, include_content: bool = True) -> dict[str, Any]:
    out = {
        "id": row.id,
        "format": row.format,
        "rule_id": row.rule_id,
        "kind": row.kind,
        "title": row.title,
        "level": row.level,
        "status": row.status,
        "scope": row.scope,
        "origin": row.origin,
        "techniques": row.techniques or [],
        "indicator_count": row.indicator_count,
        "finding_ids": row.finding_ids or [],
        "version": row.version,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }
    if include_content:
        out["content"] = row.content
    return out


# --- rules --------------------------------------------------------------------------------


@router.post("/rules/generate", status_code=status.HTTP_200_OK)
async def generate_rules(
    body: GenerateIn,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
    settings: DetectionSettings = Depends(get_settings),
    catalog: AttackCatalog = Depends(catalog_dep),
) -> dict:
    """Generate Sigma, YARA, KQL and SPL rules from findings, cases or raw IOC lists.

    Rule ids are deterministic: regenerating the rules of the same finding, case or named
    list updates the stored rules (``version`` + 1) instead of creating new ones.
    """
    iocs = {k: v for k, v in body.iocs.model_dump().items() if v}
    if not (body.finding_ids or body.case_ids or iocs or body.techniques):
        raise HTTPException(422, "give finding_ids, case_ids, iocs or techniques")
    req = engine.GenerationRequest(
        finding_ids=list(dict.fromkeys(body.finding_ids)),
        case_ids=list(dict.fromkeys(body.case_ids)),
        iocs=iocs,
        techniques=body.techniques,
        formats=list(body.formats or settings.default_formats),
        name=body.name,
        severity=body.severity,
        chunk_size=body.chunk_size,
        references=body.references,
        store=body.store,
        origin="api",
    )
    try:
        result = await engine.build(session, req, settings, catalog, principal.tenant_id)
    except engine.NotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except engine.TooManyIndicators as exc:
        raise HTTPException(413, str(exc)) from exc
    return result.as_dict(include_content=body.include_content)


@router.get("/rules")
async def list_rules(
    format: Format | None = None,
    rule_status: RuleStatus | None = Query(None, alias="status"),
    level: Level | None = None,
    technique: str | None = Query(None, max_length=32),
    finding_id: uuid.UUID | None = None,
    include_content: bool = False,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    q = select(DetectionRule)
    if format:
        q = q.where(DetectionRule.format == format)
    if rule_status:
        q = q.where(DetectionRule.status == rule_status.value)
    if level:
        q = q.where(DetectionRule.level == level)
    if technique:
        tid = normalize_technique_id(technique)
        if tid is None:
            raise HTTPException(422, f"not an ATT&CK technique id: {technique}")
        q = q.where(DetectionRule.techniques.contains([tid]))
    if finding_id:
        q = q.where(DetectionRule.finding_ids.contains([finding_id]))
    total = (await session.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    rows = (
        (
            await session.execute(
                q.order_by(DetectionRule.updated_at.desc(), DetectionRule.id)
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_rule_out(r, include_content) for r in rows],
    }


async def _get_rule(session: AsyncSession, rule_pk: uuid.UUID) -> DetectionRule:
    row = await session.get(DetectionRule, rule_pk)
    if row is None:
        raise HTTPException(404, "rule not found")
    return row


@router.get("/rules/{rule_pk}")
async def get_rule(
    rule_pk: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    return _rule_out(await _get_rule(session, rule_pk))


@router.get("/rules/{rule_pk}/raw", response_class=PlainTextResponse)
async def get_rule_raw(
    rule_pk: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> PlainTextResponse:
    """The rule text, ready to save as a file or paste into a SIEM."""
    row = await _get_rule(session, rule_pk)
    from koopa.modules.detection.rules import FILE_EXTENSIONS, RuleFormat

    filename = f"{row.rule_id}.{FILE_EXTENSIONS[RuleFormat(row.format)]}"
    return PlainTextResponse(
        row.content,
        media_type=PLAIN_TYPES.get(row.format, "text/plain"),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.patch("/rules/{rule_pk}")
async def update_rule(
    rule_pk: uuid.UUID,
    body: RulePatch,
    _: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Promote (test, stable), retire (deprecated) or disable a rule.

    Rules in ``test`` or ``stable`` count as coverage in the ATT&CK map.
    """
    row = await _get_rule(session, rule_pk)
    row.status = body.status.value
    row.updated_at = func.now()
    await session.flush()
    await session.refresh(row)
    return _rule_out(row)


# --- coverage -----------------------------------------------------------------------------


async def _report(
    session: AsyncSession, settings: DetectionSettings, catalog: AttackCatalog
) -> cov.CoverageReport:
    declared = await service.declared_coverage(session)
    observed = await service.observed_techniques(session, catalog, infer=settings.infer_techniques)
    return cov.compute(catalog, declared, observed)


@router.get("/coverage")
async def get_coverage(
    include_unobserved: bool = False,
    include_subtechniques: bool = True,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
    settings: DetectionSettings = Depends(get_settings),
    catalog: AttackCatalog = Depends(catalog_dep),
) -> dict:
    """ATT&CK coverage: techniques observed in the tenant's intelligence, which of them the
    tenant detects, and ranked gaps (observed but not covered)."""
    report = await _report(session, settings, catalog)
    return report.as_dict(include_unobserved, include_subtechniques)


@router.get("/coverage/navigator")
async def get_navigator_layer(
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
    settings: DetectionSettings = Depends(get_settings),
    catalog: AttackCatalog = Depends(catalog_dep),
) -> dict:
    """The coverage map as an ATT&CK Navigator layer (open it at
    https://mitre-attack.github.io/attack-navigator/)."""
    return cov.navigator_layer(await _report(session, settings, catalog))


@router.post("/coverage", status_code=status.HTTP_201_CREATED)
async def declare_coverage(
    body: CoverageIn,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    """Declare detections the tenant already has (e.g. exported from its SIEM)."""
    entries: list[cov.Declared] = []
    invalid: list[str] = []
    for e in body.entries:
        tid = normalize_technique_id(e.technique_id)
        if tid is None:
            invalid.append(e.technique_id)
            continue
        entries.append(cov.Declared(tid, e.source.strip(), e.rule_name.strip()))
    if invalid:
        raise HTTPException(422, f"not ATT&CK technique ids: {', '.join(invalid[:20])}")
    sources = {e.source for e in entries} if body.replace_sources else None
    stored = await service.upsert_coverage(session, principal.tenant_id, entries, sources)
    return {"stored": stored}


@router.get("/formats")
async def formats(_: Principal = Depends(require(Role.VIEWER))) -> dict:
    return {
        "formats": list(FORMATS),
        "levels": list(LEVELS),
        "statuses": [s.value for s in RuleStatus],
    }
