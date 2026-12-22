"""AI Threat Intelligence API: model/package/file scanning, typosquats, prompt injection."""

import asyncio
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.bus import commit_and_publish_changes
from koopa.core.models.enums import Role
from koopa.core.pipeline.events import ProcessResult
from koopa.core.pipeline.processor import process_event
from koopa.modules.ai_threats import analysis, injection, modelscan, names, service
from koopa.modules.ai_threats.models import AIScan, AIWatchItem
from koopa.modules.ai_threats.settings import AIThreatSettings, get_ai_settings
from koopa.modules.ai_threats.sources import (
    HTTPRegistry,
    HuggingFaceHub,
    ModelHub,
    PackageRegistry,
    SourceError,
)
from koopa.security import Principal

router = APIRouter(prefix="/v1/ai_threats", tags=["ai_threats"])

Ecosystem = Literal["pypi", "npm"]
WatchEcosystem = Literal["pypi", "npm", "huggingface"]


def get_settings() -> AIThreatSettings:
    return get_ai_settings()


def get_hub(settings: AIThreatSettings = Depends(get_settings)) -> ModelHub:
    return HuggingFaceHub(settings)


def get_registry(settings: AIThreatSettings = Depends(get_settings)) -> PackageRegistry:
    return HTTPRegistry(settings)


# --- schemas ------------------------------------------------------------------------------


class ModelScanIn(BaseModel):
    repo: str = Field(min_length=3, max_length=300, description="owner/name or a hub URL")
    revision: str = Field(default="main", max_length=100)
    files: list[str] | None = Field(default=None, max_length=100)
    submit: bool = Field(default=False, description="create a finding if not clean")


class PackageScanIn(BaseModel):
    ecosystem: Ecosystem
    name: str = Field(min_length=1, max_length=214)
    version: str | None = Field(default=None, max_length=100)
    deep: bool = Field(default=True, description="download and analyse the package source")
    submit: bool = False


class TyposquatIn(BaseModel):
    ecosystem: Ecosystem
    name: str = Field(min_length=2, max_length=214)
    check: bool = Field(default=False, description="look each candidate up on the registry")
    limit: int = Field(default=100, ge=1, le=400)


class InjectionIn(BaseModel):
    text: str = Field(min_length=1, max_length=500_000)


class WatchIn(BaseModel):
    ecosystem: WatchEcosystem
    name: str = Field(min_length=1, max_length=300)
    notes: str = Field(default="", max_length=2000)


def _watch_out(w: AIWatchItem) -> dict[str, Any]:
    return {
        "id": str(w.id),
        "ecosystem": w.ecosystem,
        "kind": w.kind,
        "name": w.name,
        "notes": w.notes,
        "last_scan_at": w.last_scan_at.isoformat() if w.last_scan_at else None,
        "last_verdict": w.last_verdict,
        "created_at": w.created_at.isoformat() if w.created_at else None,
    }


def _scan_out(s: AIScan, full: bool = False) -> dict[str, Any]:
    out = {
        "id": str(s.id),
        "target_type": s.target_type,
        "ecosystem": s.ecosystem,
        "target": s.target,
        "version": s.version,
        "verdict": s.verdict,
        "risk": s.risk,
        "finding_id": str(s.finding_id) if s.finding_id else None,
        "origin": s.origin,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "reasons": (s.report or {}).get("reasons", [])[:5],
    }
    if full:
        out["report"] = s.report
    return out


async def _finish(
    session: AsyncSession,
    principal: Principal,
    target_type: str,
    report: dict[str, Any],
    submit: bool,
) -> dict[str, Any]:
    scan = await service.store_scan(session, principal.tenant_id, target_type, report)
    report["submitted"] = None
    pipeline_res: ProcessResult | None = None
    if submit:
        event = service.build_event(report, source="ai_threats.api", require_match=False)
        if event is not None:
            pipeline_res = await process_event(session, principal.tenant_id, event)
            scan.finding_id = pipeline_res.finding_id
            report["submitted"] = pipeline_res.model_dump(mode="json")
    if target_type in ("model", "package"):
        await service.mark_watch(
            session, report.get("ecosystem") or "", report.get("target") or "", scan.verdict
        )
    scan.report = {**report}  # keep "submitted" in the stored report
    if pipeline_res is not None:
        # Commit before publish (cannot defer: FastAPI background tasks run before teardown).
        await commit_and_publish_changes(session, principal.tenant_id, [pipeline_res])
    return report


# --- endpoints ----------------------------------------------------------------------------


@router.get("/status")
async def status_(
    settings: AIThreatSettings = Depends(get_settings),
    _: Principal = Depends(require(Role.VIEWER)),
) -> dict[str, Any]:
    return {
        "hub": settings.hf_endpoint,
        "hf_token": settings.hf_token is not None,
        "registries": {"pypi": settings.pypi_endpoint, "npm": settings.npm_endpoint},
        "limits": {
            "max_upload_mb": settings.max_upload_mb,
            "max_fetch_mb": settings.max_fetch_mb,
            "max_archive_mb": settings.max_archive_mb,
            "max_files_per_repo": settings.max_files_per_repo,
        },
        "categories": ["malicious-model", "malicious-package"],
    }


@router.post("/scan/model")
async def scan_model(
    req: ModelScanIn,
    hub: ModelHub = Depends(get_hub),
    settings: AIThreatSettings = Depends(get_settings),
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    """Scan a Hugging Face model repository: pickle files, custom code, model card, owner."""
    try:
        report = await asyncio.to_thread(
            analysis.scan_model_repo, hub, req.repo, settings, req.revision, req.files
        )
    except SourceError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    if report["verdict"] == "not_found":
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"model repository not found: {req.repo}")
    return await _finish(session, principal, "model", report, req.submit)


@router.post("/scan/package")
async def scan_package(
    req: PackageScanIn,
    registry: PackageRegistry = Depends(get_registry),
    settings: AIThreatSettings = Depends(get_settings),
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    """Scan a PyPI or npm package: typosquatting, metadata and static code analysis."""
    targets = await service.watch_targets(session, req.ecosystem)
    try:
        report = await asyncio.to_thread(
            analysis.scan_package,
            registry,
            req.ecosystem,
            req.name,
            settings,
            req.version,
            req.deep,
            targets,
        )
    except SourceError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    if report["verdict"] == "not_found":
        report["scan_id"] = None
        return report
    return await _finish(session, principal, "package", report, req.submit)


@router.post("/scan/file")
async def scan_file(
    request: Request,
    filename: str = Query(..., min_length=1, max_length=300),
    # A malicious/suspicious upload becomes a finding unless the caller opts out.
    submit: bool = Query(True),
    settings: AIThreatSettings = Depends(get_settings),
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    """Scan an uploaded model file. Send the raw bytes as the request body."""
    limit = settings.max_upload_mb * 1024 * 1024
    declared = int(request.headers.get("content-length") or 0)
    if declared > limit:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "file too large")
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "file too large")
    if not buf:
        raise HTTPException(422, "empty body")
    res = await asyncio.to_thread(modelscan.scan_bytes, bytes(buf), filename, limit)
    report = {
        "type": "file",
        **res.as_dict(),
        "target": filename,
        "risk": {"malicious": 95, "suspicious": 50}.get(res.verdict, 0),
    }
    report["reasons"] = [i.message for i in res.issues if i.severity != "info"][:20]
    if res.verdict == "suspicious" and not report["reasons"]:
        unknown = [f"{g.module}.{g.name}" for g in res.globals if g.risk == "unknown"][:8]
        report["reasons"] = [f"unusual imports: {', '.join(unknown)}"]
    report["iocs"] = {"hashes": [res.sha256] if res.sha256 else []}
    return await _finish(session, principal, "file", report, submit)


@router.post("/typosquats")
async def typosquats(
    req: TyposquatIn,
    registry: PackageRegistry = Depends(get_registry),
    settings: AIThreatSettings = Depends(get_settings),
    _: Principal = Depends(require(Role.ANALYST)),
) -> dict[str, Any]:
    """Names an attacker could register to imitate a package (optionally checked online)."""
    items = await asyncio.to_thread(
        analysis.typosquat_check,
        registry,
        req.ecosystem,
        req.name,
        req.limit,
        req.check,
        settings.concurrency,
    )
    registered = [i for i in items if i.get("registered")]
    return {
        "ecosystem": req.ecosystem,
        "name": names.normalize(req.ecosystem, req.name),
        "count": len(items),
        "registered": len(registered) if req.check else None,
        "candidates": items,
    }


@router.post("/prompt-injection")
async def prompt_injection(
    req: InjectionIn,
    principal: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    """Check text an AI system will read (web page, document, model card) for injection.

    The result is kept in the scan history (target type ``text``, first 80 characters as
    the target); the text itself is not stored beyond the sanitized preview.
    """
    res = injection.analyze(req.text)
    out = res.as_dict()
    out["sanitized"] = out["sanitized"][:5_000]
    preview = " ".join(req.text.split())[:80] or "text"
    report = {
        "type": "text",
        "target": preview,
        # ai_scans.verdict has no "injection"; it is the malicious case for text.
        "verdict": {"injection": "malicious"}.get(res.verdict, res.verdict),
        "risk": round(res.score * 100),
        "reasons": [f"{h.label}: {h.match[:80]}" for h in res.hits][:20],
        "injection": {k: v for k, v in out.items() if k != "sanitized"},
    }
    scan = await service.store_scan(session, principal.tenant_id, "text", report)
    await session.commit()
    out["scan_id"] = str(scan.id)
    return out


@router.get("/popular")
async def popular(_: Principal = Depends(require(Role.VIEWER))) -> dict[str, list[str]]:
    return names.POPULAR


# --- watchlist ----------------------------------------------------------------------------


@router.get("/watchlist")
async def list_watch(
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    rows = (
        (
            await session.execute(
                select(AIWatchItem).order_by(AIWatchItem.ecosystem, AIWatchItem.name)
            )
        )
        .scalars()
        .all()
    )
    return {"items": [_watch_out(w) for w in rows], "total": len(rows)}


@router.post("/watchlist", status_code=status.HTTP_201_CREATED)
async def add_watch(
    req: WatchIn,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    name = req.name.strip()
    if req.ecosystem == "huggingface":
        owner, repo = names.split_repo(name.split("huggingface.co/")[-1])
        if not owner or not repo:
            raise HTTPException(422, "use owner/name")
        name = f"{owner}/{repo}"
    else:
        name = names.normalize(req.ecosystem, name)
    item = AIWatchItem(
        tenant_id=principal.tenant_id, ecosystem=req.ecosystem, name=name, notes=req.notes
    )
    try:
        async with session.begin_nested():
            session.add(item)
            await session.flush()
    except IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "already on the watchlist") from exc
    await session.refresh(item)
    return _watch_out(item)


@router.delete("/watchlist/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_watch(
    item_id: uuid.UUID,
    _: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> None:
    item = await session.get(AIWatchItem, item_id)
    if item is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "watchlist item not found")
    await session.delete(item)


# --- scan history -------------------------------------------------------------------------


@router.get("/scans")
async def list_scans(
    target_type: Literal["model", "package", "file", "text"] | None = None,
    verdict: str | None = None,
    q: str | None = Query(None, max_length=200),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    stmt = select(AIScan)
    if target_type:
        stmt = stmt.where(AIScan.target_type == target_type)
    if verdict:
        stmt = stmt.where(AIScan.verdict == verdict)
    if q:
        stmt = stmt.where(AIScan.target.ilike(f"%{q}%"))
    total = (await session.execute(select(func.count()).select_from(stmt.subquery()))).scalar()
    rows = (
        (await session.execute(stmt.order_by(AIScan.created_at.desc()).limit(limit).offset(offset)))
        .scalars()
        .all()
    )
    return {"total": total, "limit": limit, "offset": offset, "items": [_scan_out(s) for s in rows]}


@router.get("/scans/{scan_id}")
async def get_scan(
    scan_id: uuid.UUID,
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    scan = await session.get(AIScan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    return _scan_out(scan, full=True)
