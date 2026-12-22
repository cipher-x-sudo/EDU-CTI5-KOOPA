"""Glue between scans, storage and the CTI pipeline."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent, RelationIn
from koopa.modules.ai_threats.models import AIScan, AIWatchItem

ECOSYSTEM_LABEL = {"pypi": "PyPI", "npm": "npm", "huggingface": "Hugging Face"}
MAX_IOCS = 25


def _primary(report: dict[str, Any]) -> ObservableIn:
    eco = report.get("ecosystem")
    if report["type"] == "model":
        return ObservableIn(
            type=EntityType.AI_MODEL,
            value=f"huggingface:{report['target']}",
            attributes={
                "hub": "huggingface",
                "repo": report["target"],
                "url": report.get("url"),
                "revision": report.get("revision"),
                "sha": report.get("sha"),
            },
        )
    if report["type"] == "package":
        return ObservableIn(
            type=EntityType.PACKAGE,
            value=f"{eco}:{report['target']}",
            attributes={
                "ecosystem": eco,
                "name": report["target"],
                "version": report.get("version"),
                "url": report.get("url"),
            },
        )
    return ObservableIn(
        type=EntityType.FILE,
        value=report.get("sha256") or report["filename"],
        attributes={"name": report.get("filename"), "format": report.get("format")},
    )


def build_event(
    report: dict[str, Any], source: str, require_match: bool = False
) -> RawEvent | None:
    """A pipeline event for a malicious or suspicious scan result, else ``None``."""
    verdict = report.get("verdict")
    if verdict not in ("malicious", "suspicious"):
        return None
    kind = report.get("type", "file")
    category = "malicious-package" if kind == "package" else "malicious-model"
    observables = [_primary(report)]
    relations: list[RelationIn] = []
    iocs = report.get("iocs") or {}
    for h in (iocs.get("hashes") or [])[:MAX_IOCS]:
        if observables[0].value == h:
            continue
        observables.append(ObservableIn(type=EntityType.FILE, value=h))
        relations.append(
            RelationIn(source=0, target=len(observables) - 1, type="contains", weight=0.9)
        )
    for u in (iocs.get("urls") or [])[:MAX_IOCS]:
        observables.append(ObservableIn(type=EntityType.URL, value=u))
        relations.append(
            RelationIn(source=0, target=len(observables) - 1, type="communicates-with", weight=0.8)
        )
    for ip in (iocs.get("ips") or [])[:MAX_IOCS]:
        observables.append(ObservableIn(type=EntityType.IPV4, value=ip))
        relations.append(
            RelationIn(source=0, target=len(observables) - 1, type="communicates-with", weight=0.7)
        )

    label = ECOSYSTEM_LABEL.get(report.get("ecosystem") or "", "")
    noun = {"package": "package", "model": "model"}.get(kind, "model file")
    target = report.get("target") or report.get("filename")
    adjective = "Malicious" if verdict == "malicious" else "Suspicious"
    title = f"{adjective} {noun}{' on ' + label if label else ''}: {target}"
    squat = (report.get("typosquat_of") or [None])[0] or report.get("impersonation")
    if squat:
        title += f" (imitates {squat['target']})"
    reasons = report.get("reasons") or [i["message"] for i in report.get("issues", [])[:5]]
    evidence = {
        "verdict": verdict,
        "risk": report.get("risk"),
        "reasons": reasons[:20],
        "scan_id": report.get("scan_id"),
        "url": report.get("url"),
    }
    if kind == "package":
        evidence["version"] = report.get("version")
        evidence["install_hooks"] = (report.get("code") or {}).get("install_hooks", [])[:10]
        evidence["code_findings"] = [
            {k: f[k] for k in ("rule", "severity", "file", "line")}
            for f in (report.get("code") or {}).get("findings", [])
            if f["severity"] in ("high", "medium")
        ][:20]
    elif kind == "model":
        evidence["files"] = [
            {
                "file": f["filename"],
                "format": f["format"],
                "verdict": f["verdict"],
                "dangerous": [
                    f"{g['module']}.{g['name']}" for g in f["globals"] if g["risk"] == "dangerous"
                ][:10],
            }
            for f in report.get("files", [])
            if f["verdict"] != "clean"
        ][:20]
    else:
        evidence["dangerous"] = [
            f"{g['module']}.{g['name']}"
            for g in report.get("globals", [])
            if g["risk"] == "dangerous"
        ][:20]
    signals = dict(report.get("signals") or {})
    if kind == "file" and any(g["risk"] == "dangerous" for g in report.get("globals", [])):
        signals["code_execution"] = True
    return RawEvent(
        source=source,
        module=Module.AI_THREATS,
        category=category,
        observables=observables,
        relations=relations,
        title=title[:500],
        description="; ".join(reasons)[:4000],
        evidence=evidence,
        signals=signals,
        confidence=0.9 if verdict == "malicious" else 0.55,
        require_match=require_match,
    )


async def store_scan(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    target_type: str,
    report: dict[str, Any],
    origin: str = "api",
) -> AIScan:
    target = report.get("target") or report.get("filename") or "text"
    scan = AIScan(
        tenant_id=tenant_id,
        target_type=target_type,
        ecosystem=report.get("ecosystem"),
        target=str(target)[:500],
        version=(report.get("version") or report.get("revision") or None),
        verdict=report.get("verdict", "error"),
        risk=int(report.get("risk") or 0),
        report=report,
        origin=origin,
    )
    session.add(scan)
    await session.flush()
    report["scan_id"] = str(scan.id)
    scan.report = {**report}  # new dict: in-place changes to a JSONB value are not saved
    return scan


async def mark_watch(session: AsyncSession, ecosystem: str, name: str, verdict: str) -> None:
    item = (
        await session.execute(
            select(AIWatchItem).where(AIWatchItem.ecosystem == ecosystem, AIWatchItem.name == name)
        )
    ).scalar_one_or_none()
    if item is not None:
        item.last_scan_at = datetime.now(UTC)
        item.last_verdict = verdict


async def watch_targets(session: AsyncSession, ecosystem: str) -> list[str]:
    rows = await session.execute(select(AIWatchItem.name).where(AIWatchItem.ecosystem == ecosystem))
    return [r[0] for r in rows]
