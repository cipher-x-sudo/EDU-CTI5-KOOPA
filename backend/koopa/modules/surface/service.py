"""Persist hosts/services/exposures, authorisation, pipeline events."""

from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from koopa.core.models import Asset
from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent, RelationIn
from koopa.modules.surface.authz import ATTESTATION
from koopa.modules.surface.email_security import EmailAuditResult, issues_to_signals
from koopa.modules.surface.models import (
    SurfaceAuditEvent,
    SurfaceExposure,
    SurfaceFeedState,
    SurfaceHost,
    SurfaceService,
)
from koopa.modules.surface.nuclei_parse import NucleiFinding, nuclei_info_is_inventory_metadata
from koopa.modules.surface.probe import ProbeResult
from koopa.modules.surface.remediation import REMEDIATION
from koopa.modules.surface.settings import get_surface_settings
from koopa.modules.surface.subdomains import match_root_domain, normalize_fqdn

log = logging.getLogger("koopa.surface")


@dataclass
class IngestStats:
    hosts_seen: int = 0
    hosts_new: int = 0
    exposures_created: int = 0
    events: list[RawEvent] = field(default_factory=list)


def exposure_fingerprint(category: str, key: str) -> str:
    return hashlib.sha256(f"{category}|{key}".encode()).hexdigest()


async def identity_correlated(
    session: AsyncSession, tenant_id: uuid.UUID, domain: str | None
) -> bool:
    if not domain:
        return False
    try:
        from koopa.modules.identity.models import IdentityExposure
    except Exception:
        return False
    n = await session.scalar(
        select(func.count())
        .select_from(IdentityExposure)
        .where(
            IdentityExposure.tenant_id == tenant_id,
            IdentityExposure.service_domain == domain.lower(),
        )
    )
    return (n or 0) > 0


async def get_feed_water(session: AsyncSession, tenant_id: uuid.UUID, source: str) -> str | None:
    row = (
        await session.execute(
            select(SurfaceFeedState).where(
                SurfaceFeedState.tenant_id == tenant_id,
                SurfaceFeedState.source == source,
            )
        )
    ).scalar_one_or_none()
    return row.high_water if row else None


async def set_feed_water(
    session: AsyncSession, tenant_id: uuid.UUID, source: str, mark: str
) -> None:
    stmt = (
        insert(SurfaceFeedState)
        .values(tenant_id=tenant_id, source=source, high_water=mark)
        .on_conflict_do_update(
            index_elements=[SurfaceFeedState.tenant_id, SurfaceFeedState.source],
            set_={"high_water": mark, "updated_at": datetime.now(UTC)},
        )
    )
    await session.execute(stmt)


async def upsert_host(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    fqdn: str,
    root_domain: str,
    *,
    sources: list[str] | None = None,
    addresses: list[str] | None = None,
    cname_chain: list[str] | None = None,
    matched_asset_id: uuid.UUID | None = None,
) -> tuple[SurfaceHost, bool]:
    fqdn = normalize_fqdn(fqdn)
    now = datetime.now(UTC)
    chain = [str(c).lower().strip().rstrip(".") for c in (cname_chain or []) if str(c).strip()]
    values: dict[str, Any] = {
        "tenant_id": tenant_id,
        "fqdn": fqdn,
        "root_domain": root_domain,
        "addresses": list(addresses) if addresses is not None else [],
        "cname_chain": chain,
        "sources": sources or [],
        "attributes": {},
        "matched_asset_id": matched_asset_id,
        "stale": False,
        "first_seen": now,
        "last_seen": now,
    }
    update_set: dict[str, Any] = {
        "last_seen": now,
        "stale": False,
        "matched_asset_id": matched_asset_id or SurfaceHost.matched_asset_id,
    }
    if addresses is not None:
        update_set["addresses"] = list(addresses)
    if cname_chain is not None:
        update_set["cname_chain"] = chain
    stmt = (
        insert(SurfaceHost)
        .values(**values)
        .on_conflict_do_update(
            index_elements=[SurfaceHost.tenant_id, SurfaceHost.fqdn],
            set_=update_set,
        )
        .returning(SurfaceHost)
    )
    row = (await session.execute(stmt)).scalar_one()
    created = row.first_seen == row.last_seen or (now - row.first_seen).total_seconds() < 1
    return row, created


async def mark_stale_hosts(
    session: AsyncSession, tenant_id: uuid.UUID, seen_fqdns: set[str], root_domains: list[str]
) -> int:
    settings = get_surface_settings()
    cutoff = datetime.now(UTC) - timedelta(days=settings.stale_after_days)
    q = select(SurfaceHost).where(
        SurfaceHost.tenant_id == tenant_id,
        SurfaceHost.root_domain.in_(root_domains),
        SurfaceHost.stale.is_(False),
    )
    hosts = (await session.execute(q)).scalars().all()
    n = 0
    for h in hosts:
        if h.fqdn not in seen_fqdns and h.last_seen < cutoff:
            h.stale = True
            n += 1
    return n


async def upsert_service(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    host_id: uuid.UUID,
    probe: ProbeResult,
) -> SurfaceService:
    now = datetime.now(UTC)
    stmt = (
        insert(SurfaceService)
        .values(
            tenant_id=tenant_id,
            host_id=host_id,
            url=probe.url[:2048],
            port=probe.port,
            scheme=probe.scheme,
            status_code=probe.status_code,
            title=probe.title,
            server_header=probe.server,
            technologies=probe.technologies,
            tls=probe.tls,
            redirect_chain=probe.redirect_chain,
            attributes={},
            last_seen=now,
        )
        .on_conflict_do_update(
            index_elements=[SurfaceService.tenant_id, SurfaceService.host_id, SurfaceService.url],
            set_={
                "status_code": probe.status_code,
                "title": probe.title,
                "server_header": probe.server,
                "technologies": probe.technologies,
                "tls": probe.tls,
                "redirect_chain": probe.redirect_chain,
                "last_seen": now,
            },
        )
        .returning(SurfaceService)
    )
    return (await session.execute(stmt)).scalar_one()


async def store_exposure(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    category: str,
    source: str,
    title: str,
    detail: str,
    dedupe_key: str,
    host_id: uuid.UUID | None = None,
    service_id: uuid.UUID | None = None,
    cve_id: str | None = None,
    in_kev: bool = False,
    epss: float | None = None,
    signals: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
    matched_asset_id: uuid.UUID | None = None,
    emit: bool = True,
) -> tuple[SurfaceExposure | None, RawEvent | None]:
    fp = exposure_fingerprint(category, dedupe_key)
    sig = dict(signals or {})
    if in_kev:
        sig["in_kev"] = True
        sig["active_exploitation"] = True
    if epss is not None and epss >= 0.5:
        sig["epss_high"] = True
        sig["epss"] = epss
    elif epss is not None:
        sig["epss"] = epss
    if category == "certificate-issue" and "expired" in (detail or "").lower():
        sig["expired_cert"] = True
    if category == "exposed-service" and any(
        x in (title or "").lower() for x in ("admin", "login", "signin", "wp-admin")
    ):
        sig["admin_panel"] = True
    domain = None
    if host_id:
        host = await session.get(SurfaceHost, host_id)
        if host:
            domain = host.fqdn
    if await identity_correlated(session, tenant_id, domain):
        sig["identity_correlated"] = True

    obs_at = datetime.now(UTC)
    row_values = {
        "tenant_id": tenant_id,
        "category": category,
        "source": source[:64],
        "fingerprint": fp,
        "title": title[:512],
        "detail": detail,
        "host_id": host_id,
        "service_id": service_id,
        "cve_id": (cve_id.upper() if cve_id else None),
        "in_kev": in_kev,
        "epss": epss,
        "signals": sig,
        "evidence": evidence or {},
        "matched_asset_id": matched_asset_id,
        "observed_at": obs_at,
    }
    stmt = (
        insert(SurfaceExposure)
        .values(**row_values)
        .on_conflict_do_nothing(
            index_elements=[SurfaceExposure.tenant_id, SurfaceExposure.fingerprint]
        )
        .returning(SurfaceExposure)
    )
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        return None, None
    ev = build_event(row) if emit else None
    return row, ev


def build_event(row: SurfaceExposure) -> RawEvent:
    observables: list[ObservableIn] = []
    relations: list[RelationIn] = []
    if row.cve_id:
        observables.append(ObservableIn(type=EntityType.VULNERABILITY, value=row.cve_id))
    if row.host_id:
        observables.append(ObservableIn(type=EntityType.DOMAIN, value=row.title[:256]))
    if row.cve_id and observables:
        relations.append(RelationIn(source=0, target=0, type="indicates", weight=0.8))
    return RawEvent(
        source=row.source,
        module=Module.SURFACE,
        category=row.category,
        observables=observables
        or [ObservableIn(type=EntityType.URL, value=row.title[:256] or row.category)],
        relations=relations,
        title=row.title[:512] or row.category,
        description=row.detail or row.title,
        evidence={**row.evidence, "cve": row.cve_id},
        signals=row.signals,
        confidence=0.85 if row.in_kev else 0.7,
        asset_id=row.matched_asset_id,
        require_match=False,
        observed_at=row.observed_at,
    )


async def ingest_subdomains(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    fqdns: list[str],
    roots: list[str],
    asset_by_root: dict[str, uuid.UUID],
    *,
    source: str = "crt.sh",
    addresses_by_fqdn: dict[str, list[str]] | None = None,
    mark_stale: bool = True,
) -> IngestStats:
    stats = IngestStats()
    seen: set[str] = set()
    addr_map = addresses_by_fqdn or {}
    for raw in fqdns:
        fqdn = normalize_fqdn(raw)
        root = match_root_domain(fqdn, roots)
        if not root:
            continue
        stats.hosts_seen += 1
        seen.add(fqdn)
        host, created = await upsert_host(
            session,
            tenant_id,
            fqdn,
            root,
            sources=[source],
            addresses=addr_map.get(fqdn),
            matched_asset_id=asset_by_root.get(root),
        )
        if created or host.first_seen == host.last_seen:
            stats.hosts_new += 1
            _, ev = await store_exposure(
                session,
                tenant_id,
                category="new-subdomain",
                source=source,
                title=f"New subdomain: {fqdn}",
                detail=f"Discovered under {root}",
                dedupe_key=fqdn,
                host_id=host.id,
                matched_asset_id=asset_by_root.get(root),
            )
            if ev:
                stats.events.append(ev)
                stats.exposures_created += 1
    if mark_stale:
        await mark_stale_hosts(session, tenant_id, seen, roots)
    return stats


async def ingest_probe(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    host: SurfaceHost,
    probe: ProbeResult,
) -> list[RawEvent]:
    events: list[RawEvent] = []
    svc = await upsert_service(session, tenant_id, host.id, probe)
    title_l = (probe.title or "").lower()
    url_l = probe.url.lower()
    if any(x in title_l or x in url_l for x in ("admin", "login", "signin", "dashboard")):
        _, ev = await store_exposure(
            session,
            tenant_id,
            category="exposed-service",
            source="surface.http-probe",
            title=f"Exposed service: {probe.url}",
            detail=probe.title or probe.server,
            dedupe_key=probe.url,
            host_id=host.id,
            service_id=svc.id,
            signals={"admin_panel": True, "live": True},
            matched_asset_id=host.matched_asset_id,
        )
        if ev:
            events.append(ev)
    na = probe.tls.get("not_after")
    expired = probe.tls.get("expired")
    if expired or na:
        _, ev = await store_exposure(
            session,
            tenant_id,
            category="certificate-issue",
            source="surface.tls-cert",
            title=f"Certificate issue: {host.fqdn}",
            detail=str(na or "expired"),
            dedupe_key=f"cert:{host.fqdn}:{na}",
            host_id=host.id,
            service_id=svc.id,
            signals={"expired_cert": bool(expired)},
            matched_asset_id=host.matched_asset_id,
        )
        if ev:
            events.append(ev)
    return events


def _nuclei_meta_entry(finding: NucleiFinding) -> dict[str, Any]:
    return {
        "template_id": finding.template_id,
        "name": finding.name,
        "severity": finding.severity,
        "matched_at": finding.matched_at,
        "tags": list(finding.tags),
    }


async def _merge_nuclei_inventory_metadata(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    host: SurfaceHost,
    finding: NucleiFinding,
) -> None:
    """Attach info-level nuclei hits to host/service attributes (not exposures)."""
    entry = _nuclei_meta_entry(finding)
    host_attrs = dict(host.attributes or {})
    detections = [
        d
        for d in list(host_attrs.get("nuclei_info") or [])
        if not (isinstance(d, dict) and d.get("template_id") == finding.template_id)
    ]
    detections.append(entry)
    host_attrs["nuclei_info"] = detections
    host.attributes = host_attrs
    flag_modified(host, "attributes")

    matched = (finding.matched_at or "").rstrip("/")
    services = (
        (
            await session.execute(
                select(SurfaceService).where(
                    SurfaceService.tenant_id == tenant_id,
                    SurfaceService.host_id == host.id,
                )
            )
        )
        .scalars()
        .all()
    )
    target: SurfaceService | None = None
    for svc in services:
        if matched and svc.url.rstrip("/") == matched:
            target = svc
            break
    if target is None and services:
        target = services[0]
    if target is not None:
        svc_attrs = dict(target.attributes or {})
        svc_dets = [
            d
            for d in list(svc_attrs.get("nuclei_info") or [])
            if not (isinstance(d, dict) and d.get("template_id") == finding.template_id)
        ]
        svc_dets.append(entry)
        svc_attrs["nuclei_info"] = svc_dets
        target.attributes = svc_attrs
        flag_modified(target, "attributes")

    fp = exposure_fingerprint("misconfiguration", f"{finding.template_id}:{finding.matched_at}")
    await session.execute(
        delete(SurfaceExposure).where(
            SurfaceExposure.tenant_id == tenant_id,
            SurfaceExposure.fingerprint == fp,
            SurfaceExposure.source == "surface.vuln-scan",
        )
    )


async def purge_non_actionable_info_vuln_exposures(
    session: AsyncSession, tenant_id: uuid.UUID
) -> int:
    """Move prior info-severity vuln-scan noise into inventory attributes, then drop rows."""
    rows = (
        (
            await session.execute(
                select(SurfaceExposure).where(
                    SurfaceExposure.tenant_id == tenant_id,
                    SurfaceExposure.source == "surface.vuln-scan",
                )
            )
        )
        .scalars()
        .all()
    )
    removed = 0
    for row in rows:
        sev = str((row.evidence or {}).get("severity") or "").strip().lower()
        if sev != "info":
            continue
        host: SurfaceHost | None = None
        if row.host_id:
            host = await session.get(SurfaceHost, row.host_id)
        matched = ""
        if host:
            matched = f"https://{host.fqdn}"
        stub = NucleiFinding(
            template_id=row.detail or "",
            name=row.title or "",
            severity="info",
            host=host.fqdn if host else "",
            matched_at=matched,
            tags=list((row.evidence or {}).get("tags") or []),
            cve_ids=[row.cve_id] if row.cve_id else [],
        )
        if nuclei_info_is_inventory_metadata(stub):
            if host is not None:
                await _merge_nuclei_inventory_metadata(session, tenant_id, host, stub)
            await session.delete(row)
            removed += 1
    return removed


async def ingest_nuclei(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    host: SurfaceHost,
    finding: NucleiFinding,
    *,
    in_kev: bool = False,
    epss: float | None = None,
) -> RawEvent | None:
    if nuclei_info_is_inventory_metadata(finding):
        await _merge_nuclei_inventory_metadata(session, tenant_id, host, finding)
        return None
    cve = finding.cve_ids[0] if finding.cve_ids else None
    cat = "vulnerable-service" if cve else "misconfiguration"
    _, ev = await store_exposure(
        session,
        tenant_id,
        category=cat,
        source="surface.vuln-scan",
        title=f"{finding.name} on {finding.host}",
        detail=finding.template_id,
        dedupe_key=f"{finding.template_id}:{finding.matched_at}",
        host_id=host.id,
        cve_id=cve,
        in_kev=in_kev,
        epss=epss,
        evidence={"tags": finding.tags, "severity": finding.severity},
        matched_asset_id=host.matched_asset_id,
    )
    return ev


async def ingest_email_audit(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    audit: EmailAuditResult,
    matched_asset_id: uuid.UUID | None,
) -> list[RawEvent]:
    events: list[RawEvent] = []
    for issue in audit.issues:
        if issue.get("severity") == "low" and issue["code"] in ("dkim_not_found", "caa_missing"):
            continue
        _, ev = await store_exposure(
            session,
            tenant_id,
            category="email-security",
            source="surface.email-security",
            title=f"Email security: {issue['code']} ({audit.domain})",
            detail=issue["detail"],
            dedupe_key=f"{audit.domain}:{issue['code']}",
            signals=issues_to_signals(audit),
            evidence={"records": audit.records, "issue": issue},
            matched_asset_id=matched_asset_id,
        )
        if ev:
            events.append(ev)
    return events


async def authorize_asset(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    asset_id: uuid.UUID,
    api_key_id: uuid.UUID | None,
    attestation: str,
    user_id: uuid.UUID | None = None,
) -> SurfaceAuditEvent:
    if attestation.strip() != ATTESTATION:
        raise ValueError("attestation text does not match required wording")
    asset = await session.get(Asset, asset_id)
    if asset is None or asset.tenant_id != tenant_id:
        raise LookupError("asset not found")
    if asset.type not in ("domain", "ip_range"):
        raise ValueError("only domain and ip_range assets support scan authorisation")
    attrs = dict(asset.attributes or {})
    attrs["scan_authorized"] = True
    attrs["scan_authorized_at"] = datetime.now(UTC).isoformat()
    attrs["scan_authorized_by"] = str(api_key_id) if api_key_id else f"user:{user_id}"
    asset.attributes = attrs
    ev = SurfaceAuditEvent(
        tenant_id=tenant_id,
        asset_id=asset_id,
        api_key_id=api_key_id,
        user_id=user_id,
        action="authorize",
        attestation=attestation,
    )
    session.add(ev)
    return ev


async def revoke_asset(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    asset_id: uuid.UUID,
    api_key_id: uuid.UUID | None,
    user_id: uuid.UUID | None = None,
) -> SurfaceAuditEvent:
    asset = await session.get(Asset, asset_id)
    if asset is None or asset.tenant_id != tenant_id:
        raise LookupError("asset not found")
    attrs = dict(asset.attributes or {})
    attrs["scan_authorized"] = False
    attrs.pop("scan_authorized_at", None)
    asset.attributes = attrs
    ev = SurfaceAuditEvent(
        tenant_id=tenant_id,
        asset_id=asset_id,
        api_key_id=api_key_id,
        user_id=user_id,
        action="revoke",
        attestation="",
    )
    session.add(ev)
    return ev


def host_out(row: SurfaceHost) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "fqdn": row.fqdn,
        "root_domain": row.root_domain,
        "addresses": row.addresses,
        "cname_chain": list(row.cname_chain or []),
        "stale": row.stale,
        "sources": row.sources,
        "attributes": dict(row.attributes or {}),
        "matched_asset_id": str(row.matched_asset_id) if row.matched_asset_id else None,
        "first_seen": row.first_seen.isoformat(),
        "last_seen": row.last_seen.isoformat(),
    }


def service_out(row: SurfaceService) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "host_id": str(row.host_id),
        "url": row.url,
        "port": row.port,
        "scheme": row.scheme,
        "status_code": row.status_code,
        "title": row.title,
        "server": row.server_header,
        "technologies": row.technologies,
        "tls": row.tls,
        "redirect_chain": row.redirect_chain,
        "attributes": dict(row.attributes or {}),
        "last_seen": row.last_seen.isoformat(),
    }


def exposure_out(row: SurfaceExposure) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "category": row.category,
        "source": row.source,
        "title": row.title,
        "detail": row.detail,
        "host_id": str(row.host_id) if row.host_id else None,
        "service_id": str(row.service_id) if row.service_id else None,
        "cve_id": row.cve_id,
        "in_kev": row.in_kev,
        "epss": row.epss,
        "signals": row.signals,
        "evidence": row.evidence,
        "matched_asset_id": str(row.matched_asset_id) if row.matched_asset_id else None,
        "finding_id": str(row.finding_id) if row.finding_id else None,
        "observed_at": row.observed_at.isoformat(),
        "remediation": REMEDIATION.get(row.category),
    }


def asset_scan_status(asset: Asset) -> dict[str, Any]:
    attrs = asset.attributes or {}
    return {
        "asset_id": str(asset.id),
        "type": asset.type,
        "value": asset.value,
        "scan_authorized": bool(attrs.get("scan_authorized")),
        "scan_authorized_at": attrs.get("scan_authorized_at"),
    }


def asset_by_root_from_snapshot(assets: list[dict[str, Any]]) -> dict[str, uuid.UUID]:
    out: dict[str, uuid.UUID] = {}
    for a in assets:
        if a["type"] in ("domain", "email_domain"):
            out[a["value"].lower().strip()] = uuid.UUID(str(a["id"]))
    return out
