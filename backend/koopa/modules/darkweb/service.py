"""Store dark-web mentions, build pipeline events, identity correlation."""

from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.bus import commit_and_publish_changes
from koopa.core.models import Finding
from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent, RelationIn
from koopa.core.pipeline.matcher import AssetMatcher
from koopa.core.pipeline.processor import process_event
from koopa.modules.darkweb import leakpost
from koopa.modules.darkweb.feed import VictimRecord, truncate_snippet
from koopa.modules.darkweb.match import VictimMatch, match_victim
from koopa.modules.darkweb.models import DarkwebFeedState, DarkwebMention
from koopa.modules.darkweb.remediation import REMEDIATION
from koopa.modules.darkweb.settings import get_darkweb_settings

log = logging.getLogger("koopa.darkweb")


@dataclass
class ProcessStats:
    seen: int = 0
    matched: int = 0
    created: int = 0
    duplicates: int = 0
    rejected: int = 0
    rejected_near_misses: list[dict[str, str]] = field(default_factory=list)
    events: list[RawEvent] = field(default_factory=list)


def fingerprint(record: VictimRecord) -> str:
    # Exclude source so the same victim from ransomware.live and RansomLook collapses.
    parts = [
        record.group.casefold(),
        record.victim.casefold(),
        (record.domain or "").casefold(),
        (record.attackdate or record.discovered or datetime.min.replace(tzinfo=UTC))
        .date()
        .isoformat(),
    ]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def classify(record: VictimRecord, match: VictimMatch | None) -> str:
    if match and match.is_vendor:
        return "vendor-breach"
    if record.source in ("ransomware.live", "ransomwatch-legacy", "onion-watch"):
        return "ransomware-victim" if match else "data-leak-mention"
    if record.source in ("telegram", "keyword-feed") and not (record.domain and match):
        return "darkweb-chatter"
    return match.category_hint if match else "data-leak-mention"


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


async def store_mention(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    record: VictimRecord,
    matcher: AssetMatcher | None,
    *,
    min_confidence: float | None = None,
) -> tuple[DarkwebMention | None, str, VictimMatch | None]:
    settings = get_darkweb_settings()
    min_conf = settings.min_confidence if min_confidence is None else min_confidence
    match = None
    if matcher:
        match = match_victim(
            matcher,
            victim_name=record.victim,
            victim_domain=record.domain,
            victim_country=record.country or None,
            victim_activity=record.activity or None,
            min_confidence=min_conf,
        )
    if match is None:
        # Record near-miss for demo / diagnostics when a name looks close but failed.
        return None, "rejected", None

    suspicious = match.confidence < 0.8 and match.kind in ("alias", "fuzzy", "exact-name")
    correlated = await identity_correlated(session, tenant_id, record.domain)
    signals: dict[str, Any] = {
        "match_kind": match.kind,
        "match_confidence": match.confidence,
    }
    if match.kind == "domain":
        signals["domain_match"] = True
    if match.is_vendor and match.asset.criticality >= 5:
        signals["vendor_critical"] = True
    if correlated:
        signals["identity_correlated"] = True
    obs = record.attackdate or record.discovered or datetime.now(UTC)
    if obs.tzinfo is None:
        obs = obs.replace(tzinfo=UTC)
    age_days = max((datetime.now(UTC) - obs).days, 0)
    if age_days <= 14:
        signals["recent_listing"] = True

    category = classify(record, match)
    fp = fingerprint(record)
    shot = record.raw.get("screenshot")
    row_values = {
        "tenant_id": tenant_id,
        "category": category,
        "source": record.source[:64],
        "fingerprint": fp,
        "group_name": record.group[:128],
        "victim_name": record.victim[:512],
        "victim_domain": (record.domain or None),
        "title": (record.victim or record.group)[:512],
        "snippet": truncate_snippet(record.description, settings.snippet_max_chars),
        "leak_url": (record.claim_url[:2048] if record.claim_url else None),
        "confidence": match.confidence,
        "match_kind": match.kind,
        "suspicious": suspicious and match.confidence >= min_conf,
        "signals": signals,
        "evidence": {
            "group": record.group,
            "country": record.country,
            "activity": record.activity,
            "source": record.source,
            # The tracker's public screenshot of the leak post; never dump/download links.
            **({"screenshot_url": shot} if leakpost.allowed_url(shot) else {}),
        },
        "matched_asset_id": match.asset.id,
        "observed_at": obs,
    }
    stmt = (
        insert(DarkwebMention)
        .values(**row_values)
        .on_conflict_do_nothing(
            index_elements=[DarkwebMention.tenant_id, DarkwebMention.fingerprint]
        )
        .returning(DarkwebMention)
    )
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        return None, "duplicate", match
    return row, "created", match


async def store_search_hit(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    term: str,
    link: str,
    engine: str,
    snippet: str,
    asset_id: uuid.UUID | None,
) -> uuid.UUID:
    """Keep an onion-search hit as a ``darkweb-chatter`` mention; returns its id (new or old)."""
    fp = hashlib.sha256(f"onion-search|{link}".encode()).hexdigest()
    row_id = (
        await session.execute(
            insert(DarkwebMention)
            .values(
                tenant_id=tenant_id,
                category="darkweb-chatter",
                source="onion-search",
                fingerprint=fp,
                title=f"Onion search hit for '{term}'"[:512],
                snippet=truncate_snippet(snippet or "", get_darkweb_settings().snippet_max_chars),
                leak_url=link[:2048],
                confidence=0.5,
                match_kind="keyword",
                signals={},
                evidence={"engine": engine, "query": term},
                matched_asset_id=asset_id,
                observed_at=datetime.now(UTC),
            )
            .on_conflict_do_nothing(
                index_elements=[DarkwebMention.tenant_id, DarkwebMention.fingerprint]
            )
            .returning(DarkwebMention.id)
        )
    ).scalar_one_or_none()
    if row_id is None:
        row_id = (
            await session.execute(
                select(DarkwebMention.id).where(
                    DarkwebMention.tenant_id == tenant_id, DarkwebMention.fingerprint == fp
                )
            )
        ).scalar_one()
    return row_id


def build_event(row: DarkwebMention) -> RawEvent:
    observables: list[ObservableIn] = []
    relations: list[RelationIn] = []
    if row.group_name:
        observables.append(ObservableIn(type=EntityType.THREAT_ACTOR, value=row.group_name[:256]))
    if row.victim_name:
        observables.append(ObservableIn(type=EntityType.IDENTITY, value=row.victim_name[:256]))
    if row.victim_domain:
        observables.append(ObservableIn(type=EntityType.DOMAIN, value=row.victim_domain))
    if row.leak_url:
        observables.append(ObservableIn(type=EntityType.URL, value=row.leak_url))
    # ThreatActor → Victim → Domain
    if row.group_name and row.victim_name:
        relations.append(RelationIn(source=0, target=1, type="targets", weight=0.9))
    if row.victim_name and row.victim_domain:
        # indices depend on what was appended
        actor_i = 0 if row.group_name else None
        victim_i = 1 if row.group_name else 0
        domain_i = victim_i + 1
        relations.append(
            RelationIn(source=victim_i, target=domain_i, type="x-koopa-owns", weight=0.85)
        )
        if actor_i is not None:
            relations.append(
                RelationIn(source=actor_i, target=domain_i, type="x-koopa-claims", weight=0.7)
            )

    title = f"{row.category}: {row.victim_name or row.victim_domain or row.group_name}"
    if row.suspicious:
        title = f"[suspicious] {title}"
    return RawEvent(
        source=row.source,
        module=Module.DARKWEB,
        category=row.category,
        observables=observables
        or [ObservableIn(type=EntityType.IDENTITY, value=row.victim_name or "unknown")],
        relations=relations,
        title=title[:512],
        description=row.snippet or "Dark-web mention (metadata only)",
        evidence={
            **row.evidence,
            "confidence": row.confidence,
            "match_kind": row.match_kind,
            "mention_id": str(row.id),  # links the finding back (darkweb.inspect)
        },
        signals=row.signals,
        confidence=min(0.95, max(0.5, row.confidence)),
        asset_id=row.matched_asset_id,
        require_match=False,
        observed_at=row.observed_at,
        source_url=row.leak_url,
    )


async def ingest_records(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    records: list[VictimRecord],
    matcher: AssetMatcher | None,
    *,
    emit_events: bool = True,
    min_confidence: float | None = None,
) -> ProcessStats:
    stats = ProcessStats()
    settings = get_darkweb_settings()
    min_conf = settings.min_confidence if min_confidence is None else min_confidence
    for record in records:
        stats.seen += 1
        # Probe for near-miss diagnostics (name present but rejected)
        probe = None
        if matcher and record.victim:
            probe = match_victim(
                matcher,
                victim_name=record.victim,
                victim_domain=record.domain,
                victim_country=record.country or None,
                victim_activity=record.activity or None,
                min_confidence=0.0,  # see raw score
            )
        row, status, match = await store_mention(
            session, tenant_id, record, matcher, min_confidence=min_conf
        )
        if status == "rejected":
            stats.rejected += 1
            if record.victim and (probe is None or (probe and probe.confidence < min_conf)):
                stats.rejected_near_misses.append(
                    {
                        "victim": record.victim,
                        "domain": record.domain or "",
                        "reason": "below min_confidence or false-positive guard",
                    }
                )
            continue
        if status == "duplicate":
            stats.duplicates += 1
            continue
        stats.matched += 1
        stats.created += 1
        if emit_events and row is not None:
            stats.events.append(build_event(row))
    return stats


async def store_and_process(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    record: VictimRecord,
    matcher: AssetMatcher | None,
) -> tuple[DarkwebMention | None, Any]:
    row, status, _ = await store_mention(session, tenant_id, record, matcher)
    if status != "created" or row is None:
        return row, None
    ev = build_event(row)
    result = await process_event(session, tenant_id, ev, matcher)
    if result.finding_id:
        row.finding_id = result.finding_id
    await commit_and_publish_changes(session, tenant_id, [result])
    return row, result


async def get_high_water(
    session: AsyncSession, tenant_id: uuid.UUID, source: str
) -> datetime | None:
    row = (
        await session.execute(
            select(DarkwebFeedState).where(
                DarkwebFeedState.tenant_id == tenant_id,
                DarkwebFeedState.source == source,
            )
        )
    ).scalar_one_or_none()
    return row.high_water if row else None


async def set_high_water(
    session: AsyncSession, tenant_id: uuid.UUID, source: str, mark: datetime
) -> None:
    stmt = (
        insert(DarkwebFeedState)
        .values(tenant_id=tenant_id, source=source, high_water=mark)
        .on_conflict_do_update(
            index_elements=[DarkwebFeedState.tenant_id, DarkwebFeedState.source],
            set_={"high_water": mark, "updated_at": datetime.now(UTC)},
        )
    )
    await session.execute(stmt)


async def link_findings(session: AsyncSession, rows: list[DarkwebMention]) -> None:
    """Fill ``finding_id`` from findings tagged with the mention id (set by the pipeline)."""
    missing = {str(r.id): r for r in rows if r.finding_id is None}
    if not missing:
        return
    tag = Finding.evidence["mention_id"].astext
    for fid, mid in (
        await session.execute(select(Finding.id, tag).where(tag.in_(list(missing))))
    ).all():
        missing[mid].finding_id = fid


def mention_out(row: DarkwebMention) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "category": row.category,
        "source": row.source,
        "group": row.group_name,
        "victim": row.victim_name,
        "domain": row.victim_domain,
        "title": row.title,
        "snippet": row.snippet,
        "leak_url": row.leak_url,
        "confidence": row.confidence,
        "match_kind": row.match_kind,
        "suspicious": row.suspicious,
        "signals": row.signals,
        "matched_asset_id": str(row.matched_asset_id) if row.matched_asset_id else None,
        "finding_id": str(row.finding_id) if row.finding_id else None,
        "screenshot": bool((row.evidence or {}).get("screenshot_url")),
        "ai_risk": (row.evidence or {}).get("ai_risk"),
        "observed_at": row.observed_at.isoformat() if row.observed_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "remediation": REMEDIATION.get(row.category),
    }
