"""The processing pipeline: RawEvent → entities + relationships + finding.

    normalise → derive → match → score → persist (idempotent upserts)

Deduplication is done by the database: entities are unique per (tenant, type, key) and
findings per (tenant, dedupe_key), so replaying an event only updates ``last_seen`` and
counters. The caller provides a tenant-scoped session (row-level security applies).
"""

import hashlib
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import case, func, literal_column, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.config import get_settings
from koopa.core.models import (
    Asset,
    CollectorSchedule,
    Entity,
    Finding,
    FindingEntity,
    Relationship,
)
from koopa.core.models.enums import EntityType, FindingStatus, Module, Severity
from koopa.core.pipeline.events import ProcessResult, RawEvent
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef, Match
from koopa.core.pipeline.normalize import InvalidObservable, normalize
from koopa.core.risk import engine as risk

_SEVERITY_RANK = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}

# Categories that describe abuse of the tenant's brand: an *official* asset can never be one.
ABUSE_CATEGORIES = {
    "lookalike-domain",
    "phishing-site",
    "fake-app",
    "social-impersonation",
}


@dataclass
class _Obs:
    type: EntityType
    value: str
    key: str
    attributes: dict[str, Any]


# Evidence keys collectors already use for "the page this came from", most specific first.
_URL_KEYS = ("source_url", "url", "link", "leak_url", "claim_url", "post_url", "page_url")


def provenance(event: RawEvent, primary: _Obs, seen: Any) -> dict[str, Any]:
    """Where a finding came from: collector, when, and the page or record it was read from."""
    url = event.source_url or next(
        (
            v
            for k in _URL_KEYS
            if isinstance(v := event.evidence.get(k), str) and v.startswith(("http://", "https://"))
        ),
        None,
    )
    if not url and primary.type == EntityType.URL:
        url = primary.value
    return {
        "collector": event.source,
        "observed_at": seen.isoformat(),
        **({"source_url": url} if url else {}),
    }


async def load_matcher(session: AsyncSession) -> AssetMatcher:
    rows = (await session.execute(select(Asset))).scalars().all()
    refs = [AssetRef(a.id, a.type, a.value, a.criticality, a.attributes or {}) for a in rows]
    return AssetMatcher(refs, get_settings().domain_similarity_threshold)


def _normalise(event: RawEvent) -> tuple[list[_Obs], list[tuple[int, int, str, float]]]:
    """Normalise observables, drop invalid ones (except the primary) and add derived ones."""
    obs: list[_Obs] = []
    index_map: dict[int, int] = {}
    for i, o in enumerate(event.observables):
        try:
            value, key, attrs = normalize(o.type, o.value)
        except InvalidObservable:
            if i == 0:
                raise
            continue
        index_map[i] = len(obs)
        obs.append(_Obs(o.type, value, key, {**attrs, **o.attributes}))

    rels: list[tuple[int, int, str, float]] = []
    for r in event.relations:
        if r.source in index_map and r.target in index_map and r.source != r.target:
            rels.append((index_map[r.source], index_map[r.target], r.type, r.weight))

    # derive the host of every URL (url --hosted-on--> domain/ip)
    keys = {(o.type, o.key) for o in obs}
    for i, o in enumerate(list(obs)):
        if o.type == EntityType.URL and o.attributes.get("host"):
            host = o.attributes["host"]
            t = EntityType.DOMAIN
            if o.attributes.get("host_is_ip"):
                t = EntityType.IPV6 if ":" in host else EntityType.IPV4
            try:
                value, key, attrs = normalize(t, host)
            except InvalidObservable:
                continue
            if (t, key) not in keys:
                keys.add((t, key))
                obs.append(_Obs(t, value, key, attrs))
            j = next(n for n, x in enumerate(obs) if (x.type, x.key) == (t, key))
            rels.append((i, j, "x-koopa-hosted-on", 0.9))

    if not event.relations:
        explicit = {(a, b) for a, b, _, _ in rels}
        for j in range(1, len(obs)):
            if (0, j) not in explicit and (j, 0) not in explicit:
                rels.append((0, j, "related-to", 0.5))
    return obs, rels


def _best_match(event: RawEvent, obs: list[_Obs], matcher: AssetMatcher) -> Match | None:
    if event.asset_id and event.asset_id in matcher.assets:
        return Match(matcher.assets[event.asset_id], "collector", 1.0, {"observable": obs[0].value})
    best: Match | None = None
    for o in obs:
        m = matcher.match(o.type, o.value, o.attributes)
        if m and (best is None or m.score > best.score):
            best = m
            best.detail.setdefault("observable", o.value)
    if best is None:
        text = " ".join(filter(None, [event.title, event.description]))
        best = matcher.match_text(text)
    return best


def evaluate_acceptance(event: RawEvent, matcher: AssetMatcher) -> ProcessResult:
    """Dry-run the accept/reject gates without writing entities or findings."""
    try:
        obs, _rels = _normalise(event)
    except InvalidObservable as exc:
        return ProcessResult(accepted=False, reason=f"invalid primary observable: {exc}")
    match = _best_match(event, obs, matcher)
    if match and match.is_official and event.category in ABUSE_CATEGORIES:
        return ProcessResult(accepted=False, reason="official asset, not abuse")
    if match is None and event.require_match:
        return ProcessResult(accepted=False, reason="no matching asset")
    return ProcessResult(accepted=True, reason="would-accept")


def dedupe_key(event: RawEvent, primary: _Obs, asset_id: uuid.UUID | None) -> str:
    raw = f"{event.module}|{event.category}|{primary.type}|{primary.key}|{asset_id or '-'}"
    return hashlib.sha256(raw.encode()).hexdigest()


async def _upsert_entity(
    session: AsyncSession, tenant_id: uuid.UUID, o: _Obs, source: str, seen: Any
) -> uuid.UUID:
    stmt = insert(Entity).values(
        tenant_id=tenant_id,
        type=o.type.value,
        value=o.value,
        key=o.key,
        attributes=o.attributes,
        sources={source: seen.isoformat()},
        first_seen=seen,
        last_seen=seen,
    )
    ex = stmt.excluded
    stmt = stmt.on_conflict_do_update(
        index_elements=[Entity.tenant_id, Entity.type, Entity.key],
        set_={
            "attributes": Entity.attributes.op("||")(ex.attributes),
            "sources": Entity.sources.op("||")(ex.sources),
            "sightings": Entity.sightings + 1,
            "last_seen": func.greatest(Entity.last_seen, ex.last_seen),
            "first_seen": func.least(Entity.first_seen, ex.first_seen),
        },
    ).returning(Entity.id)
    return (await session.execute(stmt)).scalar_one()


async def _upsert_relationship(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    src: uuid.UUID,
    dst: uuid.UUID,
    type_: str,
    weight: float,
    confidence: float,
    source: str,
    seen: Any,
) -> None:
    stmt = insert(Relationship).values(
        tenant_id=tenant_id,
        source_id=src,
        target_id=dst,
        type=type_,
        weight=weight,
        confidence=confidence,
        source=source,
        first_seen=seen,
        last_seen=seen,
    )
    ex = stmt.excluded
    stmt = stmt.on_conflict_do_update(
        index_elements=[
            Relationship.tenant_id,
            Relationship.source_id,
            Relationship.target_id,
            Relationship.type,
        ],
        set_={
            "count": Relationship.count + 1,
            "weight": func.greatest(Relationship.weight, ex.weight),
            "confidence": func.greatest(Relationship.confidence, ex.confidence),
            "last_seen": func.greatest(Relationship.last_seen, ex.last_seen),
        },
    )
    await session.execute(stmt)


# AI reviewers to start as soon as a finding of this kind is created (they skip what they
# already reviewed, so an extra run costs nothing).
_DOMAIN_REVIEW = ["triage.auto", "triage.inspect"]
REVIEWERS: dict[str, list[str]] = {
    "news-mention": ["exposure.news-review"],
    **{
        c: _DOMAIN_REVIEW
        for c in (
            "lookalike-domain",
            "phishing-url",
            "phishing-site",
            "parked-domain",
            "fake-scheme",
            "dork-hit",
        )
    },
}
_DARKWEB_REVIEW = ["darkweb.inspect", "darkweb.capture"]


def reviewers_for(event: RawEvent) -> list[str]:
    if event.module == Module.DARKWEB and (event.evidence or {}).get("mention_id"):
        return _DARKWEB_REVIEW
    return REVIEWERS.get(event.category, [])


async def request_review(session: AsyncSession, tenant_id: uuid.UUID, event: RawEvent) -> None:
    """Ask the scheduler to run this finding's AI reviewers now (enabled ones only)."""
    names = reviewers_for(event)
    if names:
        await session.execute(
            update(CollectorSchedule)
            .where(
                CollectorSchedule.tenant_id == tenant_id,
                CollectorSchedule.collector_name.in_(names),
                CollectorSchedule.enabled,
            )
            .values(run_requested=True, next_run_at=func.now())
        )


async def process_event(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    event: RawEvent,
    matcher: AssetMatcher | None = None,
) -> ProcessResult:
    settings = get_settings()
    try:
        obs, rels = _normalise(event)
    except InvalidObservable as exc:
        return ProcessResult(accepted=False, reason=f"invalid primary observable: {exc}")

    matcher = matcher or await load_matcher(session)
    match = _best_match(event, obs, matcher)

    if match and match.is_official and event.category in ABUSE_CATEGORIES:
        return ProcessResult(accepted=False, reason="official asset, not abuse")
    if match is None and event.require_match:
        return ProcessResult(accepted=False, reason="no matching asset")

    seen = event.observed_at
    entity_ids = [await _upsert_entity(session, tenant_id, o, event.source, seen) for o in obs]
    for a, b, type_, weight in rels:
        await _upsert_relationship(
            session,
            tenant_id,
            entity_ids[a],
            entity_ids[b],
            type_,
            weight,
            event.confidence,
            event.source,
            seen,
        )

    r = risk.score(
        category=event.category,
        signals=event.signals,
        criticality=match.asset.criticality if match else 3,
        match_score=match.score if match else 1.0,
        event_confidence=event.confidence,
        now=seen,
    )
    if r.score < settings.finding_min_risk:
        return ProcessResult(
            accepted=True,
            reason="below risk threshold",
            risk_score=r.score,
            severity=r.severity,
            entity_ids=entity_ids,
        )

    primary = obs[0]
    asset_id = match.asset.id if match else None
    title = event.title or f"{event.category.replace('-', ' ').capitalize()}: {primary.value}"
    risk_factors = {
        "likelihood": r.likelihood,
        "impact": r.impact,
        "confidence": r.confidence,
        **r.factors,
    }
    key = dedupe_key(event, primary, asset_id)
    previous = (
        await session.execute(select(Finding).where(Finding.dedupe_key == key))
    ).scalar_one_or_none()
    prev_severity = previous.severity if previous else None
    prev_status = previous.status if previous else None

    stmt = insert(Finding).values(
        tenant_id=tenant_id,
        module=Module(event.module).value,
        category=event.category,
        title=title,
        description=event.description,
        severity=r.severity.value,
        risk_score=r.score,
        confidence=r.confidence,
        status=FindingStatus.NEW.value,
        dedupe_key=key,
        asset_id=asset_id,
        primary_entity_id=entity_ids[0],
        match=match.as_dict() if match else {},
        evidence={**event.evidence, "provenance": provenance(event, primary, seen)},
        risk_factors=risk_factors,
        first_seen=seen,
        last_seen=seen,
    )
    ex = stmt.excluded
    # triage.inspect's AI verdict is the final score; a re-sighting must not undo it.
    ai_set = Finding.risk_factors.has_key("ai_risk")
    stmt = stmt.on_conflict_do_update(
        index_elements=[Finding.tenant_id, Finding.dedupe_key],
        set_={
            "occurrences": Finding.occurrences + 1,
            "last_seen": func.greatest(Finding.last_seen, ex.last_seen),
            # titles are not user-editable; the collector's latest wording wins
            "title": ex.title,
            "description": ex.description,
            "evidence": Finding.evidence.op("||")(ex.evidence),
            "risk_score": case((ai_set, Finding.risk_score), else_=ex.risk_score),
            "severity": case((ai_set, Finding.severity), else_=ex.severity),
            "confidence": ex.confidence,
            "risk_factors": case((ai_set, Finding.risk_factors), else_=ex.risk_factors),
            "match": ex.match,
            # a resolved finding that shows up again is reopened
            "status": case(
                (Finding.status == FindingStatus.RESOLVED.value, FindingStatus.NEW.value),
                else_=Finding.status,
            ),
            "updated_at": func.now(),
        },
    ).returning(Finding.id, literal_column("(xmax = 0)").label("created"))
    row = (await session.execute(stmt)).one()

    links = (
        insert(FindingEntity)
        .values(
            [
                {"tenant_id": tenant_id, "finding_id": row.id, "entity_id": eid}
                for eid in dict.fromkeys(entity_ids)
            ]
        )
        .on_conflict_do_nothing()
    )
    await session.execute(links)

    created = bool(row.created)
    change_kind: str | None = None
    if created:
        change_kind = "created"
        await request_review(session, tenant_id, event)
    elif previous is not None:
        if prev_status == FindingStatus.RESOLVED.value:
            change_kind = "reopened"
        elif "ai_risk" in (previous.risk_factors or {}):
            pass  # AI-set severity is kept, so nothing escalated
        elif _SEVERITY_RANK.get(r.severity.value, -1) > _SEVERITY_RANK.get(prev_severity or "", -1):
            change_kind = "escalated"

    return ProcessResult(
        accepted=True,
        finding_id=row.id,
        created=created,
        risk_score=r.score,
        severity=r.severity,
        entity_ids=entity_ids,
        change_kind=change_kind,
    )
