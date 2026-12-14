"""Database side of the detection module: indicators from findings, rule storage,
declared coverage and observed techniques.

Every function takes a tenant-scoped session; row-level security decides the tenant.
"""

import hashlib
import json
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.models import Asset, Entity, Finding, FindingEntity, Relationship
from koopa.core.models.enums import EntityType, FindingStatus
from koopa.modules.detection.attack import AttackCatalog, find_technique_ids
from koopa.modules.detection.coverage import (
    CATEGORY_TECHNIQUES,
    Declared,
    Observation,
)
from koopa.modules.detection.indicators import Allowlist, IndicatorSet, wallet_chain
from koopa.modules.detection.models import DetectionCoverage, DetectionRule
from koopa.modules.detection.rules import GeneratedRule
from koopa.modules.detection.settings import DetectionSettings

# Keys of finding evidence / match / risk_factors that may carry ATT&CK technique ids.
TECHNIQUE_KEYS = {
    "attack",
    "attack_techniques",
    "techniques",
    "technique",
    "technique_id",
    "technique_ids",
    "mitre",
    "mitre_attack",
    "ttps",
    "ttp",
    "tags",
}
# Evidence keys whose string values become YARA string indicators / wallets / URLs.
STRING_KEYS = {"kit_strings", "yara_strings", "strings", "kit_indicators"}
WALLET_KEYS = {"wallets", "wallet", "crypto_wallets", "btc", "eth", "usdt"}
URL_KEYS = {"form_actions", "suspicious_form_action", "exfil_urls", "panel_urls"}

ACTIVE_FINDINGS = (FindingStatus.FALSE_POSITIVE.value,)


def _walk(obj: Any, keys: set[str], under: bool = False) -> Iterable[str]:
    """String values found under any of ``keys`` (at any depth)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, keys, under or str(k).lower() in keys)
    elif isinstance(obj, list | tuple):
        for v in obj:
            yield from _walk(v, keys, under)
    elif under and isinstance(obj, str):
        yield obj


def techniques_in(*objs: Any) -> list[str]:
    out: list[str] = []
    for obj in objs:
        for s in _walk(obj, TECHNIQUE_KEYS):
            out += find_technique_ids(s)
    return list(dict.fromkeys(out))


async def load_allowlist(session: AsyncSession, settings: DetectionSettings) -> Allowlist:
    rows = (await session.execute(select(Asset.type, Asset.value, Asset.attributes))).all()
    return Allowlist.from_assets(
        [{"type": t, "value": v, "attributes": a} for t, v, a in rows],
        platform_domains=settings.allowlist_domains,
        drop_private_ips=settings.drop_private_ips,
    )


def _entity_technique(catalog: AttackCatalog, e: Entity) -> str | None:
    attrs = e.attributes or {}
    for key in ("external_id", "mitre_id", "technique_id", "attack_id", "x_mitre_id"):
        if isinstance(attrs.get(key), str) and (tid := catalog.resolve(attrs[key])):
            return tid
    return catalog.resolve(e.value) or next(iter(find_technique_ids(e.value)), None)


def add_entity(
    iset: IndicatorSet, catalog: AttackCatalog, e: Entity, finding_id: uuid.UUID | None
) -> None:
    t = e.type
    if t == EntityType.ATTACK_PATTERN.value:
        if tid := _entity_technique(catalog, e):
            iset.add_technique(tid)
        return
    if t == EntityType.FILE.value:
        iset.add("hash", e.value, finding_id, e.id)
    elif t == EntityType.DOMAIN.value:
        iset.add("domain", e.value, finding_id, e.id)
    elif t == EntityType.URL.value:
        iset.add("url", e.value, finding_id, e.id)
    elif t in (EntityType.IPV4.value, EntityType.IPV6.value):
        iset.add("ip", e.value, finding_id, e.id)
    elif t == EntityType.EMAIL.value:
        iset.add("email", e.value, finding_id, e.id)
    elif t == EntityType.PHONE.value:
        iset.add("phone", e.value, finding_id, e.id)
    elif t == EntityType.USER_ACCOUNT.value:
        # crypto wallets appear as user accounts ("<chain>:<address>" or the bare address)
        address = e.value.split(":", 1)[-1]
        if wallet_chain(address):
            iset.add("wallet", address, finding_id, e.id)


def add_finding_evidence(
    iset: IndicatorSet, catalog: AttackCatalog, f: Finding, infer: bool
) -> None:
    for tid in techniques_in(f.evidence, f.match, f.risk_factors):
        iset.add_technique(tid)
    if infer:
        for tid in CATEGORY_TECHNIQUES.get(f.category, ()):
            iset.add_technique(tid)
    for s in _walk(f.evidence, STRING_KEYS):
        iset.add("string", s, f.id)
    for s in _walk(f.evidence, WALLET_KEYS):
        iset.add("wallet", s, f.id)
    for s in _walk(f.evidence, URL_KEYS):
        if s.lower().startswith(("http://", "https://")):
            iset.add("url", s, f.id)
    iset.raise_severity(f.severity)
    iset.context.append(f.title)


async def findings_for(
    session: AsyncSession,
    finding_ids: list[uuid.UUID] | None = None,
    case_ids: list[uuid.UUID] | None = None,
) -> list[Finding]:
    query = select(Finding)
    conds = []
    if finding_ids:
        conds.append(Finding.id.in_(finding_ids))
    if case_ids:
        conds.append(Finding.case_id.in_(case_ids))
    if not conds:
        return []
    rows = await session.execute(query.where(or_(*conds)).order_by(Finding.id))
    return list(rows.scalars())


async def indicators_from_findings(
    session: AsyncSession,
    iset: IndicatorSet,
    catalog: AttackCatalog,
    findings: list[Finding],
    infer: bool = True,
) -> None:
    """Add every finding's entities, technique tags and evidence strings to ``iset``."""
    if not findings:
        return
    by_id = {f.id: f for f in findings}
    rows = await session.execute(
        select(FindingEntity.finding_id, Entity)
        .join(Entity, Entity.id == FindingEntity.entity_id)
        .where(FindingEntity.finding_id.in_(list(by_id)))
        .order_by(FindingEntity.finding_id, Entity.type, Entity.key)
    )
    for finding_id, entity in rows:
        add_entity(iset, catalog, entity, finding_id)
    for f in findings:
        iset.finding_ids.add(f.id)
        add_finding_evidence(iset, catalog, f, infer)


# ------------------------------------------------------------------ rule storage


@dataclass
class StoreResult:
    row: DetectionRule
    created: bool
    changed: bool


async def store_rules(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    rules: list[GeneratedRule],
    *,
    scope: str,
    origin: str,
) -> list[StoreResult]:
    """Upsert rules by (tenant, format, rule_id).

    An unchanged rule (same fingerprint) is left as it is. A changed rule keeps its original
    ``date`` and gets ``modified`` = today; its version is incremented. The stored ``status``
    (an analyst may have promoted a rule) is kept.
    """
    if not rules:
        return []
    keys = [(r.format.value, r.rule_id) for r in rules]
    existing = {
        (row.format, row.rule_id): row
        for row in (
            await session.execute(
                select(DetectionRule).where(
                    func.concat(DetectionRule.format, ":", DetectionRule.rule_id).in_(
                        [f"{f}:{i}" for f, i in keys]
                    )
                )
            )
        ).scalars()
    }
    out = []
    now = datetime.now(UTC)
    for r in rules:
        row = existing.get((r.format.value, r.rule_id))
        if row is not None and row.fingerprint == r.fingerprint:
            r.rerender(row.created_at.date(), _modified_of(row))
            out.append(StoreResult(row, created=False, changed=False))
            continue
        if row is not None:
            r.rerender(row.created_at.date(), now.date())
        values = {
            "tenant_id": tenant_id,
            "format": r.format.value,
            "rule_id": r.rule_id,
            "kind": r.kind,
            "title": r.title[:300],
            "content": r.content,
            "level": r.level,
            "status": "experimental",
            "scope": scope[:200],
            "origin": origin[:64],
            "techniques": r.techniques,
            "indicator_count": len(r.indicators),
            "finding_ids": r.finding_ids,
            "entity_ids": r.entity_ids,
            "fingerprint": r.fingerprint,
        }
        stmt = insert(DetectionRule).values(**values)
        stmt = stmt.on_conflict_do_update(
            constraint="uq_detection_rules_rule",
            set_={
                k: stmt.excluded[k]
                for k in (
                    "kind",
                    "title",
                    "content",
                    "level",
                    "scope",
                    "origin",
                    "techniques",
                    "indicator_count",
                    "finding_ids",
                    "entity_ids",
                    "fingerprint",
                )
            }
            | {"version": DetectionRule.version + 1, "updated_at": func.now()},
        ).returning(DetectionRule.id)
        rule_pk = (await session.execute(stmt)).scalar_one()
        stored = await session.get(DetectionRule, rule_pk, populate_existing=True)
        assert stored is not None
        out.append(StoreResult(stored, created=row is None, changed=True))
    return out


def _modified_of(row: DetectionRule) -> date | None:
    if row.version > 1 and row.updated_at:
        return row.updated_at.date()
    return None


# ------------------------------------------------------------------ coverage


async def declared_coverage(session: AsyncSession) -> list[Declared]:
    rows = await session.execute(
        select(
            DetectionCoverage.technique_id, DetectionCoverage.source, DetectionCoverage.rule_name
        ).order_by(DetectionCoverage.technique_id, DetectionCoverage.source)
    )
    declared = [Declared(t, s, n) for t, s, n in rows]
    # rules KOOPA generated and the tenant has not disabled count as coverage too
    generated = await session.execute(
        select(DetectionRule.techniques, DetectionRule.title, DetectionRule.format).where(
            DetectionRule.status.in_(("test", "stable"))
        )
    )
    for techniques, title, fmt in generated:
        declared += [Declared(t, f"koopa-{fmt}", title) for t in techniques or []]
    return declared


async def upsert_coverage(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    entries: list[Declared],
    replace_sources: set[str] | None = None,
) -> int:
    if replace_sources:
        await session.execute(
            delete(DetectionCoverage).where(DetectionCoverage.source.in_(sorted(replace_sources)))
        )
    unique = list(dict.fromkeys(entries))
    for i in range(0, len(unique), 1000):
        batch = unique[i : i + 1000]
        stmt = insert(DetectionCoverage).values(
            [
                {
                    "tenant_id": tenant_id,
                    "technique_id": d.technique_id,
                    "source": d.source,
                    "rule_name": d.rule_name,
                }
                for d in batch
            ]
        )
        stmt = stmt.on_conflict_do_update(
            constraint="uq_detection_coverage_entry", set_={"updated_at": func.now()}
        )
        await session.execute(stmt)
    return len(unique)


async def observed_techniques(
    session: AsyncSession,
    catalog: AttackCatalog,
    infer: bool = True,
    max_findings: int = 50_000,
) -> list[Observation]:
    """Techniques seen in the tenant's intelligence (findings and graph)."""
    obs: list[Observation] = []
    tagged_pairs: set[tuple[str, uuid.UUID]] = set()
    findings = (
        await session.execute(
            select(
                Finding.id,
                Finding.category,
                Finding.risk_score,
                Finding.evidence,
                Finding.match,
                Finding.risk_factors,
            )
            .where(Finding.status.not_in(ACTIVE_FINDINGS))
            .order_by(Finding.risk_score.desc())
            .limit(max_findings)
        )
    ).all()
    risk_of: dict[uuid.UUID, int] = {}
    for fid, category, risk, evidence, match, factors in findings:
        risk_of[fid] = risk
        tagged = techniques_in(evidence, match, factors)
        for tid in tagged:
            tagged_pairs.add((tid, fid))
            obs.append(Observation(tid, "finding_tag", risk=risk, finding_id=str(fid)))
        if infer:
            for tid in CATEGORY_TECHNIQUES.get(category, ()):
                if tid not in tagged:
                    obs.append(Observation(tid, "inferred", risk=risk, finding_id=str(fid)))

    # graph: attack-pattern entities, their sightings, relationships and linked findings
    patterns = (
        (await session.execute(select(Entity).where(Entity.type == "attack-pattern")))
        .scalars()
        .all()
    )
    if not patterns:
        return obs
    ids = [p.id for p in patterns]
    rel_counts: dict[uuid.UUID, int] = {}
    for src, dst, count in await session.execute(
        select(Relationship.source_id, Relationship.target_id, Relationship.count).where(
            Relationship.source_id.in_(ids) | Relationship.target_id.in_(ids)
        )
    ):
        for node in (src, dst):
            if node in ids:
                rel_counts[node] = rel_counts.get(node, 0) + count
    linked: dict[uuid.UUID, list[uuid.UUID]] = {}
    for fid, eid in await session.execute(
        select(FindingEntity.finding_id, FindingEntity.entity_id).where(
            FindingEntity.entity_id.in_(ids)
        )
    ):
        linked.setdefault(eid, []).append(fid)
    for p in patterns:
        tid = _entity_technique(catalog, p)
        if tid is None:
            continue
        count = max(1, p.sightings) + rel_counts.get(p.id, 0)
        risks = [risk_of[f] for f in linked.get(p.id, []) if f in risk_of]
        obs.append(
            Observation(
                tid, "graph", count=count, risk=max(risks) if risks else None, entity_id=str(p.id)
            )
        )
        for f in linked.get(p.id, []):
            if f in risk_of and (tid, f) not in tagged_pairs:
                tagged_pairs.add((tid, f))
                obs.append(Observation(tid, "finding_tag", risk=risk_of[f], finding_id=str(f)))
    return obs


def scope_for_iocs(raw: dict[str, list[str]]) -> str:
    canon = json.dumps({k: sorted(v) for k, v in sorted(raw.items()) if v}, sort_keys=True)
    return "iocs:" + hashlib.sha256(canon.encode()).hexdigest()[:24]


def scope_for_ids(prefix: str, ids: Iterable[uuid.UUID]) -> str:
    ids = sorted({str(i) for i in ids})
    if len(ids) == 1:
        return f"{prefix}:{ids[0]}"
    return f"{prefix}s:" + hashlib.sha256(",".join(ids).encode()).hexdigest()[:24]
