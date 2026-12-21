"""triage.auto: runs URL triage on new domain/URL findings without anyone pasting them.

Each run takes the open findings whose primary entity is a domain or URL and that were
never triaged (or not in ``recheck_days``), highest risk first, at most ``max_findings``.
The verdict (reputation signals only) lands in ``finding.evidence["triage"]``; a
malicious/suspicious verdict adds a
reputation signal and the finding is rescored (never lowered). It emits no new findings.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm.attributes import flag_modified

from koopa.bus import publish_finding_change
from koopa.collectors import CollectorContext, register
from koopa.core.graph.graph import PUBLIC_PLATFORMS
from koopa.core.models import Entity, Finding
from koopa.core.models.enums import EntityType, FindingStatus, Module
from koopa.core.pipeline.events import RawEvent
from koopa.core.risk import engine as risk
from koopa.db import tenant_session
from koopa.modules.triage.url import triage_url

log = logging.getLogger("koopa.triage.auto")

# Categories where the domain/URL is the suspect itself (news and social URLs are not).
CATEGORIES = (
    "lookalike-domain",
    "phishing-url",
    "phishing-site",
    "parked-domain",
    "fake-scheme",
    "dork-hit",
)
OPEN = (FindingStatus.NEW.value, FindingStatus.TRIAGED.value, FindingStatus.IN_PROGRESS.value)
VERDICT_SIGNAL = {"malicious": "reputation_malicious", "suspicious": "reputation_suspicious"}
# Signals that say the site itself is bad. Left out: typosquat (why the finding exists),
# infostealer/LeakIX hits (victims' saved logins for the site; true for every big site).
REPUTATION_SIGNALS = frozenset(
    {
        "virustotal_malicious",
        "virustotal_suspicious",
        "safe_browsing_match",
        "urlhaus_listed",
        "threatfox_match",
        "urlscan_malicious",
        "phaas_tracker_listed",
        "abuseipdb_high",
        "abuseipdb_medium",
        "feodo_listed",
        "new_domain",
        "recent_domain",
        "fast_flux_dns",
        "idn_homograph",
    }
)


def reputation_verdict(factors: list[dict[str, Any]]) -> tuple[str, int]:
    score = min(100, sum(int(f["weight"]) for f in factors if f["signal"] in REPUTATION_SIGNALS))
    return ("malicious" if score >= 60 else "suspicious" if score >= 25 else "clean"), score


def _host(value: str) -> str:
    return (urlsplit(value if "://" in value else f"http://{value}").hostname or "").lower()


def _public_platform(value: str) -> bool:
    host = _host(value)
    return any(host == p or host.endswith("." + p) for p in PUBLIC_PLATFORMS)


def _brand_terms(assets: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for a in assets:
        if a.get("type") == "brand":
            out.append(str(a.get("value") or ""))
            out += [str(x) for x in (a.get("attributes") or {}).get("aliases") or []]
    return [t for t in out if t]


def _official_domains(assets: list[dict[str, Any]]) -> list[str]:
    return [str(a["value"]) for a in assets if a.get("type") == "domain" and a.get("value")]


def rescore(finding: Finding, verdict: str) -> bool:
    """Add the reputation signal and rescore from stored factors. True if the score rose."""
    signal = VERDICT_SIGNAL.get(verdict)
    rf = dict(finding.risk_factors or {})
    if not signal or "criticality" not in rf:
        return False
    signals = {k: True for k in (rf.get("signals") or {})} | {signal: True}
    new = risk.score(
        finding.category,
        signals,
        int(rf["criticality"]),
        float(rf.get("match_score") or 1.0),
        float(rf.get("event_confidence") or finding.confidence or 1.0),
    )
    if new.score <= finding.risk_score:
        return False
    finding.risk_score = new.score
    finding.severity = new.severity.value
    finding.risk_factors = {**rf, **new.factors}
    return True


@register
class AutoTriageCollector:
    name = "triage.auto"
    module = Module.CORE
    schedule = "*/30 * * * *"

    def __init__(self, triage=triage_url) -> None:
        self.triage = triage
        self.stats: dict[str, int] = {"checked": 0, "malicious": 0, "suspicious": 0, "raised": 0}

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        cfg = ctx.config or {}
        limit = int(cfg.get("max_findings", 15))
        recheck = datetime.now(UTC) - timedelta(days=float(cfg.get("recheck_days", 7)))
        async with tenant_session(ctx.tenant_id) as s:
            rows = (
                await s.execute(
                    select(Finding.id, Entity.type, Entity.value, Finding.evidence)
                    .join(Entity, Finding.primary_entity_id == Entity.id)
                    .where(
                        Finding.category.in_(CATEGORIES),
                        Finding.status.in_(OPEN),
                        Entity.type.in_([EntityType.DOMAIN.value, EntityType.URL.value]),
                    )
                    .order_by(Finding.risk_score.desc(), Finding.last_seen.desc())
                )
            ).all()
        todo = []
        for fid, _etype, value, evidence in rows:
            checked = ((evidence or {}).get("triage") or {}).get("checked_at")
            if checked and datetime.fromisoformat(checked) > recheck:
                continue
            if _public_platform(value):
                continue  # youtube.com/facebook.com etc. are not the threat
            todo.append((fid, value))
            if len(todo) >= limit:
                break

        brand, official = _brand_terms(ctx.assets), _official_domains(ctx.assets)
        escalated = []
        for fid, value in todo:
            # Network calls outside any DB transaction.
            try:
                result = await self.triage(value, brand_terms=brand, official_domains=official)
            except Exception:
                log.warning("auto-triage failed for %s", value, exc_info=True)
                continue
            factors = result.get("factors") or []
            verdict, rep_score = reputation_verdict(factors)
            self.stats["checked"] += 1
            if verdict in VERDICT_SIGNAL:
                self.stats[verdict] += 1
            async with tenant_session(ctx.tenant_id) as s:
                f = await s.get(Finding, fid)
                if f is None:
                    continue
                f.evidence = {
                    **(f.evidence or {}),
                    "triage": {
                        "checked_at": datetime.now(UTC).isoformat(),
                        "verdict": verdict,
                        "score": rep_score,
                        "factors": [
                            {"signal": x["signal"], "weight": x["weight"]} for x in factors
                        ],
                        "sources_ok": result.get("sources_ok") or [],
                    },
                }
                flag_modified(f, "evidence")
                if rescore(f, verdict):
                    escalated.append(fid)
                    self.stats["raised"] += 1
                await s.commit()
        for fid in escalated:
            await publish_finding_change(ctx.tenant_id, fid, "escalated")
        return
        yield  # async generator with no new events
