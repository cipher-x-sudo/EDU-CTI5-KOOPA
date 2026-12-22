"""triage.auto: runs URL triage on new domain/URL findings without anyone pasting them.

Each run takes the open findings whose primary entity is a domain or URL and that were
never triaged (or not in ``recheck_days``), highest risk first, at most ``max_findings``.
The verdict (reputation signals only) lands in ``finding.evidence["triage"]``; a
malicious/suspicious verdict adds a
reputation signal and the finding is rescored (never lowered). It emits no new findings.
"""

from __future__ import annotations

import base64
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm.attributes import flag_modified

from koopa import usage
from koopa.bus import publish_finding_change
from koopa.collectors import CollectorContext, register
from koopa.core.graph.graph import PUBLIC_PLATFORMS
from koopa.core.models import Entity, Finding
from koopa.core.models.enums import EntityType, FindingStatus, Module
from koopa.core.pipeline.events import RawEvent
from koopa.core.risk import engine as risk
from koopa.db import tenant_session
from koopa.modules.analyst.llm import build_provider
from koopa.modules.analyst.settings import get_analyst_settings
from koopa.modules.triage import sandbox
from koopa.modules.triage.settings import get_triage_settings
from koopa.modules.triage.url import triage_url
from koopa.usage import MeteredProvider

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
        "intelowl_malicious",
        "intelowl_suspicious",
        "cortex_malicious",
        "cortex_suspicious",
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


async def _candidates(
    tenant_id: Any, key: str, limit: int, recheck: datetime
) -> list[tuple[Any, str, dict[str, Any]]]:
    """Open domain/URL findings, riskiest first, whose ``evidence[key]`` is missing or stale."""
    async with tenant_session(tenant_id) as s:
        rows = (
            await s.execute(
                select(Finding.id, Entity.value, Finding.evidence)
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
    for fid, value, evidence in rows:
        checked = ((evidence or {}).get(key) or {}).get("checked_at")
        if checked and datetime.fromisoformat(checked) > recheck:
            continue
        if _public_platform(value):
            continue  # youtube.com/facebook.com etc. are not the threat
        todo.append((fid, value, evidence or {}))
        if len(todo) >= limit:
            break
    return todo


def rescore(finding: Finding, signal: str | None) -> bool:
    """Add ``signal`` and rescore from stored factors. True if the score rose."""
    rf = dict(finding.risk_factors or {})
    if not signal or "criticality" not in rf or "ai_risk" in rf:
        return False  # the AI verdict (triage.inspect) is final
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
        todo = await _candidates(ctx.tenant_id, "triage", limit, recheck)
        brand, official = _brand_terms(ctx.assets), _official_domains(ctx.assets)
        escalated = []
        for fid, value, _ in todo:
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
                if rescore(f, VERDICT_SIGNAL.get(verdict)):
                    escalated.append(fid)
                    self.stats["raised"] += 1
                await s.commit()
        for fid in escalated:
            await publish_finding_change(ctx.tenant_id, fid, "escalated")
        return
        yield  # async generator with no new events


# The AI's risk for the live page becomes the finding's score (and so its severity).
AI_SCORE = {"critical": 90, "high": 70, "medium": 50, "low": 25, "none": 5}
MIN_AI_CONFIDENCE = 0.5


def apply_ai_verdict(finding: Finding, ai: dict[str, Any]) -> bool:
    """Set score/severity from the AI verdict; risk ``none`` closes it as a false positive.

    Works both ways (up and down). True if the score went up.
    """
    if ai.get("risk") not in AI_SCORE or float(ai.get("confidence") or 0) < MIN_AI_CONFIDENCE:
        return False
    old = finding.risk_score
    rf = dict(finding.risk_factors or {})
    score = AI_SCORE[ai["risk"]]
    finding.risk_score = score
    finding.severity = risk.severity_for(score).value
    finding.risk_factors = {
        **rf,
        "ai_risk": ai["risk"],
        "ai_kind": ai.get("kind"),
        "pre_ai_score": rf.get("pre_ai_score", old),
    }
    if ai["risk"] == "none" and finding.status in (
        FindingStatus.NEW.value,
        FindingStatus.TRIAGED.value,
    ):
        finding.status = FindingStatus.FALSE_POSITIVE.value
    return score > old


def _default_sandbox():
    settings = get_triage_settings()
    token = settings.key("obscura_token")
    if not (settings.obscura_url.strip() and token):
        return None
    return sandbox.ObscuraClient(settings.obscura_url, token)


def _default_provider():
    return build_provider(get_analyst_settings())


@register
class SandboxInspectCollector:
    """triage.inspect: open each suspect domain/URL in the Obscura sandbox, screenshot it,
    and have the LLM say what the page is (phishing login, scam, parked, ...) and how risky.

    Result lands in ``finding.evidence["inspection"]``. The AI's risk sets the finding's
    score and severity (up or down, see ``AI_SCORE``); risk ``none`` marks it a false
    positive; re-sightings keep the AI score. Bot-protection challenge pages are stored
    as ``blocked``, not classified.
    """

    name = "triage.inspect"
    module = Module.CORE
    schedule = "15 */2 * * *"

    def __init__(self, client=None, provider=None) -> None:
        self.client = client
        self.provider = provider
        self.stats: dict[str, int] = {
            "checked": 0,
            "blocked": 0,
            "failed": 0,
            "raised": 0,
            "limited": 0,
        }

    async def _capture(self, value: str) -> sandbox.PageCapture:
        urls = [value] if "://" in value else [f"https://{value}", f"http://{value}"]
        for i, url in enumerate(urls):
            try:
                return await self.client.capture(url)
            except sandbox.SandboxError:
                if i == len(urls) - 1:
                    raise
        raise AssertionError("unreachable")

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        cfg = ctx.config or {}
        self.client = self.client or _default_sandbox()
        if self.client is None:
            raise RuntimeError("Obscura sandbox not configured (KOOPA_OBSCURA_URL/TOKEN)")
        provider = self.provider if self.provider is not None else _default_provider()
        if provider is not None:
            provider = MeteredProvider(provider, ctx.tenant_id)
        limit = int(cfg.get("max_findings", 8))
        recheck = datetime.now(UTC) - timedelta(days=float(cfg.get("recheck_days", 7)))
        todo = await _candidates(ctx.tenant_id, "inspection", limit, recheck)
        brand, official = _brand_terms(ctx.assets), _official_domains(ctx.assets)
        escalated = []
        for i, (fid, value, evidence) in enumerate(todo):
            if not await usage.take(ctx.tenant_id, "sandbox_pages_per_day"):
                self.stats["limited"] = len(todo) - i  # daily budget used up; next run
                break
            record: dict[str, Any] = {"checked_at": datetime.now(UTC).isoformat()}
            try:
                cap = await self._capture(value)
            except Exception as exc:  # noqa: BLE001 - one bad site must not stop the run
                self.stats["failed"] += 1
                record |= {"status": "unreachable", "error": str(exc)[:300]}
                cap = None
            if cap is not None:
                record |= {
                    "status": "ok",
                    "url": cap.url,
                    "final_url": cap.final_url,
                    "title": cap.title,
                    "data_requested": sandbox.data_requested(cap.inputs),
                    "exfil_hosts": sandbox.exfil_hosts(cap.request_hosts),
                    "request_hosts": cap.request_hosts[:30],
                }
                if cap.screenshot:
                    record["screenshot"] = (
                        f"data:{cap.screenshot_type};base64,"
                        + base64.b64encode(cap.screenshot).decode()
                    )
                if sandbox.is_challenge(cap):
                    record["status"] = "blocked"  # Cloudflare/captcha page, not the site
                    self.stats["blocked"] += 1
                elif provider is not None:
                    try:
                        record["ai"] = await sandbox.classify(
                            cap,
                            provider,
                            brand_terms=brand,
                            official=official,
                            reputation=evidence.get("triage"),
                        )
                    except Exception as exc:  # noqa: BLE001
                        log.warning("classification failed for %s", value, exc_info=True)
                        record["ai_error"] = str(exc)[:300]
                self.stats["checked"] += 1
            async with tenant_session(ctx.tenant_id) as s:
                f = await s.get(Finding, fid)
                if f is None:
                    continue
                f.evidence = {**(f.evidence or {}), "inspection": record}
                flag_modified(f, "evidence")
                if record.get("ai") and apply_ai_verdict(f, record["ai"]):
                    escalated.append(fid)
                    self.stats["raised"] += 1
                await s.commit()
        for fid in escalated:
            await publish_finding_change(ctx.tenant_id, fid, "escalated")
        return
        yield  # async generator with no new events
