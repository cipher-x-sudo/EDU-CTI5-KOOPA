"""The single text-intelligence path used by the API and every fraud collector.

text -> extract (indicators, redaction) -> classify (scam type) -> brand (asset match)
     -> RawEvents (scam-number per phone, scam-campaign per message with links)
"""

import math
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent, RelationIn
from koopa.core.pipeline.matcher import AssetMatcher, Match
from koopa.core.pipeline.normalize import InvalidObservable, normalize
from koopa.modules.fraud.classify import Classification, classify
from koopa.modules.fraud.extract import Extraction, Indicator, extract

MAX_RELATED = 60  # related observables per event
BRAND_MIN_SCORE = 0.6


@dataclass
class Analysis:
    extraction: Extraction
    classification: Classification
    brand: Match | None

    @property
    def redacted_text(self) -> str:
        return self.extraction.redacted_text

    def as_dict(self) -> dict[str, Any]:
        return {
            "classification": self.classification.as_dict(),
            "entities": self.extraction.as_dict(),
            "brand": self.brand.as_dict() if self.brand else None,
            "redacted_text": self.redacted_text,
        }


def detect_brand(text: str, ex: Extraction, matcher: AssetMatcher | None) -> Match | None:
    """Which tenant asset the message impersonates (brand name, official number or domain)."""
    if matcher is None:
        return None
    candidates: list[tuple[Match, str]] = []

    def consider(m: Match | None, via: str) -> None:
        if m is not None:
            candidates.append((m, via))

    for p in ex.phones:
        consider(matcher.match(EntityType.PHONE, p.value, p.attributes), f"phone:{p.value}")
    for u in ex.urls:
        consider(matcher.match(EntityType.URL, u.value, u.attributes), f"url:{u.value}")
    for e in ex.emails:
        consider(matcher.match(EntityType.EMAIL, e.value, e.attributes), f"email:{e.value}")
    for t in ex.telegram:
        consider(
            matcher.match(EntityType.SOCIAL_PROFILE, t.value, t.attributes), f"telegram:{t.value}"
        )
    consider(matcher.match_text(text), "text")
    if not candidates:
        return None
    best, via = max(candidates, key=lambda c: c[0].score)
    best.detail.setdefault("via", via)
    return best


def analyze(
    text: str,
    matcher: AssetMatcher | None = None,
    numbers: list[str] | None = None,
) -> Analysis:
    ex = extract(text, extra_numbers=numbers)
    if matcher is not None:
        for p in ex.phones:
            m = matcher.match(EntityType.PHONE, p.value, p.attributes)
            if m is not None and m.kind == "official-number":
                p.attributes["official_number"] = True
    counts = {
        "phones": len(ex.phones),
        "urls": len(ex.urls) + sum(1 for t in ex.telegram if t.attributes.get("invite")),
        "accounts": len(ex.ibans) + len(ex.wallets) + len(ex.accounts),
        "amounts": len(ex.amounts),
        "whatsapp": sum(1 for p in ex.phones if p.attributes.get("whatsapp")),
    }
    cls = classify(ex.redacted_text, counts)
    brand = detect_brand(ex.redacted_text, ex, matcher)
    if brand is not None and brand.score < BRAND_MIN_SCORE:
        brand = None
    return Analysis(ex, cls, brand)


# ---------------------------------------------------------------- events


def _observable(ind: Indicator) -> ObservableIn | None:
    """Indicator -> pipeline observable (None if the core would reject the value)."""
    attrs = {k: v for k, v in ind.attributes.items() if v is not None}
    if ind.kind == "phone":
        type_ = EntityType.PHONE
    elif ind.kind == "url":
        type_ = EntityType.URL
        attrs = {k: v for k, v in attrs.items() if k not in ("host", "host_is_ip", "scheme")}
    elif ind.kind == "email":
        type_ = EntityType.EMAIL
        attrs = {}
    elif ind.kind in ("iban", "wallet", "bank-account"):
        type_ = EntityType.USER_ACCOUNT
    elif ind.kind == "telegram":
        type_ = EntityType.URL if attrs.get("invite") else EntityType.SOCIAL_PROFILE
    else:
        return None
    try:
        normalize(type_, ind.value)
    except InvalidObservable:
        return None
    return ObservableIn(type=type_, value=ind.value, attributes=attrs)


_REL = {
    "url": ("x-koopa-promotes", 0.6),
    "telegram": ("x-koopa-same-campaign", 0.6),
    "email": ("x-koopa-same-campaign", 0.6),
    "phone": ("x-koopa-same-campaign", 0.6),
    "iban": ("x-koopa-pays-to", 0.7),
    "wallet": ("x-koopa-pays-to", 0.7),
    "bank-account": ("x-koopa-pays-to", 0.7),
}


def is_mentioned_official(ind: Indicator) -> bool:
    """An official helpline quoted in a message (not the caller): never a scam number."""
    return bool(ind.attributes.get("official_number") and not ind.attributes.get("caller_id"))


def suspect_numbers(ex: Extraction) -> list[str]:
    return [p.value for p in ex.phones if not is_mentioned_official(p)]


def _indicators(ex: Extraction) -> list[Indicator]:
    phones = [p for p in ex.phones if not is_mentioned_official(p)]
    return [*phones, *ex.urls, *ex.telegram, *ex.ibans, *ex.wallets, *ex.accounts, *ex.emails]


def confidence(score: float, report_count: int | None, brand: Match | None) -> float:
    """Event confidence: classifier certainty, raised by independent victim reports."""
    c = 0.4 + 0.3 * score
    if report_count and report_count > 1:
        c += 0.1 * math.log2(report_count)
    if brand is not None:
        c *= 0.6 + 0.4 * brand.score
    return round(min(0.95, max(0.1, c)), 3)


def primary_campaign_indicator(ex: Extraction) -> Indicator | None:
    for group in (ex.urls, ex.telegram, ex.ibans, ex.wallets, ex.accounts):
        if group:
            return group[0]
    return None


def build_events(
    analysis: Analysis,
    *,
    source: str,
    channel: str,
    reported: bool,
    report_counts: dict[tuple[str, str], int] | None = None,
    report_id: str | None = None,
    require_match: bool = False,
    observed_at: datetime | None = None,
) -> list[RawEvent]:
    """RawEvents for one analysed message.

    * one ``scam-number`` event per phone number (primary observable: the number);
    * one ``scam-campaign`` event when the message carries a link, handle or payment
      account (primary: the first URL, else handle, else account).

    ``report_counts`` maps ``(kind, value)`` of a primary indicator to the number of
    reports naming it so far; repeated reports raise the event confidence and are
    recorded as the ``report_count`` signal and evidence.
    """
    ex, cls, brand = analysis.extraction, analysis.classification, analysis.brand
    report_counts = report_counts or {}
    pairs = [(ind, obs) for ind in _indicators(ex) if (obs := _observable(ind)) is not None]
    label = cls.label or ("reported-scam" if reported else None)
    base_evidence: dict[str, Any] = {
        "scam_label": cls.label,
        "scam_score": cls.score,
        "language": cls.language,
        "channel": channel,
        "cues": [c["id"] for c in cls.cues],
        "sample": ex.redacted_text[:500],
    }
    if report_id:
        base_evidence["last_report_id"] = report_id
    if brand is not None:
        base_evidence["impersonated_asset"] = brand.as_dict()
    if quoted := [p.value for p in ex.phones if is_mentioned_official(p)]:
        base_evidence["official_numbers_quoted"] = quoted
    if ex.amounts:
        base_evidence["amounts_pkr"] = [a.value for a in ex.amounts]

    def make(primary_idx: int, category: str, title: str) -> RawEvent:
        primary_ind, primary_obs = pairs[primary_idx]
        others = [p for i, p in enumerate(pairs) if i != primary_idx][:MAX_RELATED]
        observables = [primary_obs, *(o for _, o in others)]
        relations = []
        for j, (ind, _) in enumerate(others, start=1):
            rel, weight = _REL.get(ind.kind, ("related-to", 0.5))
            if (
                ind.kind == "wallet"
                and primary_ind.kind == "phone"
                and ind.attributes.get("msisdn") == primary_ind.value
            ):
                relations.append(
                    RelationIn(source=j, target=0, type="x-koopa-wallet-of", weight=0.95)
                )
                continue
            relations.append(RelationIn(source=0, target=j, type=rel, weight=weight))
        count = report_counts.get((primary_ind.kind, primary_ind.value))
        signals: dict[str, Any] = {
            "reported_by_victims": reported,
            "scam_label": cls.label,
            "scam_score": cls.score,
        }
        evidence = dict(base_evidence)
        if count:
            signals["report_count"] = count
            evidence["report_count"] = count
        if primary_ind.attributes.get("whatsapp"):
            signals["whatsapp"] = True
        if primary_ind.kind == "phone":
            evidence["phone_kind"] = primary_ind.attributes.get("phone_kind")
        return RawEvent(
            source=source,
            module=Module.FRAUD,
            category=category,
            observables=observables,
            relations=relations,
            title=title[:500],
            description=ex.redacted_text[:2000],
            evidence=evidence,
            signals=signals,
            confidence=confidence(cls.score, count, brand),
            asset_id=brand.asset.id if brand is not None else None,
            require_match=require_match,
            **({"observed_at": observed_at} if observed_at else {}),
        )

    events: list[RawEvent] = []
    suffix = f" ({label})" if label else ""
    target = f" impersonating {brand.asset.value}" if brand is not None else ""
    for i, (ind, _) in enumerate(pairs):
        if ind.kind != "phone":
            continue
        ev = make(i, "scam-number", f"Scam number {ind.value}{target}{suffix}")
        if ind.attributes.get("official_number"):
            # the victim saw the official helpline as caller ID: number spoofing
            ev.title = f"Spoofed official number {ind.value}{target}{suffix}"[:500]
            ev.signals["spoofed_official_number"] = True
            ev.evidence["spoofed_official_number"] = True
        events.append(ev)
    campaign = primary_campaign_indicator(ex)
    if campaign is not None:
        idx = next((i for i, (ind, _) in enumerate(pairs) if ind is campaign), None)
        if idx is not None:
            events.append(
                make(idx, "scam-campaign", f"Scam campaign {campaign.value}{target}{suffix}")
            )
    return events
