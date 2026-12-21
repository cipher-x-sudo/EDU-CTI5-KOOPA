"""Risk engine: one 0–100 score for every finding.

    risk = 100 × sqrt(likelihood × impact) × sqrt(confidence)

* likelihood: how likely the finding leads to harm, from the event category and the
  risk signals collectors attach (live site, harvesting credentials, actively exploited
  CVE, fresh leak, being sold, ...).
* impact: criticality of the affected asset (1–5).
* confidence: how sure we are that the finding is real and concerns the tenant
  (match score × collector confidence). The square roots keep one weak factor from
  hiding an otherwise serious finding while still ranking it below a certain one.

Every factor is returned so the UI and the AI analyst can explain the score.
"""

import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from koopa.core.models.enums import Severity

# Baseline likelihood per category, before signals.
CATEGORY_BASE: dict[str, float] = {
    "lookalike-domain": 0.35,
    "phishing-site": 0.75,
    "phishing-email": 0.70,
    "news-mention": 0.35,
    "dork-hit": 0.20,  # mentions to review (articles, posts), not confirmed abuse
    "fake-scheme": 0.60,
    "fake-app": 0.65,
    "social-impersonation": 0.45,
    "leaked-credential": 0.60,
    "infostealer-infection": 0.80,
    "session-cookie-exposure": 0.85,
    "breach-exposure": 0.50,
    "secret-leak": 0.70,
    "vip-exposure": 0.75,
    "exposed-service": 0.40,
    "new-subdomain": 0.25,
    "vulnerable-service": 0.55,
    "vulnerability": 0.45,
    "misconfiguration": 0.35,
    "email-security": 0.30,
    "certificate-issue": 0.35,
    "subdomain-takeover-candidate": 0.50,
    "dark-web-mention": 0.40,
    "darkweb-chatter": 0.35,
    "data-leak": 0.75,
    "data-leak-mention": 0.70,
    "ransomware-victim": 0.85,
    "vendor-breach": 0.75,
    "scam-number": 0.55,
    "scam-campaign": 0.65,
    "malicious-model": 0.60,
    "malicious-package": 0.65,
}
DEFAULT_BASE = 0.40

# Additive signal weights (positive raise likelihood, negative lower it).
SIGNALS: dict[str, float] = {
    "live": 0.15,  # resolves / serves content
    "has_login_form": 0.15,
    "credential_harvesting": 0.25,
    "brand_visual_match": 0.15,  # logo / screenshot similar to the tenant's
    "mx_configured": 0.08,  # can send/receive phishing mail
    "valid_tls": 0.05,
    "active_exploitation": 0.30,  # e.g. in CISA KEV
    "session_cookies": 0.20,
    "live_session_cookie": 0.25,  # unexpired cookie for a tenant domain
    "recent_infection": 0.15,  # infection < 30 days
    "corporate_sso_url": 0.12,  # SSO / VPN / admin login URL
    "password_reused": 0.15,  # same salted hash across records
    "vip": 0.20,  # person asset marked VIP / criticality 5
    "old_breach": -0.10,  # aged breach without fresh infection
    "plaintext_password": 0.10,
    "for_sale": 0.20,
    "reported_by_victims": 0.20,
    "domain_match": 0.15,  # darkweb victim domain equals a tenant/vendor domain
    "vendor_critical": 0.12,  # vendor asset criticality ≥ 5
    "identity_correlated": 0.15,  # same domain has Identity exposures
    "recent_listing": 0.10,  # leak-site claim within ~14 days
    # Attack surface
    "in_kev": 0.25,
    "epss_high": 0.12,
    "admin_panel": 0.15,
    "expired_cert": 0.10,
    "dmarc_none": 0.08,
    "dangling_cname": 0.18,
    # AI threats (malicious models / packages)
    "code_execution": 0.25,  # runs code on load / install
    "exfiltration": 0.15,  # sends secrets or data out
    "typosquat": 0.10,  # name imitates a popular or watched package / organisation
    "install_hook": 0.05,
    "obfuscated": 0.05,
    "prompt_injection": 0.10,
    # Reputation from triage.auto (VirusTotal, Safe Browsing, URLhaus, PhaaS, domain age...)
    "reputation_malicious": 0.30,
    "reputation_suspicious": 0.10,
    # What triage.inspect saw on the live page (Obscura sandbox + LLM)
    "page_phishing": 0.35,
    "page_suspicious": 0.10,
    "parked": -0.25,
    "taken_down": -0.50,
}


@dataclass
class RiskResult:
    score: int
    severity: Severity
    likelihood: float
    impact: float
    confidence: float
    factors: dict[str, Any] = field(default_factory=dict)


def severity_for(score: int) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 60:
        return Severity.HIGH
    if score >= 40:
        return Severity.MEDIUM
    if score >= 20:
        return Severity.LOW
    return Severity.INFO


def _freshness_bonus(signals: dict[str, Any], now: datetime) -> float:
    """Newer is riskier: +0.10 within 7 days, fading to 0 at 90 days."""
    raw = signals.get("created_at") or signals.get("leaked_at")
    if not raw:
        return 0.0
    try:
        ts = raw if isinstance(raw, datetime) else datetime.fromisoformat(str(raw))
    except ValueError:
        return 0.0
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    age_days = max((now - ts).total_seconds() / 86400, 0)
    if age_days <= 7:
        return 0.10
    return max(0.0, 0.10 * (1 - (age_days - 7) / 83))


def score(
    category: str,
    signals: dict[str, Any],
    criticality: int,
    match_score: float,
    event_confidence: float,
    now: datetime | None = None,
) -> RiskResult:
    now = now or datetime.now(UTC)
    base = CATEGORY_BASE.get(category, DEFAULT_BASE)
    applied = {k: w for k, w in SIGNALS.items() if signals.get(k)}
    epss = float(signals.get("epss") or 0)  # exploit prediction 0..1
    fresh = _freshness_bonus(signals, now)
    likelihood = min(1.0, max(0.0, base + sum(applied.values()) + 0.3 * epss + fresh))

    impact = {1: 0.2, 2: 0.4, 3: 0.6, 4: 0.8, 5: 1.0}.get(max(1, min(5, criticality)), 0.6)
    confidence = max(0.0, min(1.0, match_score * event_confidence))

    value = round(100 * math.sqrt(likelihood * impact) * math.sqrt(confidence))
    value = max(0, min(100, value))
    return RiskResult(
        score=value,
        severity=severity_for(value),
        likelihood=round(likelihood, 3),
        impact=impact,
        confidence=round(confidence, 3),
        factors={
            "category_base": base,
            "signals": applied,
            "epss": epss or None,
            "freshness": round(fresh, 3) or None,
            "criticality": criticality,
            "match_score": round(match_score, 3),
            "event_confidence": event_confidence,
        },
    )
