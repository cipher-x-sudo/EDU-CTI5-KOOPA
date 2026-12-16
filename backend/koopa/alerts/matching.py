"""Which alert rules match a finding change."""

from __future__ import annotations

from dataclasses import dataclass

from koopa.alerts.models import AlertRule
from koopa.core.models.enums import Severity

_SEVERITY_RANK = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


@dataclass(frozen=True)
class FindingSnapshot:
    id: object
    severity: str
    module: str
    category: str
    risk_score: int
    title: str
    status: str


def severity_at_least(finding_severity: str, minimum: str) -> bool:
    return _SEVERITY_RANK.get(finding_severity, -1) >= _SEVERITY_RANK.get(minimum, 99)


def rule_matches(rule: AlertRule, finding: FindingSnapshot, kind: str) -> bool:
    if not rule.enabled:
        return False
    kinds = list(rule.change_kinds or [])
    if kinds and kind not in kinds:
        return False
    if not severity_at_least(finding.severity, rule.min_severity or "high"):
        return False
    modules = list(rule.modules or [])
    if modules and finding.module not in modules:
        return False
    categories = list(rule.categories or [])
    return not (categories and finding.category not in categories)
