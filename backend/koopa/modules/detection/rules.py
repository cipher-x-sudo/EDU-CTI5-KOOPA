"""Rule generation front end: one call turns an ``IndicatorSet`` into rules of several formats.

Every generator is pure and deterministic: the same indicators, scope and options give the
same rule ids and the same content (the date is an explicit input).

Rule ids are UUIDv5 values derived from ``(format, scope, rule kind, chunk number)``, so
regenerating the rules of a finding, a case or a named IOC list updates the same rules
instead of creating new ones.
"""

import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any

from koopa.modules.detection.attack import AttackCatalog
from koopa.modules.detection.indicators import IndicatorSet

NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/cipher-x-sudo/koopa/detection")


class RuleFormat(StrEnum):
    SIGMA = "sigma"
    YARA = "yara"
    KQL = "kql"
    SPL = "spl"


FILE_EXTENSIONS = {
    RuleFormat.SIGMA: "yml",
    RuleFormat.YARA: "yar",
    RuleFormat.KQL: "kql",
    RuleFormat.SPL: "spl",
}

# KOOPA severity → Sigma level
SIGMA_LEVEL = {
    "info": "informational",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def rule_uuid(fmt: str, scope: str, kind: str, chunk: int) -> str:
    return str(uuid.uuid5(NAMESPACE, f"{fmt}|{scope}|{kind}|{chunk}"))


def today() -> date:
    return datetime.now(UTC).date()


@dataclass
class RuleContext:
    """What a set of rules is about. ``scope`` decides the rule ids."""

    scope: str
    label: str  # short human label, e.g. "Phishing site: meezan-kyc.top"
    catalog: AttackCatalog
    severity: str = "medium"
    techniques: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    description: str = ""
    author: str = "KOOPA"
    date: date = field(default_factory=today)
    chunk_size: int = 100
    status: str = "experimental"


@dataclass
class GeneratedRule:
    format: RuleFormat
    rule_id: str
    kind: str  # e.g. dns-domain, proxy-url, hash-sha256
    title: str
    level: str  # KOOPA severity
    techniques: list[str]
    indicators: list[str]  # "type:value"
    finding_ids: list[uuid.UUID]
    entity_ids: list[uuid.UUID]
    render: Callable[[date, date | None], str] = field(repr=False)
    created: date = field(default_factory=today)
    content: str = ""
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.content:
            self.content = self.render(self.created, None)
        if not self.fingerprint:
            # identity of the rule's meaning: everything except dates
            raw = json.dumps(
                [self.format, self.rule_id, self.title, self.level, self.techniques,
                 self.indicators, self.render(date(2000, 1, 1), None)],
                sort_keys=True,
            )  # fmt: skip
            self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()

    def rerender(self, created: date, modified: date | None) -> None:
        self.created = created
        self.content = self.render(created, modified)

    @property
    def filename(self) -> str:
        return f"{self.rule_id}.{FILE_EXTENSIONS[self.format]}"

    def summary(self) -> dict[str, Any]:
        return {
            "format": self.format.value,
            "rule_id": self.rule_id,
            "kind": self.kind,
            "title": self.title,
            "level": self.level,
            "techniques": self.techniques,
            "indicator_count": len(self.indicators),
            "finding_ids": [str(f) for f in self.finding_ids],
        }


def related_ids(indicators: list, attr: str) -> list[uuid.UUID]:
    out: set[uuid.UUID] = set()
    for i in indicators:
        out |= getattr(i, attr)
    return sorted(out, key=str)


def generate(
    iset: IndicatorSet, ctx: RuleContext, formats: list[str] | tuple[str, ...]
) -> list[GeneratedRule]:
    """Rules of every requested format for the indicators in ``iset``."""
    from koopa.modules.detection import queries, sigma, yara_rules

    out: list[GeneratedRule] = []
    for f in dict.fromkeys(RuleFormat(x) for x in formats):
        if f == RuleFormat.SIGMA:
            out += sigma.generate(iset, ctx)
        elif f == RuleFormat.YARA:
            out += yara_rules.generate(iset, ctx)
        elif f == RuleFormat.KQL:
            out += queries.generate_kql(iset, ctx)
        elif f == RuleFormat.SPL:
            out += queries.generate_spl(iset, ctx)
    return out
