"""Plain IOC list / CSV for simple firewalls."""

from __future__ import annotations

import csv
import io
from typing import Any

from koopa.core.models.enums import EntityType
from koopa.sharing.query import FindingBundle

IOC_TYPES = {
    EntityType.DOMAIN.value: "domain",
    EntityType.URL.value: "url",
    EntityType.IPV4.value: "ipv4",
    EntityType.IPV6.value: "ipv6",
    EntityType.EMAIL.value: "email",
    EntityType.FILE.value: "hash",
}


def extract_iocs(bundles: list[FindingBundle]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for b in bundles:
        if b.tlp == "red":
            continue
        for ent in b.entities or ([b.primary] if b.primary else []):
            if ent is None:
                continue
            kind = IOC_TYPES.get(ent.type)
            if not kind:
                continue
            key = (kind, ent.value.lower())
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "type": kind,
                    "value": ent.value,
                    "severity": b.finding.severity,
                    "confidence": b.finding.confidence,
                    "tlp": b.tlp,
                    "finding_id": str(b.finding.id),
                    "category": b.finding.category,
                }
            )
    return rows


def iocs_csv(bundles: list[FindingBundle]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=["type", "value", "severity", "confidence", "tlp", "finding_id", "category"],
    )
    writer.writeheader()
    for row in extract_iocs(bundles):
        writer.writerow(row)
    return buf.getvalue()
