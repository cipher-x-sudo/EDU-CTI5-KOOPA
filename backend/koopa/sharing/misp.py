"""MISP core-format event export (download / optional push)."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

from koopa.core.models.enums import EntityType
from koopa.sharing.query import FindingBundle
from koopa.sharing.stix import stix_uuid

# MISP TLP tags
TLP_TAGS = {
    "clear": "tlp:clear",
    "green": "tlp:green",
    "amber": "tlp:amber",
    "amber+strict": "tlp:amber+strict",
}


# Characters outside the BMP (emoji): MySQL utf8mb3 databases, common on MISP, reject them.
_NON_BMP = re.compile("[\U00010000-\U0010ffff]")


def _bmp(text: str) -> str:
    return _NON_BMP.sub("", text)


def _attr(
    type_: str,
    value: str,
    *,
    category: str = "Network activity",
    to_ids: bool = True,
    comment: str = "",
) -> dict[str, Any]:
    return {
        "type": type_,
        "category": category,
        "value": value,
        "to_ids": to_ids,
        "comment": _bmp(comment)[:500],
        "uuid": str(uuid.uuid4()),
    }


def entity_to_attribute(entity_type: str, value: str, title: str) -> dict[str, Any] | None:
    if entity_type == EntityType.DOMAIN.value:
        return _attr("domain", value, comment=title)
    if entity_type == EntityType.URL.value:
        return _attr("url", value, comment=title)
    if entity_type == EntityType.IPV4.value:
        return _attr("ip-dst", value, comment=title)
    if entity_type == EntityType.IPV6.value:
        return _attr("ip-dst", value, comment=title)
    if entity_type == EntityType.EMAIL.value:
        return _attr("email-src", value, category="Payload delivery", comment=title)
    if entity_type == EntityType.FILE.value:
        if len(value) == 64:
            return _attr("sha256", value, category="Payload delivery", comment=title)
        return _attr("filename", value, category="Payload delivery", to_ids=False, comment=title)
    if entity_type in (EntityType.PACKAGE.value, EntityType.AI_MODEL.value):
        return _attr("text", value, category="External analysis", to_ids=False, comment=title)
    return None


def build_misp_event(
    bundles: list[FindingBundle],
    *,
    tenant_id: uuid.UUID,
    tenant_name: str,
    default_tlp: str,
    event_info: str | None = None,
) -> dict[str, Any]:
    """One MISP Event wrapping exportable findings (TLP:RED already excluded)."""
    attrs: list[dict[str, Any]] = []
    objects: list[dict[str, Any]] = []
    tags = [{"name": TLP_TAGS.get(default_tlp, "tlp:amber")}]
    seen: set[tuple[str, str]] = set()

    for b in bundles:
        if b.tlp == "red":
            continue
        f = b.finding
        for ent in b.entities or ([b.primary] if b.primary else []):
            if ent is None:
                continue
            key = (ent.type, ent.value)
            if key in seen:
                continue
            seen.add(key)
            attr = entity_to_attribute(ent.type, ent.value, f.title)
            if attr:
                attrs.append(attr)
            # Structured objects for domain-ip / url / file
            if ent.type == EntityType.DOMAIN.value:
                objects.append(
                    {
                        "name": "domain-ip",
                        "meta-category": "network",
                        "description": f.title[:200],
                        "uuid": str(stix_uuid(tenant_id, f"misp-obj:domain:{ent.id}")),
                        "Attribute": [
                            _attr("domain", ent.value, comment=f.title),
                        ],
                    }
                )
            elif ent.type == EntityType.URL.value:
                objects.append(
                    {
                        "name": "url",
                        "meta-category": "network",
                        "uuid": str(stix_uuid(tenant_id, f"misp-obj:url:{ent.id}")),
                        "Attribute": [_attr("url", ent.value, comment=f.title)],
                    }
                )
            elif ent.type == EntityType.FILE.value and len(ent.value) == 64:
                objects.append(
                    {
                        "name": "file",
                        "meta-category": "file",
                        "uuid": str(stix_uuid(tenant_id, f"misp-obj:file:{ent.id}")),
                        "Attribute": [
                            _attr("sha256", ent.value, category="Payload delivery", comment=f.title)
                        ],
                    }
                )

    now = datetime.now(UTC)
    default_info = f"KOOPA export — {tenant_name} — {now.date().isoformat()}"
    event_uuid = str(stix_uuid(tenant_id, f"misp-event:{now.strftime('%Y-%m-%d')}"))
    return {
        "Event": {
            "uuid": event_uuid,
            "info": _bmp(event_info or "") or default_info,
            "date": now.date().isoformat(),
            "timestamp": str(int(now.timestamp())),
            "publish_timestamp": str(int(now.timestamp())),
            "published": False,
            "analysis": "1",
            "threat_level_id": "2",
            "distribution": "0",
            "Attribute": attrs,
            "Object": objects,
            "Tag": tags,
            "Orgc": {"name": tenant_name},
        }
    }


def attribute_counts(event: dict[str, Any]) -> dict[str, int]:
    ev = event.get("Event") or event
    counts: dict[str, int] = {}
    for a in ev.get("Attribute") or []:
        t = a.get("type", "?")
        counts[t] = counts.get(t, 0) + 1
    counts["_objects"] = len(ev.get("Object") or [])
    counts["_attributes"] = len(ev.get("Attribute") or [])
    return counts
