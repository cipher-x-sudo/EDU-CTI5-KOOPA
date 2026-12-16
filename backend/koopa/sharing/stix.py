"""STIX 2.1 mapping for KOOPA findings (SOC / TIP export).

Hand-built JSON objects (STIX 2.1) so the sharing stack does not require the analyst
extra at runtime; tests validate with the ``stix2`` library when installed.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from koopa.core.models.enums import EntityType
from koopa.sharing.query import FindingBundle, sanitize_public_evidence
from koopa.sharing.settings import finding_tlp

# Fixed namespace for deterministic STIX ids across re-exports.
NAMESPACE = uuid.UUID("a1b2c3d4-e5f6-7890-abcd-ef1234567890")

TLP_MARKING_IDS = {
    "clear": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "amber+strict": "marking-definition--826578e8-6aac-485f-93c9-3cd5a58e4cfa",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _ts(dt: datetime | None) -> str:
    if dt is None:
        dt = datetime.now(UTC)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def stix_uuid(tenant_id: uuid.UUID, key: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, f"{tenant_id}:{key}")


def stix_id(obj_type: str, tenant_id: uuid.UUID, key: str) -> str:
    return f"{obj_type}--{stix_uuid(tenant_id, key)}"


def confidence_100(value: float) -> int:
    return max(0, min(100, int(round(float(value) * 100))))


# OASIS-registered TLP 2.0 marking-definition objects (fixed ids + created).
_TLP_OBJECTS: dict[str, dict[str, Any]] = {
    "clear": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_MARKING_IDS["clear"],
        "created": "2022-10-01T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:CLEAR",
        "definition": {"tlp": "clear"},
    },
    "green": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_MARKING_IDS["green"],
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:GREEN",
        "definition": {"tlp": "green"},
    },
    "amber": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_MARKING_IDS["amber"],
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:AMBER",
        "definition": {"tlp": "amber"},
    },
    "amber+strict": {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_MARKING_IDS["amber+strict"],
        "created": "2022-10-01T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:AMBER+STRICT",
        "definition": {"tlp": "amber+strict"},
    },
}


def tlp_marking_object(tlp: str) -> dict[str, Any]:
    return dict(_TLP_OBJECTS.get(tlp.lower(), _TLP_OBJECTS["amber"]))


def tenant_identity(
    tenant_id: uuid.UUID, tenant_name: str, *, created: datetime | None = None
) -> dict[str, Any]:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": stix_id("identity", tenant_id, "tenant"),
        "created": _ts(created),
        "modified": _ts(created),
        "name": tenant_name,
        "identity_class": "organization",
    }


def finding_url(public_url: str, finding_id: uuid.UUID) -> str:
    base = (public_url or "http://localhost:8000").rstrip("/")
    return f"{base}/app/#/findings?id={finding_id}"


def _indicator_pattern(entity_type: str, value: str) -> str | None:
    v = value.replace("\\", "\\\\").replace("'", "\\'")
    mapping = {
        EntityType.DOMAIN.value: f"[domain-name:value = '{v}']",
        EntityType.URL.value: f"[url:value = '{v}']",
        EntityType.IPV4.value: f"[ipv4-addr:value = '{v}']",
        EntityType.IPV6.value: f"[ipv6-addr:value = '{v}']",
        EntityType.EMAIL.value: f"[email-addr:value = '{v}']",
        EntityType.FILE.value: f"[file:hashes.'SHA-256' = '{v}']"
        if len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)
        else f"[file:name = '{v}']",
        EntityType.PACKAGE.value: f"[software:name = '{v}']",
        EntityType.AI_MODEL.value: f"[software:name = '{v}']",
    }
    return mapping.get(entity_type)


def _sco(entity_type: str, value: str, tenant_id: uuid.UUID, key: str) -> dict[str, Any] | None:
    oid = stix_id(entity_type if not entity_type.startswith("x-") else "artifact", tenant_id, key)
    # Prefer standard SCO types; KOOPA customs become generic artifacts with name.
    if entity_type == EntityType.DOMAIN.value:
        return {
            "type": "domain-name",
            "spec_version": "2.1",
            "id": stix_id("domain-name", tenant_id, key),
            "value": value,
        }
    if entity_type == EntityType.URL.value:
        return {
            "type": "url",
            "spec_version": "2.1",
            "id": stix_id("url", tenant_id, key),
            "value": value,
        }
    if entity_type == EntityType.IPV4.value:
        return {
            "type": "ipv4-addr",
            "spec_version": "2.1",
            "id": stix_id("ipv4-addr", tenant_id, key),
            "value": value,
        }
    if entity_type == EntityType.IPV6.value:
        return {
            "type": "ipv6-addr",
            "spec_version": "2.1",
            "id": stix_id("ipv6-addr", tenant_id, key),
            "value": value,
        }
    if entity_type == EntityType.EMAIL.value:
        return {
            "type": "email-addr",
            "spec_version": "2.1",
            "id": stix_id("email-addr", tenant_id, key),
            "value": value,
        }
    if entity_type == EntityType.FILE.value:
        obj: dict[str, Any] = {
            "type": "file",
            "spec_version": "2.1",
            "id": stix_id("file", tenant_id, key),
        }
        if len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value):
            obj["hashes"] = {"SHA-256": value.lower()}
        else:
            obj["name"] = value
        return obj
    # Custom KOOPA types → software / artifact for interoperability
    if entity_type in (EntityType.PACKAGE.value, EntityType.AI_MODEL.value):
        return {
            "type": "software",
            "spec_version": "2.1",
            "id": stix_id("software", tenant_id, key),
            "name": value,
        }
    return {
        "type": "artifact",
        "spec_version": "2.1",
        "id": oid if oid.startswith("artifact--") else stix_id("artifact", tenant_id, key),
        "mime_type": "text/plain",
        "payload_bin": None,  # stripped below
        "x_koopa_type": entity_type,
        "x_koopa_value": value,
    }


def finding_to_objects(
    bundle: FindingBundle,
    *,
    tenant_id: uuid.UUID,
    tenant_name: str,
    public_url: str,
    created_by_ref: str,
) -> list[dict[str, Any]]:
    """Map one finding to STIX objects (no TLP:RED — caller must filter)."""
    f = bundle.finding
    tlp = bundle.tlp
    marking_id = TLP_MARKING_IDS.get(tlp, TLP_MARKING_IDS["amber"])
    created = _ts(f.first_seen)
    modified = _ts(f.last_seen)
    labels = [f.module, f.category, f.severity, f"tlp:{tlp}"]
    ext_refs = [
        {
            "source_name": "koopa",
            "description": "KOOPA finding",
            "url": finding_url(public_url, f.id),
            "external_id": str(f.id),
        }
    ]
    objects: list[dict[str, Any]] = []
    primary = bundle.primary
    pattern = None
    if primary is not None:
        pattern = _indicator_pattern(primary.type, primary.value)

    # Brand identity for impersonation / lookalike
    identity_ref = None
    if bundle.asset is not None and f.category in (
        "lookalike-domain",
        "phishing-site",
        "social-impersonation",
        "fake-app",
    ):
        identity_ref = stix_id("identity", tenant_id, f"asset:{bundle.asset.id}")
        objects.append(
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": identity_ref,
                "created": created,
                "modified": modified,
                "name": bundle.asset.value,
                "identity_class": "organization",
                "object_marking_refs": [marking_id],
                "created_by_ref": created_by_ref,
            }
        )

    sco_ids: list[str] = []
    for ent in bundle.entities or ([primary] if primary else []):
        if ent is None:
            continue
        sco = _sco(ent.type, ent.value, tenant_id, f"entity:{ent.id}")
        if sco is None:
            continue
        sco.pop("payload_bin", None)
        if "x_koopa_type" in sco:
            # Drop non-standard keys for strict validators — keep as software name only
            sco = {
                "type": "software",
                "spec_version": "2.1",
                "id": stix_id("software", tenant_id, f"entity:{ent.id}"),
                "name": ent.value,
            }
        sco_ids.append(sco["id"])
        objects.append(sco)

    indicator_id = None
    if pattern:
        indicator_id = stix_id("indicator", tenant_id, f"finding:{f.dedupe_key}")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": created,
                "modified": modified,
                "name": f.title[:500],
                "description": (f.description or "")[:2000],
                "indicator_types": ["malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": created,
                "confidence": confidence_100(f.confidence),
                "labels": labels,
                "object_marking_refs": [marking_id],
                "external_references": ext_refs,
                "created_by_ref": created_by_ref,
            }
        )

    # Infrastructure for lookalike / phishing domains
    if f.category in ("lookalike-domain", "phishing-site") and primary is not None:
        infra_id = stix_id("infrastructure", tenant_id, f"infra:{f.dedupe_key}")
        objects.append(
            {
                "type": "infrastructure",
                "spec_version": "2.1",
                "id": infra_id,
                "created": created,
                "modified": modified,
                "name": primary.value,
                "infrastructure_types": [
                    "phishing" if f.category == "phishing-site" else "unknown"
                ],
                "object_marking_refs": [marking_id],
                "created_by_ref": created_by_ref,
                "labels": labels,
            }
        )
        if indicator_id:
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": stix_id("relationship", tenant_id, f"ind-infra:{f.dedupe_key}"),
                    "created": created,
                    "modified": modified,
                    "relationship_type": "indicates",
                    "source_ref": indicator_id,
                    "target_ref": infra_id,
                    "object_marking_refs": [marking_id],
                    "created_by_ref": created_by_ref,
                }
            )
        if identity_ref:
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": stix_id("relationship", tenant_id, f"infra-identity:{f.dedupe_key}"),
                    "created": created,
                    "modified": modified,
                    "relationship_type": "impersonates",
                    "source_ref": infra_id,
                    "target_ref": identity_ref,
                    "object_marking_refs": [marking_id],
                    "created_by_ref": created_by_ref,
                }
            )

    # Malicious model / package
    if f.category in ("malicious-package", "malicious-model") and primary is not None:
        mal_id = stix_id("malware", tenant_id, f"malware:{f.dedupe_key}")
        objects.append(
            {
                "type": "malware",
                "spec_version": "2.1",
                "id": mal_id,
                "created": created,
                "modified": modified,
                "name": primary.value,
                "is_family": False,
                "malware_types": ["trojan"],
                "labels": labels,
                "object_marking_refs": [marking_id],
                "created_by_ref": created_by_ref,
                "external_references": ext_refs,
            }
        )
        if indicator_id:
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": stix_id("relationship", tenant_id, f"ind-mal:{f.dedupe_key}"),
                    "created": created,
                    "modified": modified,
                    "relationship_type": "indicates",
                    "source_ref": indicator_id,
                    "target_ref": mal_id,
                    "object_marking_refs": [marking_id],
                    "created_by_ref": created_by_ref,
                }
            )

    # Observed-data wrapping SCOs
    if sco_ids:
        objects.append(
            {
                "type": "observed-data",
                "spec_version": "2.1",
                "id": stix_id("observed-data", tenant_id, f"obs:{f.dedupe_key}"),
                "created": created,
                "modified": modified,
                "first_observed": created,
                "last_observed": modified,
                "number_observed": max(1, f.occurrences or 1),
                "object_refs": sco_ids[:100],
                "object_marking_refs": [marking_id],
                "created_by_ref": created_by_ref,
                "labels": labels,
            }
        )

    # Never attach raw evidence bodies — only sanitized description already set.
    _ = sanitize_public_evidence(f.evidence)
    return objects


def build_bundle(
    bundles: list[FindingBundle],
    *,
    tenant_id: uuid.UUID,
    tenant_name: str,
    public_url: str,
    default_tlp: str,
) -> dict[str, Any]:
    identity = tenant_identity(tenant_id, tenant_name)
    objects: list[dict[str, Any]] = [identity]
    markings_needed: set[str] = set()
    seen_ids: set[str] = {identity["id"]}

    for b in bundles:
        tlp = finding_tlp(b.tlp, default_tlp)
        if tlp == "red":
            continue
        markings_needed.add(tlp)
        for obj in finding_to_objects(
            b,
            tenant_id=tenant_id,
            tenant_name=tenant_name,
            public_url=public_url,
            created_by_ref=identity["id"],
        ):
            if obj["id"] in seen_ids:
                continue
            seen_ids.add(obj["id"])
            objects.append(obj)

    for tlp in sorted(markings_needed):
        m = tlp_marking_object(tlp)
        if m["id"] not in seen_ids:
            seen_ids.add(m["id"])
            objects.append(m)

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(NAMESPACE, f'{tenant_id}:bundle:{len(objects)}')}",
        "objects": objects,
    }


def object_type_counts(bundle: dict[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for obj in bundle.get("objects") or []:
        t = obj.get("type", "?")
        counts[t] = counts.get(t, 0) + 1
    return counts
