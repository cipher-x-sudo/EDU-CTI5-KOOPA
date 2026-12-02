"""STIX 2.1 bundles: threat-report extraction and finding/case export.

Built with the OASIS ``stix2`` library (BSD-3-Clause), imported lazily so the rest of the
platform runs without the ``analyst`` extra.

KOOPA-specific data uses STIX 2.1 extension definitions (section 7.3 of the specification),
not deprecated ``x_`` custom properties:

* ``x-koopa-phone-number``, ``x-koopa-mobile-app``, ``x-koopa-social-profile``,
  ``x-koopa-ai-model``, ``x-koopa-package``, ``x-koopa-cryptocurrency-wallet``: new SCOs
  (``extension_type: new-sco``), one extension definition each;
* ``x-koopa-finding``: a new SDO (``new-sdo``) for a KOOPA finding, with ``object_refs`` to
  its entities;
* a property extension (``property-extension``) on standard objects carrying KOOPA metadata
  (entity ID, sightings, first/last seen, weight, origin, justification).

Every bundle includes the ``extension-definition`` objects it uses and the KOOPA identity
that created them, so it parses with any STIX 2.1 consumer.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from types import SimpleNamespace
from typing import Any

from koopa.modules.analyst.extract import TECHNIQUE_ID, Extraction, Ioc, IocType, technique_name
from koopa.modules.analyst.extract import technique_url as _technique_url

NAMESPACE = uuid.UUID("7c0a2f0e-6c2b-4d55-9a3e-6b3c1a6f4b10")  # KOOPA STIX namespace
EXT_CREATED = "2026-12-01T00:00:00.000Z"
SCHEMA_URL = "https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA/blob/main/docs/modules/analyst.md"

KOOPA_IDENTITY_ID = f"identity--{uuid.uuid5(NAMESPACE, 'koopa')}"
PROPERTY_EXT_ID = f"extension-definition--{uuid.uuid5(NAMESPACE, 'ext:koopa-properties')}"
FINDING_EXT_ID = f"extension-definition--{uuid.uuid5(NAMESPACE, 'ext:x-koopa-finding')}"

CUSTOM_SCOS: dict[str, list[str]] = {
    "x-koopa-phone-number": [],
    "x-koopa-mobile-app": [],
    "x-koopa-social-profile": ["platform"],
    "x-koopa-ai-model": ["hub"],
    "x-koopa-package": ["ecosystem"],
    "x-koopa-cryptocurrency-wallet": ["currency"],
}


def sco_ext_id(type_: str) -> str:
    return f"extension-definition--{uuid.uuid5(NAMESPACE, 'ext:' + type_)}"


class StixUnavailable(RuntimeError):
    pass


@lru_cache(maxsize=1)
def lib() -> SimpleNamespace:
    """Import ``stix2`` and register the KOOPA extensions (once per process)."""
    try:
        import stix2
        from stix2 import properties as p
        from stix2.v21 import CustomExtension, CustomObject, CustomObservable
    except ImportError as exc:  # pragma: no cover - depends on installed extras
        raise StixUnavailable("the 'stix2' package is not installed (koopa[analyst])") from exc

    @CustomExtension(
        PROPERTY_EXT_ID,
        [
            ("entity_id", p.StringProperty()),
            ("finding_id", p.StringProperty()),
            ("sightings", p.IntegerProperty()),
            ("first_seen", p.TimestampProperty()),
            ("last_seen", p.TimestampProperty()),
            ("sources", p.ListProperty(p.StringProperty)),
            ("weight", p.FloatProperty()),
            ("origin", p.StringProperty()),  # "text" (pattern match) or "llm"
            ("justification", p.StringProperty()),
            ("defanged", p.BooleanProperty()),
            ("occurrences", p.IntegerProperty()),
        ],
    )
    class KoopaProperties:
        extension_type = "property-extension"

    scos: dict[str, Any] = {}
    for type_, extra in CUSTOM_SCOS.items():
        props = [("value", p.StringProperty(required=True))]
        props += [(name, p.StringProperty()) for name in extra]
        cls = type(type_.replace("-", "_"), (), {})
        scos[type_] = CustomObservable(
            type_, props, id_contrib_props=["value"], extension_name=sco_ext_id(type_)
        )(cls)

    @CustomObject(
        "x-koopa-finding",
        [
            ("name", p.StringProperty(required=True)),
            ("description", p.StringProperty()),
            ("module", p.StringProperty(required=True)),
            ("category", p.StringProperty(required=True)),
            ("severity", p.StringProperty(required=True)),
            ("risk_score", p.IntegerProperty(min=0, max=100, required=True)),
            ("status", p.StringProperty(required=True)),
            ("first_seen", p.TimestampProperty()),
            ("last_seen", p.TimestampProperty()),
            ("occurrences", p.IntegerProperty()),
            ("risk_factors", p.DictionaryProperty()),
            (
                "object_refs",
                p.ListProperty(p.ReferenceProperty(invalid_types=[], spec_version="2.1")),
            ),
        ],
        extension_name=FINDING_EXT_ID,
    )
    class KoopaFinding:
        pass

    return SimpleNamespace(stix2=stix2, scos=scos, Finding=KoopaFinding, props=KoopaProperties)


def _definitions(used_types: set[str]) -> list[Any]:
    s = lib().stix2
    created = EXT_CREATED
    identity = s.Identity(
        id=KOOPA_IDENTITY_ID,
        name="KOOPA",
        identity_class="system",
        description="KOOPA threat intelligence platform",
        created=created,
        modified=created,
    )
    out: list[Any] = [identity]

    def ext(id_: str, name: str, kind: str, description: str) -> Any:
        return s.ExtensionDefinition(
            id=id_,
            created_by_ref=KOOPA_IDENTITY_ID,
            created=created,
            modified=created,
            name=name,
            description=description,
            schema=f"{SCHEMA_URL}#stix-extensions",
            version="1.0",
            extension_types=[kind],
        )

    out.append(
        ext(
            PROPERTY_EXT_ID,
            "KOOPA properties",
            "property-extension",
            "KOOPA metadata on standard objects: graph entity ID, sightings, first/last seen, "
            "relationship weight, origin (text extraction or LLM) and justification.",
        )
    )
    if "x-koopa-finding" in used_types:
        out.append(
            ext(
                FINDING_EXT_ID,
                "x-koopa-finding",
                "new-sdo",
                "A KOOPA finding: a threat that matters to the organisation, with module, "
                "category, severity, risk score (0-100), status and the entities involved.",
            )
        )
    for type_ in sorted(used_types & set(CUSTOM_SCOS)):
        out.append(
            ext(sco_ext_id(type_), type_, "new-sco", f"KOOPA observable {type_} (``value``).")
        )
    return out


def _props(**values: Any) -> dict[str, Any]:
    clean = {k: v for k, v in values.items() if v is not None and v != [] and v != ""}
    return {PROPERTY_EXT_ID: {"extension_type": "property-extension", **clean}}


def _det_id(type_: str, *parts: str) -> str:
    return f"{type_}--{uuid.uuid5(NAMESPACE, '|'.join((type_, *parts)))}"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _ts(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _serialize(objects: list[Any]) -> dict[str, Any]:
    s = lib().stix2
    unique: dict[str, Any] = {}
    for o in objects:
        unique.setdefault(o.id, o)
    bundle = s.Bundle(objects=list(unique.values()), allow_custom=True)
    return json.loads(bundle.serialize())


HASH_KEYS = {
    IocType.MD5: "MD5",
    IocType.SHA1: "SHA-1",
    IocType.SHA256: "SHA-256",
    IocType.SHA512: "SHA-512",
}


def ioc_observable(ioc: Ioc) -> tuple[Any, str]:
    """(STIX cyber-observable, STIX pattern) for an extracted IOC."""
    L = lib()
    s = L.stix2
    ext = _props(defanged=ioc.defanged or None, occurrences=ioc.count, origin="text")
    v = ioc.value
    match ioc.type:
        case IocType.URL:
            return s.URL(value=v, extensions=ext), f"[url:value = '{_escape(v)}']"
        case IocType.DOMAIN:
            return s.DomainName(value=v, extensions=ext), f"[domain-name:value = '{_escape(v)}']"
        case IocType.IPV4:
            return s.IPv4Address(value=v, extensions=ext), f"[ipv4-addr:value = '{v}']"
        case IocType.IPV6:
            return s.IPv6Address(value=v, extensions=ext), f"[ipv6-addr:value = '{v}']"
        case IocType.EMAIL:
            return s.EmailAddress(value=v, extensions=ext), f"[email-addr:value = '{_escape(v)}']"
        case IocType.MD5 | IocType.SHA1 | IocType.SHA256 | IocType.SHA512:
            algo = HASH_KEYS[ioc.type]
            return (
                s.File(hashes={algo: v}, extensions=ext),
                f"[file:hashes.'{algo}' = '{v}']",
            )
        case IocType.FILENAME:
            return s.File(name=v, extensions=ext), f"[file:name = '{_escape(v)}']"
        case IocType.BTC | IocType.ETH:
            cur = "BTC" if ioc.type == IocType.BTC else "ETH"
            obj = L.scos["x-koopa-cryptocurrency-wallet"](value=v, currency=cur, extensions=ext)
            return obj, f"[x-koopa-cryptocurrency-wallet:value = '{_escape(v)}']"
    raise ValueError(f"not an observable IOC: {ioc.type}")


def _attack_pattern(tid: str, name: str | None, justification: str | None, origin: str) -> Any:
    s = lib().stix2
    tid = tid.upper()
    return s.AttackPattern(
        id=_det_id("attack-pattern", tid),
        name=name or technique_name(tid) or tid,
        external_references=[
            {"source_name": "mitre-attack", "external_id": tid, "url": _technique_url(tid)}
        ],
        created_by_ref=KOOPA_IDENTITY_ID,
        extensions=_props(origin=origin, justification=justification),
    )


def _vulnerability(cve: str) -> Any:
    s = lib().stix2
    return s.Vulnerability(
        id=_det_id("vulnerability", cve.upper()),
        name=cve.upper(),
        external_references=[
            {
                "source_name": "cve",
                "external_id": cve.upper(),
                "url": f"https://www.cve.org/CVERecord?id={cve.upper()}",
            }
        ],
        created_by_ref=KOOPA_IDENTITY_ID,
    )


def report_bundle(
    *,
    title: str,
    extraction: Extraction,
    enrichment: dict[str, Any] | None = None,
    source_url: str | None = None,
    published: datetime | None = None,
) -> dict[str, Any]:
    """A STIX 2.1 bundle for a threat report: indicators (with patterns) based on observed
    objects, attack patterns, vulnerabilities, threat actors and malware from the LLM
    enrichment, their relationships, and a ``report`` that references everything.
    """
    s = lib().stix2
    published = _ts(published) or datetime.now(UTC)
    enrichment = enrichment or {}
    objects: list[Any] = []
    used: set[str] = set()

    indicators, observables = [], []
    for ioc in extraction.iocs:
        sco, pattern = ioc_observable(ioc)
        observables.append(sco)
        used.add(sco.type)
        ind = s.Indicator(
            id=_det_id("indicator", pattern),
            name=f"{ioc.type.value}: {ioc.value}",
            pattern=pattern,
            pattern_type="stix",
            valid_from=published,
            indicator_types=["malicious-activity"],
            created_by_ref=KOOPA_IDENTITY_ID,
        )
        indicators.append(ind)
        objects += [sco, ind]
        objects.append(
            s.Relationship(
                allow_custom=True,
                id=_det_id("relationship", ind.id, "based-on", sco.id),
                source_ref=ind.id,
                target_ref=sco.id,
                relationship_type="based-on",
                created_by_ref=KOOPA_IDENTITY_ID,
            )
        )
    if observables:
        objects.append(
            s.ObservedData(
                allow_custom=True,
                id=_det_id("observed-data", title, *sorted(o.id for o in observables)),
                first_observed=published,
                last_observed=published,
                number_observed=1,
                object_refs=[o.id for o in observables],
                created_by_ref=KOOPA_IDENTITY_ID,
            )
        )

    # techniques: from the text and from the LLM mapping (with justification)
    llm_ttps = {
        t["technique_id"].upper(): t
        for t in enrichment.get("ttps", [])
        if TECHNIQUE_ID.match(str(t.get("technique_id", "")).upper())
    }
    attack_patterns: dict[str, Any] = {}
    for ioc in extraction.ttps:
        t = llm_ttps.get(ioc.value)
        attack_patterns[ioc.value] = _attack_pattern(
            ioc.value,
            (t or {}).get("name") or ioc.attributes.get("name"),
            (t or {}).get("justification"),
            "text",
        )
    for tid, t in llm_ttps.items():
        if tid not in attack_patterns:
            attack_patterns[tid] = _attack_pattern(
                tid, t.get("name"), t.get("justification"), "llm"
            )
    objects += attack_patterns.values()

    vulns = [_vulnerability(c.value) for c in extraction.cves]
    objects += vulns

    actors = []
    for a in enrichment.get("threat_actors", []):
        name = str(a.get("name", "")).strip()
        if not name:
            continue
        actors.append(
            s.ThreatActor(
                id=_det_id("threat-actor", name.casefold()),
                name=name,
                aliases=[x for x in a.get("aliases", []) if x] or None,
                created_by_ref=KOOPA_IDENTITY_ID,
                extensions=_props(origin="llm", justification=a.get("justification")),
            )
        )
    malware = []
    for m in enrichment.get("malware", []):
        name = str(m.get("name", "")).strip()
        if not name:
            continue
        malware.append(
            s.Malware(
                id=_det_id("malware", name.casefold()),
                name=name,
                is_family=True,
                created_by_ref=KOOPA_IDENTITY_ID,
                extensions=_props(origin="llm", justification=m.get("justification")),
            )
        )
    objects += actors + malware

    def rel(src: Any, kind: str, dst: Any) -> None:
        objects.append(
            s.Relationship(
                allow_custom=True,
                id=_det_id("relationship", src.id, kind, dst.id),
                source_ref=src.id,
                target_ref=dst.id,
                relationship_type=kind,
                created_by_ref=KOOPA_IDENTITY_ID,
            )
        )

    for actor in actors:
        for ap in attack_patterns.values():
            rel(actor, "uses", ap)
        for mw in malware:
            rel(actor, "uses", mw)
        if not malware:
            for v in vulns:
                rel(actor, "targets", v)
    for mw in malware:
        for v in vulns:
            rel(mw, "exploits", v)
        if not actors:
            for ap in attack_patterns.values():
                rel(mw, "uses", ap)
    for ind in indicators:
        for target in actors + malware:
            rel(ind, "indicates", target)

    content_refs = [o.id for o in objects]
    report_kwargs: dict[str, Any] = {}
    if source_url:
        report_kwargs["external_references"] = [{"source_name": "source", "url": source_url}]
    if enrichment.get("summary"):
        report_kwargs["description"] = enrichment["summary"]
    report = s.Report(
        allow_custom=True,
        id=_det_id("report", title, source_url or "", *sorted(content_refs)),
        name=title,
        published=published,
        report_types=["threat-report"],
        object_refs=content_refs or [KOOPA_IDENTITY_ID],
        created_by_ref=KOOPA_IDENTITY_ID,
        **report_kwargs,
    )
    return _serialize([*_definitions(used), *objects, report])


# ---------------------------------------------------------------- graph export


def entity_to_stix(entity: Any) -> Any | None:
    """A STIX object for a KOOPA graph entity, or ``None`` when it cannot be represented."""
    L = lib()
    s = L.stix2
    a = entity.attributes or {}
    ext = _props(
        entity_id=str(entity.id),
        sightings=entity.sightings,
        first_seen=_ts(entity.first_seen),
        last_seen=_ts(entity.last_seen),
        sources=sorted((entity.sources or {}).keys()),
    )
    v = entity.value
    sdo = {"created_by_ref": KOOPA_IDENTITY_ID, "extensions": ext}
    try:
        match entity.type:
            case "domain-name":
                return s.DomainName(value=v, extensions=ext)
            case "url":
                return s.URL(value=v, extensions=ext)
            case "ipv4-addr":
                return s.IPv4Address(value=v, extensions=ext)
            case "ipv6-addr":
                return s.IPv6Address(value=v, extensions=ext)
            case "email-addr":
                return s.EmailAddress(value=v, extensions=ext)
            case "file":
                algo = a.get("hash_algorithm") or {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(
                    len(v)
                )
                if not algo:
                    return None
                return s.File(hashes={algo: v}, extensions=ext)
            case "x509-certificate":
                algo = "SHA-256" if len(v) == 64 else "SHA-1"
                return s.X509Certificate(hashes={algo: v}, extensions=ext)
            case "autonomous-system":
                number = a.get("number") or int(str(v).upper().removeprefix("AS"))
                return s.AutonomousSystem(number=int(number), extensions=ext)
            case "user-account":
                return s.UserAccount(user_id=v, extensions=ext)
            case t if t in L.scos:
                extra = {k: a[k] for k in CUSTOM_SCOS[t] if isinstance(a.get(k), str)}
                return L.scos[t](value=v, extensions=ext, **extra)
            case "threat-actor":
                return s.ThreatActor(id=f"threat-actor--{entity.id}", name=v, **sdo)
            case "campaign":
                return s.Campaign(id=f"campaign--{entity.id}", name=v, **sdo)
            case "malware":
                return s.Malware(id=f"malware--{entity.id}", name=v, is_family=True, **sdo)
            case "tool":
                return s.Tool(id=f"tool--{entity.id}", name=v, **sdo)
            case "identity":
                return s.Identity(id=f"identity--{entity.id}", name=v, **sdo)
            case "attack-pattern":
                tid = v.upper()
                refs = (
                    [
                        {
                            "source_name": "mitre-attack",
                            "external_id": tid,
                            "url": _technique_url(tid),
                        }
                    ]
                    if TECHNIQUE_ID.match(tid)
                    else None
                )
                name = a.get("name") or (technique_name(tid) if refs else None) or v
                return s.AttackPattern(
                    id=f"attack-pattern--{entity.id}", name=name, external_references=refs, **sdo
                )
            case "vulnerability":
                refs = (
                    [{"source_name": "cve", "external_id": v.upper()}]
                    if v.upper().startswith("CVE-")
                    else None
                )
                return s.Vulnerability(
                    id=f"vulnerability--{entity.id}",
                    name=v.upper() if refs else v,
                    external_references=refs,
                    **sdo,
                )
            case "indicator":
                return s.Indicator(
                    id=f"indicator--{entity.id}",
                    name=a.get("name") or v,
                    pattern=a.get("pattern") or v,
                    pattern_type=a.get("pattern_type") or "stix",
                    valid_from=_ts(entity.first_seen),
                    **sdo,
                )
    except Exception:  # noqa: BLE001 - an invalid value must not break the whole export
        return None
    return None


def findings_bundle(
    *,
    findings: list[Any],
    entities: list[Any],
    relationships: list[Any],
    finding_entities: dict[uuid.UUID, list[uuid.UUID]],
    case: Any | None = None,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Export findings (``x-koopa-finding``), their entities and relationships.

    Returns the bundle and the entities that could not be represented in STIX.
    """
    L = lib()
    s = L.stix2
    objects: list[Any] = []
    used: set[str] = set()
    ids: dict[uuid.UUID, str] = {}
    skipped: list[dict[str, str]] = []
    for e in entities:
        obj = entity_to_stix(e)
        if obj is None:
            skipped.append({"id": str(e.id), "type": e.type, "value": e.value})
            continue
        ids[e.id] = obj.id
        used.add(obj.type)
        objects.append(obj)

    for r in relationships:
        if r.source_id not in ids or r.target_id not in ids:
            continue
        kwargs: dict[str, Any] = {}
        start, stop = _ts(r.first_seen), _ts(r.last_seen)
        if start and stop and stop > start:
            kwargs.update(start_time=start, stop_time=stop)
        objects.append(
            s.Relationship(
                allow_custom=True,
                id=f"relationship--{r.id}",
                source_ref=ids[r.source_id],
                target_ref=ids[r.target_id],
                relationship_type=r.type,
                confidence=max(0, min(100, round((r.confidence or 0) * 100))),
                created_by_ref=KOOPA_IDENTITY_ID,
                extensions=_props(weight=float(r.weight), sources=[r.source], occurrences=r.count),
                **kwargs,
            )
        )

    finding_ids: list[str] = []
    for f in findings:
        refs = [ids[eid] for eid in finding_entities.get(f.id, []) if eid in ids]
        obj = L.Finding(
            allow_custom=True,
            id=f"x-koopa-finding--{f.id}",
            name=f.title,
            description=f.description or None,
            module=f.module,
            category=f.category,
            severity=f.severity,
            risk_score=f.risk_score,
            status=f.status,
            confidence=max(0, min(100, round((f.confidence or 0) * 100))),
            first_seen=_ts(f.first_seen),
            last_seen=_ts(f.last_seen),
            occurrences=f.occurrences,
            risk_factors=f.risk_factors or None,
            object_refs=refs or None,
            created_by_ref=KOOPA_IDENTITY_ID,
        )
        used.add("x-koopa-finding")
        finding_ids.append(obj.id)
        objects.append(obj)

    if case is not None:
        objects.append(
            s.Grouping(
                allow_custom=True,
                id=f"grouping--{case.id}",
                name=case.title,
                description=case.description or None,
                context="suspicious-activity",
                object_refs=finding_ids + list(ids.values()) or [KOOPA_IDENTITY_ID],
                created_by_ref=KOOPA_IDENTITY_ID,
                labels=[f"status:{case.status}", f"severity:{case.severity}"],
            )
        )
    return _serialize([*_definitions(used), *objects]), skipped


def parse_bundle(data: dict[str, Any] | str) -> Any:
    """Parse a bundle back with ``stix2`` (validates every object)."""
    raw = data if isinstance(data, str) else json.dumps(data)
    return lib().stix2.parse(raw, allow_custom=True)
