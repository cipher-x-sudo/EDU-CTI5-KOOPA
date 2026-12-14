"""Generation workflow shared by the API and the ``detection.auto-rules`` collector:

findings / cases / raw IOC lists → IndicatorSet → rules → validation → (store)
"""

import re
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.models import Case, Finding
from koopa.modules.detection import service
from koopa.modules.detection.attack import AttackCatalog
from koopa.modules.detection.indicators import IndicatorSet, Rejected
from koopa.modules.detection.rules import GeneratedRule, RuleContext, generate, today
from koopa.modules.detection.settings import DetectionSettings
from koopa.modules.detection.validate import validate

# raw IOC list field → indicator type
IOC_FIELDS = {
    "domains": "domain",
    "urls": "url",
    "ips": "ip",
    "hashes": "hash",
    "emails": "email",
    "phones": "phone",
    "wallets": "wallet",
    "strings": "string",
}


class NotFound(LookupError):
    def __init__(self, kind: str, ids: list[uuid.UUID]):
        super().__init__(f"{kind} not found: {', '.join(map(str, ids))}")
        self.kind = kind
        self.ids = ids


class TooManyIndicators(ValueError):
    pass


@dataclass
class GenerationRequest:
    finding_ids: list[uuid.UUID] = field(default_factory=list)
    case_ids: list[uuid.UUID] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)
    formats: list[str] = field(default_factory=lambda: ["sigma", "yara", "kql", "spl"])
    name: str | None = None
    severity: str | None = None
    chunk_size: int | None = None
    references: list[str] = field(default_factory=list)
    store: bool = False
    origin: str = "api"


@dataclass
class RuleResult:
    rule: GeneratedRule
    errors: list[str]
    id: uuid.UUID | None = None
    status: str | None = None
    version: int | None = None
    stored: bool = False
    created: bool = False
    changed: bool = False

    def as_dict(self, include_content: bool = True) -> dict[str, Any]:
        out = {
            **self.rule.summary(),
            "id": self.id,
            "status": self.status or "experimental",
            "version": self.version,
            "valid": not self.errors,
            "errors": self.errors,
            "stored": self.stored,
            "created": self.created,
            "changed": self.changed,
            "indicators": self.rule.indicators,
        }
        if include_content:
            out["content"] = self.rule.content
        return out


@dataclass
class GenerationResult:
    scope: str
    label: str
    severity: str
    indicators: IndicatorSet
    rules: list[RuleResult]
    warnings: list[str]

    def as_dict(self, include_content: bool = True) -> dict[str, Any]:
        iset = self.indicators
        return {
            "scope": self.scope,
            "label": self.label,
            "severity": self.severity,
            "indicators": iset.counts(),
            "techniques": iset.techniques,
            "finding_ids": sorted(str(f) for f in iset.finding_ids),
            "rules": [r.as_dict(include_content) for r in self.rules],
            "stored": sum(1 for r in self.rules if r.stored),
            "rejected": [r.as_dict() for r in iset.rejected],
            "excluded": [r.as_dict() for r in iset.excluded],
            "warnings": self.warnings,
        }


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:120] or "rules"


def _scope(req: GenerationRequest) -> str:
    if req.name:
        return "name:" + _slug(req.name)
    sources = bool(req.finding_ids) + bool(req.case_ids) + bool(any(req.iocs.values()))
    if sources == 1 and req.finding_ids:
        return service.scope_for_ids("finding", req.finding_ids)
    if sources == 1 and req.case_ids:
        return service.scope_for_ids("case", req.case_ids)
    raw = {k: list(v) for k, v in req.iocs.items()}
    raw["findings"] = [str(x) for x in req.finding_ids]
    raw["cases"] = [str(x) for x in req.case_ids]
    raw["techniques"] = list(req.techniques)
    return service.scope_for_iocs(raw)


async def build(
    session: AsyncSession,
    req: GenerationRequest,
    settings: DetectionSettings,
    catalog: AttackCatalog,
    tenant_id: uuid.UUID,
) -> GenerationResult:
    warnings: list[str] = []
    allowlist = await service.load_allowlist(session, settings)
    iset = IndicatorSet(allowlist=allowlist)
    label = req.name or ""

    findings: list[Finding] = []
    if req.finding_ids or req.case_ids:
        if req.case_ids:
            found = set(
                (await session.execute(select(Case.id).where(Case.id.in_(req.case_ids))))
                .scalars()
                .all()
            )
            missing = [c for c in req.case_ids if c not in found]
            if missing:
                raise NotFound("case", missing)
            if not label and len(req.case_ids) == 1:
                case = await session.get(Case, req.case_ids[0])
                label = f"Case {case.title}" if case else ""
        findings = await service.findings_for(session, req.finding_ids, req.case_ids)
        missing = sorted(set(req.finding_ids) - {f.id for f in findings}, key=str)
        if missing:
            raise NotFound("finding", missing)
        await service.indicators_from_findings(
            session, iset, catalog, findings, infer=settings.infer_techniques
        )
        if req.case_ids and not findings:
            warnings.append("the case has no findings")
        if not label and len(findings) == 1:
            label = findings[0].title

    for field_name, ioc_type in IOC_FIELDS.items():
        for value in req.iocs.get(field_name) or []:
            iset.add(ioc_type, value)
    for t in req.techniques:
        tid = catalog.resolve(t)
        if tid is None:
            iset.rejected.append(Rejected("technique", t, "not an ATT&CK technique id or name"))
        else:
            iset.add_technique(tid)
    unknown = [t for t in iset.techniques if catalog.get(t) is None]
    if unknown:
        warnings.append(f"techniques not in the ATT&CK catalog: {', '.join(unknown)}")

    if len(iset) > settings.max_indicators:
        raise TooManyIndicators(
            f"{len(iset)} indicators exceed the limit of {settings.max_indicators}"
        )
    if not len(iset):
        warnings.append("no usable indicators: nothing to generate")

    severity = req.severity or iset.severity or "medium"
    if severity not in ("info", "low", "medium", "high", "critical"):
        severity = "medium"
    references = list(dict.fromkeys(req.references))
    if settings.reference_url:
        references += [
            settings.reference_url.format(finding_id=f, tenant_id=tenant_id)
            for f in sorted(iset.finding_ids, key=str)[:20]
        ]
    references += [
        t.url for tid in iset.techniques[:10] if (t := catalog.get(tid)) is not None and t.url
    ]
    description = ""
    if findings:
        titles = "; ".join(dict.fromkeys(iset.context))
        description = f"Source: {len(findings)} KOOPA finding(s): {titles}"[:900]
    ctx = RuleContext(
        scope=_scope(req),
        label=label[:120] if label else "IOC list",
        catalog=catalog,
        severity=severity,
        techniques=list(iset.techniques),
        references=list(dict.fromkeys(references)),
        description=description,
        author=settings.author,
        date=today(),
        chunk_size=req.chunk_size or settings.chunk_size,
    )
    rules = generate(iset, ctx, req.formats)
    results = [RuleResult(r, validate(r.format.value, r.content)) for r in rules]

    if req.store:
        valid = [r for r in results if not r.errors]
        stored = await service.store_rules(
            session, tenant_id, [r.rule for r in valid], scope=ctx.scope, origin=req.origin
        )
        for res, st in zip(valid, stored, strict=True):
            res.id = st.row.id
            res.status = st.row.status
            res.version = st.row.version
            res.stored = True
            res.created = st.created
            res.changed = st.changed
        if len(valid) < len(results):
            warnings.append(f"{len(results) - len(valid)} invalid rule(s) not stored")

    return GenerationResult(ctx.scope, ctx.label, severity, iset, results, warnings)
