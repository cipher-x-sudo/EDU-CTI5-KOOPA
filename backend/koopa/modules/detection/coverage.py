"""ATT&CK coverage: what the tenant detects versus what attackers targeting it do.

Inputs (all pure data, see ``service.py`` for the database side):

* **declared** detections: ``(technique_id, source, rule_name)`` from the tenant
  (``POST /v1/detection/coverage``, uploaded Sigma rules' ``attack.tXXXX`` tags);
* **observations**: techniques seen in the tenant's intelligence — technique tags on
  findings, ``attack-pattern`` entities and their relationships in the graph, and
  (optionally) techniques inferred from finding categories.

Each catalog technique gets a coverage level and a status:

* coverage ``full`` (declared, or its parent technique is declared), ``partial`` (only some
  of its sub-techniques are declared) or ``none``;
* status ``covered`` (full), ``gap`` (observed, not fully covered) or ``unobserved``.

Gaps are ranked by ``score``: the sum over observations of ``weight × (1 + risk/100)``
(``risk`` = risk score of the related finding, 0 for graph sightings; ``weight`` = 1 for
tags and graph evidence, 0.5 for category inference), then by observation count and
highest risk.
"""

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from koopa.modules.detection.attack import AttackCatalog, Technique, parent_of

# KOOPA finding categories → the ATT&CK techniques they evidence (Enterprise).
CATEGORY_TECHNIQUES: dict[str, tuple[str, ...]] = {
    "lookalike-domain": ("T1583.001",),
    "phishing-site": ("T1566.002", "T1583.001", "T1598.003"),
    "social-impersonation": ("T1585.001",),
    "leaked-credential": ("T1589.001", "T1078"),
    "infostealer-infection": ("T1555.003", "T1539"),
    "exposed-service": ("T1133",),
    "vulnerability": ("T1190",),
    "dark-web-mention": ("T1597",),
    "ransomware-victim": ("T1486",),
    "scam-number": ("T1566.004", "T1598.004"),
    "scam-campaign": ("T1566.003",),
    "malicious-package": ("T1195.001",),
    "malicious-model": ("T1195.001",),
}

WEIGHTS = {"finding_tag": 1.0, "graph": 1.0, "inferred": 0.5}

COLORS = {"covered": "#31a354", "gap": "#e6550d", "partial": "#fdae6b"}
NAVIGATOR_VERSION = "5.1.0"
LAYER_VERSION = "4.5"


@dataclass(frozen=True)
class Declared:
    technique_id: str
    source: str = "manual"
    rule_name: str = ""


@dataclass(frozen=True)
class Observation:
    technique_id: str
    kind: str  # finding_tag | graph | inferred
    count: int = 1
    risk: int | None = None  # risk score of the related finding
    finding_id: str | None = None
    entity_id: str | None = None

    @property
    def score(self) -> float:
        return WEIGHTS.get(self.kind, 1.0) * self.count * (1 + (self.risk or 0) / 100)


@dataclass
class TechniqueState:
    technique: Technique
    coverage: str = "none"  # full | partial | none
    covered_by: list[dict[str, str]] = field(default_factory=list)
    observations: int = 0
    sources: dict[str, int] = field(default_factory=dict)
    finding_ids: set[str] = field(default_factory=set)
    max_risk: int | None = None
    score: float = 0.0

    @property
    def observed(self) -> bool:
        return self.observations > 0

    @property
    def status(self) -> str:
        if self.coverage == "full":
            return "covered"
        return "gap" if self.observed else "unobserved"

    def as_dict(self, catalog: AttackCatalog) -> dict[str, Any]:
        t = self.technique
        return {
            "technique_id": t.id,
            "name": catalog.full_name(t.id),
            "tactics": list(t.tactics),
            "parent": t.parent,
            "status": self.status,
            "coverage": self.coverage,
            "covered_by": self.covered_by,
            "observed": self.observed,
            "observations": self.observations,
            "sources": dict(sorted(self.sources.items())),
            "finding_count": len(self.finding_ids),
            "max_risk": self.max_risk,
            "score": round(self.score, 2),
            "url": t.url,
        }


@dataclass
class CoverageReport:
    catalog: AttackCatalog
    states: dict[str, TechniqueState]
    unknown_declared: list[str]
    unknown_observed: list[str]

    def gaps(self) -> list[TechniqueState]:
        g = [s for s in self.states.values() if s.status == "gap"]
        return sorted(
            g, key=lambda s: (-s.score, -s.observations, -(s.max_risk or 0), s.technique.id)
        )

    def summary(self) -> dict[str, Any]:
        states = list(self.states.values())
        observed = [s for s in states if s.observed]
        covered_observed = [s for s in observed if s.coverage == "full"]
        return {
            "techniques": len(states),
            "covered": sum(1 for s in states if s.status == "covered"),
            "partial": sum(1 for s in states if s.coverage == "partial"),
            "observed": len(observed),
            "gaps": sum(1 for s in states if s.status == "gap"),
            "unobserved": sum(1 for s in states if s.status == "unobserved"),
            "observed_coverage_pct": (
                round(100 * len(covered_observed) / len(observed), 1) if observed else None
            ),
        }

    def matrix(
        self, include_unobserved: bool = True, include_subtechniques: bool = True
    ) -> list[dict[str, Any]]:
        out = []
        for tactic in self.catalog.tactics:
            rows = []
            counts = {"covered": 0, "gap": 0, "unobserved": 0, "partial": 0}
            for s in sorted(self.states.values(), key=lambda s: s.technique.id):
                if tactic.shortname not in s.technique.tactics:
                    continue
                counts[s.status] += 1
                if s.coverage == "partial":
                    counts["partial"] += 1
                if not include_subtechniques and s.technique.is_subtechnique:
                    continue
                if not include_unobserved and s.status == "unobserved" and s.coverage == "none":
                    continue
                rows.append(s.as_dict(self.catalog))
            out.append(
                {
                    "tactic": {"id": tactic.id, "shortname": tactic.shortname, "name": tactic.name},
                    "counts": counts,
                    "techniques": rows,
                }
            )
        return out

    def as_dict(
        self, include_unobserved: bool = True, include_subtechniques: bool = True
    ) -> dict[str, Any]:
        gaps = self.gaps()
        return {
            "attack": {
                "domain": self.catalog.domain,
                "version": self.catalog.version,
                "source": self.catalog.source,
            },
            "summary": self.summary(),
            "gaps": [{"rank": n, **s.as_dict(self.catalog)} for n, s in enumerate(gaps, start=1)],
            "matrix": self.matrix(include_unobserved, include_subtechniques),
            "unknown_techniques": {
                "declared": self.unknown_declared,
                "observed": self.unknown_observed,
            },
        }


def _place(catalog: AttackCatalog, technique_id: str) -> str | None:
    """The catalog technique an id maps to (a missing sub-technique maps to its parent)."""
    if technique_id in catalog.techniques:
        return technique_id
    parent = parent_of(technique_id)
    if parent and parent in catalog.techniques:
        return parent
    return None


def compute(
    catalog: AttackCatalog,
    declared: list[Declared],
    observations: list[Observation],
) -> CoverageReport:
    states = {tid: TechniqueState(t) for tid, t in catalog.techniques.items()}
    unknown_declared: list[str] = []
    unknown_observed: list[str] = []

    direct: dict[str, list[Declared]] = defaultdict(list)
    for d in declared:
        if d.technique_id in states:
            direct[d.technique_id].append(d)
        elif parent_of(d.technique_id) in states:
            # a sub-technique the catalog does not list: partial coverage of its parent
            direct.setdefault(d.technique_id, []).append(d)
        else:
            unknown_declared.append(d.technique_id)

    def _by(d: Declared, via: str | None = None) -> dict[str, str]:
        out = {"source": d.source, "rule_name": d.rule_name, "technique_id": d.technique_id}
        if via:
            out["via"] = via
        return out

    for tid, items in direct.items():
        if tid in states:
            st = states[tid]
            st.coverage = "full"
            st.covered_by += [_by(d) for d in items]
            # a parent's detection covers its sub-techniques
            for sub in catalog.subtechniques(tid):
                states[sub].coverage = "full"
                states[sub].covered_by += [_by(d, via="parent") for d in items]
        parent = parent_of(tid)
        if parent and parent in states and states[parent].coverage != "full":
            ps = states[parent]
            ps.coverage = "partial"
            ps.covered_by += [_by(d, via="subtechnique") for d in items]

    for o in observations:
        tid = _place(catalog, o.technique_id)
        if tid is None:
            unknown_observed.append(o.technique_id)
            continue
        st = states[tid]
        st.observations += o.count
        st.sources[o.kind] = st.sources.get(o.kind, 0) + o.count
        st.score += o.score
        if o.finding_id:
            st.finding_ids.add(o.finding_id)
        if o.risk is not None:
            st.max_risk = max(st.max_risk or 0, o.risk)

    return CoverageReport(
        catalog,
        states,
        sorted(set(unknown_declared)),
        sorted(set(unknown_observed)),
    )


def navigator_layer(
    report: CoverageReport,
    name: str = "KOOPA ATT&CK coverage",
    description: str = "",
    include_unobserved_partial: bool = True,
) -> dict[str, Any]:
    """An ATT&CK Navigator layer (format 4.5): covered green, gaps orange (score = priority)."""
    gaps = report.gaps()
    top = max((s.score for s in gaps), default=0.0)
    techniques = []
    for s in sorted(report.states.values(), key=lambda s: s.technique.id):
        status = s.status
        if status == "unobserved" and not (include_unobserved_partial and s.coverage == "partial"):
            continue
        color = COLORS["partial"] if status == "unobserved" else COLORS[status]
        score = 0
        if status == "gap":
            score = max(1, round(100 * math.log1p(s.score) / math.log1p(top))) if top else 1
        comment = {
            "covered": "Covered by: "
            + "; ".join(sorted({c["rule_name"] or c["source"] for c in s.covered_by})),
            "gap": f"Gap: observed {s.observations}x"
            + (f", max finding risk {s.max_risk}" if s.max_risk is not None else ""),
            "unobserved": "Partially covered (sub-techniques), not observed",
        }[status]
        if status == "gap" and s.coverage == "partial":
            comment += " (partially covered by sub-techniques)"
        metadata = [
            {"name": "status", "value": status},
            {"name": "coverage", "value": s.coverage},
            {"name": "observations", "value": str(s.observations)},
        ]
        if s.max_risk is not None:
            metadata.append({"name": "max_risk", "value": str(s.max_risk)})
        techniques.append(
            {
                "techniqueID": s.technique.id,
                "score": score,
                "color": color,
                "comment": comment,
                "enabled": True,
                "metadata": metadata,
                "links": [],
                "showSubtechniques": False,
            }
        )
    # expand a parent whose sub-techniques carry information
    with_info = {t["techniqueID"] for t in techniques}
    for t in techniques:
        if any(sub in with_info for sub in report.catalog.subtechniques(t["techniqueID"])):
            t["showSubtechniques"] = True
    parents = {parent_of(x) for x in with_info if parent_of(x)}
    for p in sorted(parents - with_info):
        if p in report.catalog.techniques:
            techniques.append(
                {
                    "techniqueID": p,
                    "enabled": True,
                    "metadata": [],
                    "links": [],
                    "showSubtechniques": True,
                }
            )
    summary = report.summary()
    return {
        "name": name,
        "versions": {
            "attack": (report.catalog.version or "16").split(".")[0],
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_VERSION,
        },
        "domain": report.catalog.domain,
        "description": description
        or (
            f"Covered {summary['covered']}, gaps {summary['gaps']}, observed "
            f"{summary['observed']} of {summary['techniques']} techniques."
        ),
        "filters": {"platforms": ["Windows", "Linux", "macOS", "Network", "PRE", "Office Suite",
                                  "Identity Provider", "SaaS", "IaaS", "Containers"]},
        "sorting": 3,  # by score, descending
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
            "expandedSubtechniques": "annotated",
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#fee6ce", "#e6550d"], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Covered by tenant detections", "color": COLORS["covered"]},
            {"label": "Gap: observed, not covered", "color": COLORS["gap"]},
            {"label": "Partially covered", "color": COLORS["partial"]},
        ],
        "metadata": [{"name": k, "value": str(v)} for k, v in summary.items()],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }  # fmt: skip
