"""Tools the AI analyst may call. All of them are read-only and tenant-scoped.

``AnalystTools`` runs a tool call against the caller's tenant session and records every
finding, entity and case ID it returned in an ``Evidence`` registry. The ask loop only
accepts citations of IDs in that registry, so the model cannot cite data it never saw.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.models.enums import CaseStatus, EntityType, FindingStatus, Module, Severity
from koopa.modules.analyst import queries
from koopa.modules.analyst.llm import ToolSpec

EvidenceKind = Literal["finding", "entity", "case"]


@dataclass
class Evidence:
    """IDs the tools returned during one request, with a human-readable label."""

    items: dict[str, tuple[EvidenceKind, str]] = field(default_factory=dict)

    def add(self, kind: EvidenceKind, id_: str, label: str) -> None:
        current = self.items.get(id_)
        if current is None or (not current[1] and label):
            self.items[id_] = (kind, label)

    def get(self, id_: str) -> tuple[EvidenceKind, str] | None:
        return self.items.get(id_)

    def ids(self, kind: EvidenceKind | None = None) -> set[str]:
        return {i for i, (k, _) in self.items.items() if kind is None or k == kind}


# ---------------------------------------------------------------- input models


FINDING_STATUS_FILTER = ("open", *[s.value for s in FindingStatus])


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SearchFindingsIn(_In):
    query: str | None = Field(default=None, max_length=200)
    module: Module | None = None
    severity: Severity | None = None
    status: str | None = None
    min_risk: int = 0
    since_days: int | None = None
    limit: int = 20

    @field_validator("status")
    @classmethod
    def _status(cls, v: str | None) -> str | None:
        if v is not None and v not in FINDING_STATUS_FILTER:
            raise ValueError(f"must be one of {', '.join(FINDING_STATUS_FILTER)}")
        return v

    @field_validator("min_risk")
    @classmethod
    def _risk(cls, v: int) -> int:
        return max(0, min(100, v))

    @field_validator("since_days")
    @classmethod
    def _days(cls, v: int | None) -> int | None:
        return None if v is None or v <= 0 else min(v, 3650)

    @field_validator("limit")
    @classmethod
    def _limit(cls, v: int) -> int:
        return max(1, min(50, v))


class GetFindingIn(_In):
    finding_id: uuid.UUID


class SearchEntitiesIn(_In):
    query: str | None = Field(default=None, max_length=200)
    type: EntityType | None = None
    limit: int = 20

    @field_validator("limit")
    @classmethod
    def _limit(cls, v: int) -> int:
        return max(1, min(50, v))


class ExpandEntityIn(_In):
    entity_id: uuid.UUID
    depth: int = 1
    max_nodes: int = 40

    @field_validator("depth")
    @classmethod
    def _depth(cls, v: int) -> int:
        return max(1, min(2, v))

    @field_validator("max_nodes")
    @classmethod
    def _nodes(cls, v: int) -> int:
        return max(2, min(100, v))


class ListClustersIn(_In):
    min_size: int = 3
    limit: int = 10

    @field_validator("min_size")
    @classmethod
    def _size(cls, v: int) -> int:
        return max(2, min(100, v))

    @field_validator("limit")
    @classmethod
    def _limit(cls, v: int) -> int:
        return max(1, min(25, v))


class ListCasesIn(_In):
    status: CaseStatus | None = None
    limit: int = 20

    @field_validator("limit")
    @classmethod
    def _limit(cls, v: int) -> int:
        return max(1, min(50, v))


# ---------------------------------------------------------------- tool definitions
# Schemas are written by hand (stable, deterministic order for prompt caching). Bounds are
# described in text and enforced server-side by the input models above.


def _enum(values: list[str] | tuple[str, ...]) -> dict[str, Any]:
    return {"type": "string", "enum": list(values)}


TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="search_findings",
        description=(
            "Search the organisation's findings (detected threats: phishing sites, lookalike "
            "domains, leaked credentials, scam numbers, threat-report IOCs, ...). Results are "
            "sorted by risk score (0-100), highest first. Use status 'open' for findings that "
            "are not resolved. Returns finding summaries with their IDs; call get_finding for "
            "details and evidence."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Text to look for in title, description or category.",
                },
                "module": _enum([m.value for m in Module]),
                "severity": _enum([s.value for s in Severity]),
                "status": _enum(FINDING_STATUS_FILTER),
                "min_risk": {"type": "integer", "description": "Minimum risk score, 0-100."},
                "since_days": {
                    "type": "integer",
                    "description": "Only findings seen in the last N days.",
                },
                "limit": {"type": "integer", "description": "Maximum results, 1-50."},
            },
            "required": [],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="get_finding",
        description=(
            "Get one finding by ID: description, risk factors, asset match, evidence, the "
            "entities (domains, URLs, IPs, ...) it involves and the links between them."
        ),
        input_schema={
            "type": "object",
            "properties": {"finding_id": {"type": "string", "description": "Finding UUID."}},
            "required": ["finding_id"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="search_entities",
        description=(
            "Search graph entities (observables such as domain-name, url, ipv4-addr, "
            "email-addr, file hashes, phone numbers; and threat-actor, malware, "
            "attack-pattern, vulnerability) by value substring and/or type. Each result "
            "lists the IDs of findings that involve it."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Substring of the value."},
                "type": _enum([t.value for t in EntityType]),
                "limit": {"type": "integer", "description": "Maximum results, 1-50."},
            },
            "required": [],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="expand_entity",
        description=(
            "Explore the intelligence graph around an entity: its neighbours within 1-2 hops "
            "(shared IPs, hosting, certificates, co-occurring indicators) and the findings "
            "that involve each neighbour. Use it to pivot and to find related infrastructure."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "entity_id": {"type": "string", "description": "Entity UUID."},
                "depth": {"type": "integer", "description": "Hops, 1 or 2."},
                "max_nodes": {"type": "integer", "description": "Maximum nodes, 2-100."},
            },
            "required": ["entity_id"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="list_clusters",
        description=(
            "List clusters of strongly linked entities: candidate campaigns or actor "
            "infrastructure, largest first, with their entities and related finding IDs."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "min_size": {"type": "integer", "description": "Minimum entities, 2-100."},
                "limit": {"type": "integer", "description": "Maximum clusters, 1-25."},
            },
            "required": [],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="list_cases",
        description="List investigation cases (newest first) with status, severity and size.",
        input_schema={
            "type": "object",
            "properties": {
                "status": _enum([s.value for s in CaseStatus]),
                "limit": {"type": "integer", "description": "Maximum results, 1-50."},
            },
            "required": [],
            "additionalProperties": False,
        },
    ),
]
TOOL_NAMES = [t.name for t in TOOLS]


class ToolError(Exception):
    pass


class AnalystTools:
    """Executes tool calls for one request against one tenant session."""

    def __init__(self, session: AsyncSession, max_chars: int = 20_000) -> None:
        self.session = session
        self.graphs = queries.GraphCache(session)
        self.evidence = Evidence()
        self.max_chars = max_chars

    async def run(self, name: str, raw_input: dict[str, Any]) -> tuple[str, bool]:
        """Run a tool; returns (JSON text for the model, is_error)."""
        handler = getattr(self, f"_t_{name}", None)
        if name not in TOOL_NAMES or handler is None:
            return json.dumps({"error": f"unknown tool {name!r}"}), True
        try:
            result = await handler(raw_input or {})
        except ValidationError as exc:
            msgs = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
            return json.dumps({"error": f"invalid input: {msgs}"}), True
        except ToolError as exc:
            return json.dumps({"error": str(exc)}), True
        return self._dump(result), False

    def _dump(self, result: Any) -> str:
        text = json.dumps(result, default=str, ensure_ascii=False)
        if len(text) <= self.max_chars:
            return text
        # too large: drop list items from the end until it fits, and say so
        if isinstance(result, dict):
            for key in ("findings", "entities", "nodes", "edges", "clusters", "cases"):
                items = result.get(key)
                while isinstance(items, list) and items and len(text) > self.max_chars:
                    items.pop()
                    result["truncated"] = True
                    text = json.dumps(result, default=str, ensure_ascii=False)
        return text[: self.max_chars]

    # ------------------------------------------------------------ evidence bookkeeping

    def _finding(self, f: dict[str, Any]) -> None:
        self.evidence.add("finding", f["id"], f.get("title") or f["id"])

    def _entity(self, e: dict[str, Any]) -> None:
        self.evidence.add("entity", e["id"], f"{e.get('type')}: {e.get('value')}")

    # ------------------------------------------------------------ tools

    async def _t_search_findings(self, raw: dict[str, Any]) -> dict[str, Any]:
        a = SearchFindingsIn.model_validate(raw)
        out = await queries.search_findings(
            self.session,
            query=a.query or None,
            module=a.module.value if a.module else None,
            severity=a.severity.value if a.severity else None,
            status=a.status,
            min_risk=a.min_risk,
            since_days=a.since_days,
            limit=a.limit,
        )
        for f in out["findings"]:
            self._finding(f)
        return out

    async def _t_get_finding(self, raw: dict[str, Any]) -> dict[str, Any]:
        a = GetFindingIn.model_validate(raw)
        out = await queries.get_finding(self.session, a.finding_id)
        if out is None:
            raise ToolError(f"finding {a.finding_id} not found")
        self._finding(out)
        for e in out["entities"]:
            self._entity(e)
        return out

    async def _t_search_entities(self, raw: dict[str, Any]) -> dict[str, Any]:
        a = SearchEntitiesIn.model_validate(raw)
        out = await queries.search_entities(
            self.session,
            query=a.query or None,
            type=a.type.value if a.type else None,
            limit=a.limit,
        )
        for e in out["entities"]:
            self._entity(e)
            for fid in e["finding_ids"]:
                self.evidence.add("finding", fid, "")
        return out

    async def _t_expand_entity(self, raw: dict[str, Any]) -> dict[str, Any]:
        a = ExpandEntityIn.model_validate(raw)
        out = await queries.expand_entity(self.graphs, a.entity_id, a.depth, a.max_nodes)
        if out is None:
            raise ToolError(f"entity {a.entity_id} not found")
        for n in out["nodes"]:
            self._entity(n)
            for fid in n["finding_ids"]:
                self.evidence.add("finding", fid, "")
        return out

    async def _t_list_clusters(self, raw: dict[str, Any]) -> dict[str, Any]:
        a = ListClustersIn.model_validate(raw)
        out = await queries.clusters(self.graphs, min_size=a.min_size, limit=a.limit)
        for c in out:
            for e in c["entities"]:
                self._entity(e)
            for fid in c["finding_ids"]:
                self.evidence.add("finding", fid, "")
        return {"clusters": out}

    async def _t_list_cases(self, raw: dict[str, Any]) -> dict[str, Any]:
        a = ListCasesIn.model_validate(raw)
        out = await queries.list_cases(
            self.session, status=a.status.value if a.status else None, limit=a.limit
        )
        for c in out["cases"]:
            self.evidence.add("case", c["id"], c["title"])
        return out
