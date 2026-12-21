"""In-memory weighted graph for correlation analytics.

The graph is loaded from the ``entities`` and ``relationships`` tables of one tenant
(PostgreSQL stays the source of truth) and supports neighbourhood expansion,
weighted clustering and shortest paths between two entities.
"""

import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.core.models import Entity, Relationship

# Public platforms host unrelated content from everyone; links sharing one are not a campaign.
PUBLIC_PLATFORMS = frozenset(
    {
        "t.me",
        "telegram.me",
        "telegram.org",
        "whatsapp.com",
        "facebook.com",
        "fb.com",
        "instagram.com",
        "x.com",
        "twitter.com",
        "linkedin.com",
        "youtube.com",
        "youtu.be",
        "tiktok.com",
        "reddit.com",
        "medium.com",
        "scribd.com",
        "pastebin.com",
        "github.com",
        "google.com",
        "change.org",
        "wikipedia.org",
        "play.google.com",
        "apps.apple.com",
    }
)


def is_public_platform(node: "Node") -> bool:
    if node.type != "domain-name":
        return False
    v = node.value.lower().rstrip(".")
    return any(v == p or v.endswith("." + p) for p in PUBLIC_PLATFORMS)


@dataclass
class Node:
    id: uuid.UUID
    type: str
    value: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass
class Edge:
    source: uuid.UUID
    target: uuid.UUID
    type: str
    weight: float
    count: int = 1


class UnionFind:
    def __init__(self) -> None:
        self.parent: dict[uuid.UUID, uuid.UUID] = {}
        self.size: dict[uuid.UUID, int] = {}

    def add(self, x: uuid.UUID) -> None:
        if x not in self.parent:
            self.parent[x] = x
            self.size[x] = 1

    def find(self, x: uuid.UUID) -> uuid.UUID:
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:  # path compression
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: uuid.UUID, b: uuid.UUID) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.size[ra] < self.size[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        self.size[ra] += self.size[rb]


class Graph:
    """Undirected view of the (directed) relationship graph."""

    def __init__(self) -> None:
        self.nodes: dict[uuid.UUID, Node] = {}
        self.edges: list[Edge] = []
        self._adj: dict[uuid.UUID, dict[uuid.UUID, Edge]] = {}

    def add_node(self, node: Node) -> None:
        self.nodes[node.id] = node
        self._adj.setdefault(node.id, {})

    def add_edge(self, edge: Edge) -> None:
        if edge.source not in self.nodes or edge.target not in self.nodes:
            return
        self.edges.append(edge)
        for a, b in ((edge.source, edge.target), (edge.target, edge.source)):
            current = self._adj[a].get(b)
            if current is None or edge.weight > current.weight:
                self._adj[a][b] = edge

    def neighbors(self, node_id: uuid.UUID) -> dict[uuid.UUID, Edge]:
        return self._adj.get(node_id, {})

    def degree(self, node_id: uuid.UUID) -> int:
        return len(self._adj.get(node_id, {}))

    def expand(self, start: uuid.UUID, depth: int = 2, max_nodes: int = 500) -> "Graph":
        """Breadth-first neighbourhood of ``start`` up to ``depth`` hops."""
        sub = Graph()
        if start not in self.nodes:
            return sub
        seen = {start}
        queue = deque([(start, 0)])
        while queue and len(seen) < max_nodes:
            node, d = queue.popleft()
            if d == depth:
                continue
            for nb in self.neighbors(node):
                if nb not in seen and len(seen) < max_nodes:
                    seen.add(nb)
                    queue.append((nb, d + 1))
        for n in seen:
            sub.add_node(self.nodes[n])
        for e in self.edges:
            if e.source in seen and e.target in seen:
                sub.add_edge(e)
        return sub

    def shortest_path(self, a: uuid.UUID, b: uuid.UUID, max_depth: int = 6) -> list[uuid.UUID]:
        """Fewest-hop path between two entities, or [] if none within ``max_depth``."""
        if a not in self.nodes or b not in self.nodes:
            return []
        prev: dict[uuid.UUID, uuid.UUID | None] = {a: None}
        queue = deque([(a, 0)])
        while queue:
            node, d = queue.popleft()
            if node == b:
                path = [b]
                while prev[path[-1]] is not None:
                    path.append(prev[path[-1]])  # type: ignore[arg-type]
                return path[::-1]
            if d == max_depth:
                continue
            for nb in self.neighbors(node):
                if nb not in prev:
                    prev[nb] = node
                    queue.append((nb, d + 1))
        return []

    def clusters(
        self, min_weight: float = 0.6, min_size: int = 2, max_hub_degree: int = 200
    ) -> list[list[uuid.UUID]]:
        """Group entities joined by strong edges (weight ≥ ``min_weight``).

        Hubs with very high degree (shared CDNs, big hosters, public resolvers) and public
        platforms (t.me, Scribd, Facebook…) would merge unrelated campaigns, so edges through
        them are ignored.
        """
        uf = UnionFind()
        for n in self.nodes:
            uf.add(n)
        for e in self.edges:
            if e.weight < min_weight:
                continue
            if self.degree(e.source) > max_hub_degree or self.degree(e.target) > max_hub_degree:
                continue
            if is_public_platform(self.nodes[e.source]) or is_public_platform(self.nodes[e.target]):
                continue
            uf.union(e.source, e.target)
        groups: dict[uuid.UUID, list[uuid.UUID]] = {}
        for n in self.nodes:
            groups.setdefault(uf.find(n), []).append(n)
        out = [g for g in groups.values() if len(g) >= min_size]
        return sorted(out, key=len, reverse=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [
                {"id": str(n.id), "type": n.type, "value": n.value} for n in self.nodes.values()
            ],
            "edges": [
                {
                    "source": str(e.source),
                    "target": str(e.target),
                    "type": e.type,
                    "weight": e.weight,
                    "count": e.count,
                }
                for e in self.edges
            ],
        }


async def load_graph(session: AsyncSession, limit: int = 200_000) -> Graph:
    """Load the current tenant's graph (the session's RLS scope decides the tenant)."""
    g = Graph()
    for e in (await session.execute(select(Entity).limit(limit))).scalars():
        g.add_node(Node(e.id, e.type, e.value, e.attributes or {}))
    for r in (await session.execute(select(Relationship).limit(limit * 4))).scalars():
        g.add_edge(Edge(r.source_id, r.target_id, r.type, r.weight, r.count))
    return g
