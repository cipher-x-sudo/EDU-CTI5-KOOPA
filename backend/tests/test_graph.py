import uuid

from koopa.core.graph.graph import Edge, Graph, Node


def build(edges, weights=None):
    g = Graph()
    ids = {}
    for a, b in edges:
        for n in (a, b):
            if n not in ids:
                ids[n] = uuid.uuid4()
                g.add_node(Node(ids[n], "domain-name", n))
    for (a, b), w in zip(edges, weights or [0.9] * len(edges), strict=True):
        g.add_edge(Edge(ids[a], ids[b], "related-to", w))
    return g, ids


def test_clusters_by_weight():
    g, ids = build([("a", "b"), ("b", "c"), ("d", "e"), ("c", "d")], [0.9, 0.9, 0.9, 0.2])
    clusters = g.clusters(min_weight=0.6, min_size=2)
    sets = sorted(sorted(g.nodes[n].value for n in c) for c in clusters)
    assert sets == [["a", "b", "c"], ["d", "e"]]


def test_hubs_do_not_merge_clusters():
    edges = [(f"site{i}", "cdn") for i in range(10)]
    g, _ = build(edges)
    assert g.clusters(min_weight=0.5, min_size=2, max_hub_degree=5) == []


def test_expand_and_path():
    g, ids = build([("a", "b"), ("b", "c"), ("c", "d")])
    assert {n.value for n in g.expand(ids["a"], depth=2).nodes.values()} == {"a", "b", "c"}
    path = g.shortest_path(ids["a"], ids["d"])
    assert [g.nodes[p].value for p in path] == ["a", "b", "c", "d"]
    assert g.shortest_path(ids["a"], uuid.uuid4()) == []


def test_public_platforms_do_not_form_campaigns():
    g, _ = build(
        [
            ("t.me/a", "t.me"),
            ("t.me/b", "t.me"),
            ("evil.top/x", "evil.top"),
            ("evil.top/y", "evil.top"),
        ]
    )
    clusters = g.clusters(min_weight=0.5, min_size=2)
    assert [sorted(g.nodes[n].value for n in c) for c in clusters] == [
        ["evil.top", "evil.top/x", "evil.top/y"]
    ]
