"""AI Analyst API: auth rules, configuration errors and the Ask tool loop (FakeProvider)."""

import uuid

import pytest

from koopa.core.models.enums import Role
from koopa.modules.analyst.agent import FINAL_TURN_NOTE
from koopa.modules.analyst.api import get_llm_provider, get_settings
from koopa.modules.analyst.llm import FakeProvider, LLMError, LLMRequest, LLMResponse, Usage
from koopa.modules.analyst.llm import tool_results as results_of
from koopa.modules.analyst.settings import AnalystSettings, get_analyst_settings

ASSETS = [
    {"type": "domain", "value": "meezanbank.com", "criticality": 5},
    {"type": "brand", "value": "Meezan Bank", "attributes": {"aliases": ["Meezan"]}},
]


def phishing(domain: str, ip: str = "203.0.113.10", **extra):
    return {
        "source": "test",
        "module": "brand",
        "category": "phishing-site",
        "observables": [
            {"type": "url", "value": f"https://{domain}/login"},
            {"type": "ipv4-addr", "value": ip},
        ],
        "signals": {"live": True, "credential_harvesting": True},
        **extra,
    }


async def seed(client, *domains: str, ip: str = "203.0.113.10") -> list[dict]:
    """Assets + one phishing finding per domain; returns the pipeline results."""
    for a in ASSETS:
        assert (await client.post("/v1/assets", json=a)).status_code == 201
    events = [phishing(d, ip) for d in domains]
    r = await client.post("/v1/events?mode=sync", json=events)
    assert r.status_code == 202, r.text
    out = r.json()
    assert all(x["finding_id"] for x in out), out
    return out


@pytest.fixture
def use_provider(app):
    """Install a provider (or None) and analyst settings for the app under test."""

    def install(provider, **settings):
        app.dependency_overrides[get_llm_provider] = lambda: provider
        if settings:
            s = AnalystSettings(**settings)
            app.dependency_overrides[get_settings] = lambda: s
        return provider

    yield install
    app.dependency_overrides.clear()


@pytest.fixture
def no_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("KOOPA_ANTHROPIC_API_KEY", raising=False)
    get_analyst_settings.cache_clear()
    yield
    get_analyst_settings.cache_clear()


# ---------------------------------------------------------------- auth and configuration


async def test_auth_rules(app, client, make_client, use_provider):
    from httpx import ASGITransport, AsyncClient

    use_provider(FakeProvider([FakeProvider.text("ok")] * 5))
    viewer = await make_client(Role.VIEWER, slug=client.slug)
    analyst = await make_client(Role.ANALYST, slug=client.slug)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as anon:
        for method, path, body in (
            ("post", "/v1/analyst/ask", {"question": "anything new?"}),
            ("post", "/v1/analyst/briefing", {}),
            ("post", "/v1/analyst/reports", {"text": "evil.top"}),
            ("get", "/v1/analyst/stix?case_id=" + str(uuid.uuid4()), None),
            ("get", "/v1/analyst/status", None),
        ):
            kwargs = {"json": body} if body is not None else {}
            assert (await getattr(anon, method)(path, **kwargs)).status_code == 401

    # viewer: ask, briefing, export, status; not report submission
    assert (
        await viewer.post("/v1/analyst/ask", json={"question": "what is new?"})
    ).status_code == 200
    assert (await viewer.post("/v1/analyst/briefing", json={"days": 7})).status_code == 200
    assert (await viewer.get("/v1/analyst/status")).status_code == 200
    r = await viewer.get(f"/v1/analyst/stix?case_id={uuid.uuid4()}")
    assert r.status_code == 404  # authorised, but no such case
    r = await viewer.post("/v1/analyst/reports", json={"text": "evil.top", "enrich": False})
    assert r.status_code == 403
    r = await analyst.post("/v1/analyst/reports", json={"text": "evil.top", "enrich": False})
    assert r.status_code == 200


async def test_without_key_ask_is_503_and_rest_works(app, client, no_key):
    r = await client.post("/v1/analyst/ask", json={"question": "who targeted us this week?"})
    assert r.status_code == 503
    assert "KOOPA_ANTHROPIC_API_KEY" in r.json()["detail"]

    status = (await client.get("/v1/analyst/status")).json()
    assert status["llm"] == {"configured": False, "provider": None, "model": None}

    r = await client.post("/v1/analyst/reports", json={"text": "C2 at evil[.]top"})
    assert r.status_code == 200
    body = r.json()
    assert body["llm"] == {"used": False, "reason": "no LLM configured"}
    assert body["enrichment"] is None and body["iocs"][0]["value"] == "evil.top"

    r = await client.post("/v1/analyst/briefing", json={"days": 7})
    assert r.status_code == 200 and r.json()["narrative"] is None


async def test_ask_validation_and_provider_errors(client, use_provider):
    use_provider(FakeProvider([LLMError("could not reach the LLM provider", retryable=True)]))
    r = await client.post("/v1/analyst/ask", json={"question": "x"})
    assert r.status_code == 422  # too short
    r = await client.post("/v1/analyst/ask", json={"question": "what is open?"})
    assert r.status_code == 503 and "could not reach" in r.json()["detail"]

    use_provider(FakeProvider(), question_max_chars=100)
    r = await client.post("/v1/analyst/ask", json={"question": "why? " * 50})
    assert r.status_code == 422


# ---------------------------------------------------------------- ask: the tool loop


async def test_ask_calls_tools_and_cites_tenant_data(client, other_client, use_provider):
    mine = await seed(client, "meezanbank-secure.top", "meezan-verify.xyz")
    theirs = await seed(other_client, "meezan-login.top", ip="203.0.113.99")
    my_ids = {x["finding_id"] for x in mine}
    their_id = theirs[0]["finding_id"]
    invented = str(uuid.uuid4())

    def pick_top(req: LLMRequest) -> LLMResponse:
        [res] = results_of(req)
        top = res["result"]["findings"][0]
        return FakeProvider.tools(
            ("get_finding", {"finding_id": top["id"]}),
            ("get_finding", {"finding_id": their_id}),  # another tenant's finding
        )

    def answer(req: LLMRequest) -> LLMResponse:
        detail, foreign = results_of(req)
        assert foreign["error"] and "not found" in foreign["result"]["error"]
        ip = next(e for e in detail["result"]["entities"] if e["type"] == "ipv4-addr")
        return FakeProvider.text(
            f"The top risk is {detail['result']['title']} [finding:{detail['result']['id']}], "
            f"hosted on {ip['value']} [entity:{ip['id']}]. "
            f"Also [finding:{their_id}] and [entity:{invented}]."
        )

    fake = use_provider(
        FakeProvider(
            [FakeProvider.tools(("search_findings", {"status": "open"})), pick_top, answer]
        )
    )
    r = await client.post("/v1/analyst/ask", json={"question": "What is our top phishing risk?"})
    assert r.status_code == 200, r.text
    body = r.json()

    # the loop ran: search → 2× get_finding → answer
    assert [c["name"] for c in body["tool_calls"]] == [
        "search_findings",
        "get_finding",
        "get_finding",
    ]
    assert [c["ok"] for c in body["tool_calls"]] == [True, True, False]
    assert body["iterations"] == 3 and body["stop_reason"] == "end_turn"
    assert body["usage"]["input_tokens"] == 30

    # tool results contained only this tenant's findings
    [search] = results_of(fake.requests[1])
    assert {f["id"] for f in search["result"]["findings"]} == my_ids
    assert "meezan-login.top" not in str([r.messages for r in fake.requests])

    # citations: only IDs the tools returned for this tenant
    cited = {(c["type"], c["id"]) for c in body["citations"]}
    assert len(cited) == 2
    [(kind, fid)] = [c for c in cited if c[0] == "finding"]
    assert fid in my_ids
    assert any(k == "entity" for k, _ in cited)
    assert set(body["unverified_citations"]) == {f"finding:{their_id}", f"entity:{invented}"}
    labels = {c["id"]: c["label"] for c in body["citations"]}
    assert labels[fid].startswith("Phishing site")

    # the system prompt and tool definitions are stable across turns (prompt caching)
    assert len({r.system for r in fake.requests}) == 1
    assert all(
        [t.name for t in r.tools] == [t.name for t in fake.requests[0].tools] for r in fake.requests
    )


async def test_ask_graph_tools(client, use_provider):
    [res] = await seed(client, "meezanbank-secure.top")

    def expand(req):
        [ent] = results_of(req)
        url = next(e for e in ent["result"]["entities"] if e["type"] == "domain-name")
        assert url["finding_ids"] == [res["finding_id"]]
        return FakeProvider.tools(
            ("expand_entity", {"entity_id": url["id"], "depth": 2}),
            ("list_clusters", {"min_size": 2}),
            ("list_cases", {}),
            ("no_such_tool", {}),
            ("search_findings", {"limit": "many"}),
        )

    def answer(req):
        exp, clusters, cases, unknown, invalid = results_of(req)
        types = {n["type"] for n in exp["result"]["nodes"]}
        assert {"domain-name", "url", "ipv4-addr"} <= types
        assert clusters["result"]["clusters"][0]["size"] >= 2
        assert cases["result"] == {"total": 0, "cases": []}
        assert unknown["error"] and invalid["error"]
        # finding IDs seen only inside graph results are citable too
        return FakeProvider.text(f"Linked to [finding:{res['finding_id']}].")

    use_provider(
        FakeProvider(
            [
                FakeProvider.tools(("search_entities", {"query": "meezanbank-secure"})),
                expand,
                answer,
            ]
        )
    )
    body = (await client.post("/v1/analyst/ask", json={"question": "what is linked?"})).json()
    assert body["citations"] == [
        {"type": "finding", "id": res["finding_id"], "label": body["citations"][0]["label"]}
    ]
    assert body["citations"][0]["label"].startswith("Phishing site")
    assert body["unverified_citations"] == []


async def test_ask_iteration_bound(client, use_provider):
    def always_tools(req):
        return FakeProvider.tools(("list_cases", {}), text="still looking")

    fake = use_provider(
        FakeProvider([always_tools, always_tools, always_tools]), max_tool_iterations=2
    )
    body = (await client.post("/v1/analyst/ask", json={"question": "loop forever"})).json()
    assert len(fake.requests) == 2 and body["iterations"] == 2
    assert [r.allow_tools for r in fake.requests] == [True, False]
    last_user = fake.requests[1].messages[-1]["content"]
    assert last_user[-1] == {"type": "text", "text": FINAL_TURN_NOTE}
    assert body["answer"] == "still looking"


async def test_ask_token_budget(client, use_provider):
    big = LLMResponse(
        text="",
        tool_calls=FakeProvider.tools(("list_cases", {})).tool_calls,
        stop_reason="tool_use",
        usage=Usage(input_tokens=1500, output_tokens=100),
    )
    fake = use_provider(
        FakeProvider([big, FakeProvider.text("Nothing found.")]), max_total_tokens=1_000
    )
    body = (await client.post("/v1/analyst/ask", json={"question": "anything?"})).json()
    assert len(fake.requests) == 2 and fake.requests[1].allow_tools is False
    assert body["truncated"] is True and body["answer"] == "Nothing found."


async def test_ask_max_tokens_stop(client, use_provider):
    cut = LLMResponse(text="Partial answer", stop_reason="max_tokens", usage=Usage(10, 10))
    use_provider(FakeProvider([cut]))
    body = (await client.post("/v1/analyst/ask", json={"question": "long answer please"})).json()
    assert body["truncated"] is True and body["answer"] == "Partial answer"
