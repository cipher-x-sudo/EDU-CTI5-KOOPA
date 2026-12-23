"""Cortex enrichment: runs the org's analyzers for the type, two flags needed to score."""

import json

import httpx
import pytest

from koopa.modules.triage import enrich
from koopa.modules.triage.collectors import reputation_verdict
from koopa.modules.triage.settings import TriageSettings


def _settings(**kw):
    return TriageSettings(
        **{"cortex_url": "http://cortex.test/", "cortex_api_key": "k", "cortex_wait": 5, **kw}
    )


def _cortex(levels: dict[str, list[str] | Exception | str]):
    """Fake Cortex: name -> taxonomy levels, an exception (run fails) or "failed" (job fails)."""
    names = list(levels)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer k"
        path = request.url.path
        if path == "/api/analyzer/type/domain":
            return httpx.Response(200, json=[{"id": f"id-{n}", "name": n} for n in names])
        if path.endswith("/run"):
            name = path.split("/")[3].removeprefix("id-")
            body = json.loads(request.content)
            assert (body["data"], body["dataType"]) == ("evil.example", "domain")
            if isinstance(levels[name], Exception):
                return httpx.Response(500)
            return httpx.Response(200, json={"id": f"job-{name}"})
        if path.endswith("/waitreport"):
            name = path.split("/")[3].removeprefix("job-")
            if levels[name] == "failed":
                return httpx.Response(200, json={"status": "Failure", "errorMessage": "boom"})
            tax = [{"level": lv, "namespace": name} for lv in levels[name]]
            return httpx.Response(
                200, json={"status": "Success", "report": {"summary": {"taxonomies": tax}}}
            )
        return httpx.Response(404)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_cortex_not_configured():
    res = await enrich.cortex_lookup("x.example", "domain", settings=TriageSettings(cortex_url=""))
    assert res.status == "not_configured"


@pytest.mark.parametrize(
    ("levels", "status", "verdict"),
    [
        ({"A": ["malicious"], "B": ["malicious", "info"], "C": ["safe"]}, "ok", "malicious"),
        ({"A": ["suspicious"], "B": ["malicious"]}, "ok", "suspicious"),
        ({"A": ["malicious"], "B": ["safe"], "C": RuntimeError()}, "no_result", "clean"),
        ({"A": ["malicious"], "B": "failed"}, "no_result", "clean"),
    ],
)
async def test_cortex_needs_two_flagging_analyzers(levels, status, verdict):
    res = await enrich.cortex_lookup(
        "evil.example", "domain", settings=_settings(), client=_cortex(levels)
    )
    assert res.status == status
    assert res.data["verdict"] == verdict
    assert res.data["analyzers"] == len(levels)
    assert res.data["failed"] == [n for n, v in levels.items() if not isinstance(v, list)]


async def test_cortex_skips_noisy_analyzers_for_domains():
    levels = {"TorBlutmagie_1_0": ["suspicious"], "TweetFeed_1_0": ["suspicious"], "A": ["safe"]}
    res = await enrich.cortex_lookup(
        "evil.example", "domain", settings=_settings(), client=_cortex(levels)
    )
    assert (res.status, res.data["analyzers"], res.data["verdict"]) == ("no_result", 1, "clean")


async def test_cortex_rejected_key_is_an_error():
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(401)))
    res = await enrich.cortex_lookup("evil.example", "domain", settings=_settings(), client=client)
    assert (res.status, res.error) == ("error", "API key rejected")


def test_cortex_signals_count_as_reputation():
    verdict, _ = reputation_verdict([{"signal": "cortex_malicious", "weight": 35}])
    assert verdict != "clean"
