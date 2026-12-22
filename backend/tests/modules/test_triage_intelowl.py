import json

import httpx
import pytest

from koopa.modules.triage import enrich
from koopa.modules.triage.collectors import reputation_verdict
from koopa.modules.triage.settings import TriageSettings


def _settings(**kw):
    return TriageSettings(
        **{
            "intelowl_url": "http://intelowl.test/",
            "intelowl_api_key": "k",
            "intelowl_wait": 5,
            **kw,
        }
    )


async def test_intelowl_not_configured_without_url_or_key():
    res = await enrich.intelowl_lookup("1.2.3.4", "ip", settings=TriageSettings(intelowl_url=""))
    assert res.status == "not_configured"


async def test_intelowl_polls_job_and_collects_verdicts():
    calls = []
    states = iter(["running", "reported_with_fails"])

    def handler(request):
        calls.append((request.method, request.url.path))
        assert request.headers["Authorization"] == "Token k"
        if request.method == "POST":
            assert json.loads(request.content) == {
                "observable_name": "evil.example",
                "observable_classification": "domain",
                "playbook_requested": "FREE_TO_USE_ANALYZERS",
            }
            return httpx.Response(200, json={"job_id": 7, "status": "accepted"})
        reports = [
            {"name": "URLhaus", "data_model": {"evaluation": "malicious"}},
            {"name": "OTXQuery", "data_model": {"evaluation": "suspicious"}},
            {"name": "Classic_DNS", "data_model": {"evaluation": "clean"}},
            {"name": "NoModel"},
        ]
        return httpx.Response(200, json={"status": next(states), "analyzer_reports": reports})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await enrich.intelowl_lookup(
            "evil.example", "domain", settings=_settings(), poll=0, client=client
        )

    assert calls == [
        ("POST", "/api/analyze_observable"),
        ("GET", "/api/jobs/7"),
        ("GET", "/api/jobs/7"),
    ]
    assert res.status == "ok"
    assert res.data["malicious"] == ["URLhaus"] and res.data["suspicious"] == ["OTXQuery"]
    assert res.data["analyzers"] == 4
    assert res.data["job_url"] == "http://intelowl.test/jobs/7"
    assert res.data["verdict"] == "suspicious"  # one malicious analyzer alone is not enough


@pytest.mark.parametrize(
    ("names", "status", "verdict"),
    [(("A", "B"), "ok", "malicious"), (("Phishstats",), "no_result", "suspicious")],
)
async def test_intelowl_needs_two_analyzers(names, status, verdict):
    reports = [{"name": n, "data_model": {"evaluation": "malicious"}} for n in names]

    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"job_id": 3})
        return httpx.Response(
            200, json={"status": "reported_without_fails", "analyzer_reports": reports}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await enrich.intelowl_lookup(
            "evil.example", "domain", settings=_settings(), client=client
        )
    assert (res.status, res.data["verdict"]) == (status, verdict)


async def test_intelowl_clean_job_is_no_result_and_bad_key_is_error():
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"job_id": 1})
        return httpx.Response(
            200, json={"status": "reported_without_fails", "analyzer_reports": []}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await enrich.intelowl_lookup("1.2.3.4", "ip", settings=_settings(), client=client)
    assert res.status == "no_result"

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(401))
    ) as client:
        res = await enrich.intelowl_lookup("1.2.3.4", "ip", settings=_settings(), client=client)
    assert res.status == "error" and res.error == "API key rejected"


async def test_intelowl_gives_up_when_job_never_finishes():
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"job_id": 2})
        return httpx.Response(200, json={"status": "running"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await enrich.intelowl_lookup(
            "1.2.3.4", "ip", settings=_settings(intelowl_wait=0), poll=0, client=client
        )
    assert res.status == "error" and "still running" in res.error


def test_intelowl_signals_count_toward_reputation_verdict():
    verdict, score = reputation_verdict(
        [{"signal": "intelowl_malicious", "weight": 35}, {"signal": "urlhaus_listed", "weight": 30}]
    )
    assert (verdict, score) == ("malicious", 65)


@pytest.mark.parametrize(
    ("name", "report", "expected"),
    [
        ("Pulsedive", {"risk": "critical"}, "malicious"),
        ("Pulsedive", {"risk": "medium"}, "suspicious"),
        ("Pulsedive", {"risk": "low"}, ""),
        (
            "HybridAnalysis_Get_Observable",
            {"reports": [{"verdict": None}, {"verdict": "malicious"}]},
            "malicious",
        ),
        ("HybridAnalysis_Get_Observable", {"reports": [{"verdict": "no specific threat"}]}, ""),
        ("OTXQuery", {"pulses": [{"name": "x"}]}, ""),
    ],
)
def test_intelowl_raw_report_verdicts(name, report, expected):
    assert enrich._intelowl_raw_eval(name, report) == expected


async def test_intelowl_raw_reports_count_when_data_model_is_empty():
    reports = [
        {"name": "Pulsedive", "data_model": None, "report": {"risk": "critical"}},
        {"name": "Crowdsec", "data_model": {"evaluation": "malicious"}, "report": {}},
    ]

    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"job_id": 9})
        return httpx.Response(
            200, json={"status": "reported_without_fails", "analyzer_reports": reports}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await enrich.intelowl_lookup("1.2.3.4", "ip", settings=_settings(), client=client)
    assert res.status == "ok" and res.data["verdict"] == "malicious"
    assert res.data["malicious"] == ["Pulsedive", "Crowdsec"]
