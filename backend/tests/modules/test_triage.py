"""Triage module: URL/domain triage, .eml triage, IOC lookup, dorks, NRD, PhaaS, screenshot."""

import json
import uuid

import pytest

from koopa.collectors import CollectorContext, NotConfigured, SourceFailed
from koopa.collectors.readiness import collector_need
from koopa.modules.exposure.collectors import DorksCollector, NrdCollector
from koopa.modules.exposure.dorks import DorkResult
from koopa.modules.fraud.collectors import PhaasCollector
from koopa.modules.fraud.phaas import PhaaSFeed
from koopa.modules.triage import enrich, screenshot
from koopa.modules.triage.email_triage import parse_eml, triage_email
from koopa.modules.triage.ioc import detect_ioc, triage_ioc
from koopa.modules.triage.settings import TriageSettings
from koopa.modules.triage.url import triage_url, typosquat_signals

BRAND_ID = str(uuid.uuid4())
ASSETS = [
    {
        "id": BRAND_ID,
        "type": "brand",
        "value": "JazzCash",
        "attributes": {"aliases": ["Jazz Cash"]},
        "criticality": 5,
    },
    {"id": str(uuid.uuid4()), "type": "domain", "value": "jazzcash.com.pk", "criticality": 5},
]


def test_typosquat_signals():
    typo = typosquat_signals("jazzcash-login.top", ["JazzCash"], ["jazzcash.com.pk"])
    assert typo["lookalike"] and typo["matches"][0]["term"] == "JazzCash"
    official = typosquat_signals("jazzcash.com.pk", ["JazzCash"], ["jazzcash.com.pk"])
    assert official["official"] and not official["lookalike"]
    idn = typosquat_signals("xn--jzzcash-9za.top", ["JazzCash"], [])
    assert idn["idn"]


async def test_triage_url_explainable_with_fake_sources(monkeypatch):
    async def rdap(domain, **k):
        return enrich.SourceResult(
            "rdap", "ok", {"age_days": 5, "created": "2026-12-15T00:00:00+00:00"}
        )

    async def dns(domain):
        return enrich.SourceResult("dns", "ok", {"a": ["1.2.3.4"], "fast_flux": True, "ttl": 30})

    async def vt(value, kind, **k):
        return enrich.SourceResult("virustotal", "ok", {"malicious": 3, "suspicious": 0})

    async def gsb(url, **k):
        return enrich.SourceResult(
            "google_safe_browsing", "ok", {"matches": ["SOCIAL_ENGINEERING"]}
        )

    async def no_result(name):
        async def _f(*a, **k):
            return enrich.SourceResult(name, "no_result")

        return _f

    monkeypatch.setattr(enrich, "rdap_lookup", rdap)
    monkeypatch.setattr(enrich, "dns_lookup", dns)
    monkeypatch.setattr(enrich, "virustotal_lookup", vt)
    monkeypatch.setattr(enrich, "gsb_lookup", gsb)
    for name in (
        "urlhaus_lookup",
        "threatfox_lookup",
        "urlscan_lookup",
        "leakix_lookup",
        "hudsonrock_domain_lookup",
        "abuseipdb_lookup",
        "feodo_lookup",
    ):
        monkeypatch.setattr(enrich, name, await no_result(name))

    async def phaas(host, **k):
        return enrich.SourceResult("phaas_tracker", "no_result")

    monkeypatch.setattr(enrich, "phaas_lookup", phaas)
    s = TriageSettings(
        virustotal_api_key="vt",
        google_safe_browsing_key="gsb",
        abusech_auth_key="ab",
    )
    res = await triage_url(
        "https://jazzcash-login.top/login",
        brand_terms=["JazzCash"],
        official_domains=["jazzcash.com.pk"],
        settings=s,
    )
    assert res["verdict"] == "malicious"
    assert res["score"] >= 60
    signals = {f["signal"] for f in res["factors"]}
    assert {
        "new_domain",
        "fast_flux_dns",
        "typosquat",
        "virustotal_malicious",
        "safe_browsing_match",
    } <= signals
    assert res["sources"]["virustotal"]["status"] == "ok"
    assert res["age_days"] == 5


def test_triage_settings_configured():
    s = TriageSettings()
    conf = s.configured()
    assert conf["shodan_internetdb"] is True
    assert "virustotal" in conf and "abusech" in conf


def test_detect_ioc_and_refang():
    assert detect_ioc("hxxp://bad[.]top/login") == "url"
    assert detect_ioc("evil[.]com") == "domain"
    assert detect_ioc("8.8.8.8") == "ip"
    assert detect_ioc("CVE-2024-1234") == "cve"
    assert detect_ioc("d41d8cd98f00b204e9800998ecf8427e") == "hash"
    assert detect_ioc("user@example.com") == "email"
    assert detect_ioc("not an ioc") is None
    assert enrich.refang("hxxps://bad[.]top") == "https://bad.top"


async def test_triage_ioc_cve(monkeypatch):
    from koopa.modules.triage import ioc as ioc_mod

    async def fake_kev(cve, settings):
        return True, 0.42, None

    monkeypatch.setattr(ioc_mod, "_kev_epss", fake_kev)
    res = await triage_ioc("CVE-2024-1234")
    assert res["type"] == "cve" and res["verdict"] == "malicious"
    assert {f["signal"] for f in res["factors"]} == {"in_cisa_kev", "epss_high"}


async def test_triage_ioc_email_hudsonrock(monkeypatch):
    async def hibp(account, **k):
        return enrich.SourceResult("hibp", "not_configured")

    async def hr(email, **k):
        return enrich.SourceResult(
            "hudsonrock", "ok", {"compromised": True, "stealers": ["RedLine"]}
        )

    monkeypatch.setattr(enrich, "hibp_lookup", hibp)
    monkeypatch.setattr(enrich, "hudsonrock_email_lookup", hr)
    res = await triage_ioc("victim@example.com")
    assert res["type"] == "email" and res["verdict"] == "suspicious"
    assert "hudsonrock_email_compromised" in {f["signal"] for f in res["factors"]}


async def test_triage_ioc_ip_with_fake_sources(monkeypatch):
    async def vt(value, kind, **k):
        return enrich.SourceResult("virustotal", "ok", {"malicious": 5})

    async def abuse(ip, **k):
        return enrich.SourceResult("abuseipdb", "ok", {"abuse_confidence_score": 90})

    async def shodan(ip, **k):
        return enrich.SourceResult("shodan_internetdb", "ok", {"ports": [22, 443]})

    async def feodo(ip, **k):
        return enrich.SourceResult("feodo", "no_result")

    async def tf(ioc, **k):
        return enrich.SourceResult("threatfox", "no_result")

    monkeypatch.setattr(enrich, "virustotal_lookup", vt)
    monkeypatch.setattr(enrich, "abuseipdb_lookup", abuse)
    monkeypatch.setattr(enrich, "shodan_internetdb", shodan)
    monkeypatch.setattr(enrich, "feodo_lookup", feodo)
    monkeypatch.setattr(enrich, "threatfox_lookup", tf)
    res = await triage_ioc(
        "1.2.3.4", settings=TriageSettings(virustotal_api_key="x", abuseipdb_api_key="y")
    )
    assert res["type"] == "ip" and res["verdict"] == "malicious"
    assert "shodan_internetdb" in res["sources"]


EML_BAD = (
    b'From: "JazzCash Support" <alerts@jazzcash-verify.top>\r\n'
    b"To: victim@example.com\r\n"
    b"Subject: Your account is blocked - verify now\r\n"
    b"Reply-To: help@other-domain.xyz\r\n"
    b"Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n"
    b"--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
    b"Verify your account at https://jazzcash-verify.top/login\r\n"
    b"--XX\r\nContent-Type: application/octet-stream\r\n"
    b'Content-Disposition: attachment; filename="update.exe"\r\n\r\n'
    b"MZfakebinary\r\n--XX--\r\n"
)

EML_GOOD = (
    b"From: news@example.com\r\nTo: victim@example.com\r\nSubject: Monthly newsletter\r\n"
    b"Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello, this is a normal message.\r\n"
)


async def test_email_triage_parse_and_verdicts(monkeypatch):
    parsed = parse_eml(EML_BAD)
    assert parsed["from_domain"] == "jazzcash-verify.top"
    assert parsed["reply_to_domain"] == "other-domain.xyz"
    assert parsed["auth"] == {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
    assert parsed["attachments"][0]["filename"] == "update.exe"
    assert parsed["urls"] == ["https://jazzcash-verify.top/login"]

    async def fake_rdap(domain, **k):
        return enrich.SourceResult("rdap", "ok", {"age_days": 4})

    async def fake_triage_url(url, **k):
        return {
            "url": url,
            "verdict": "malicious",
            "score": 80,
            "factors": [{"signal": "safe_browsing_match", "weight": 40}],
        }

    async def fake_vt(*a, **k):
        return enrich.SourceResult("virustotal", "no_result")

    monkeypatch.setattr(enrich, "rdap_lookup", fake_rdap)
    monkeypatch.setattr("koopa.modules.triage.email_triage.triage_url", fake_triage_url)
    monkeypatch.setattr(enrich, "virustotal_lookup", fake_vt)

    res = await triage_email(
        EML_BAD,
        brand_terms=["JazzCash"],
        official_domains=["jazzcash.com.pk"],
        settings=TriageSettings(),
    )
    assert res["verdict"] == "malicious" and res["score"] >= 60
    signals = {f["signal"] for f in res["factors"]}
    assert {
        "dmarc_fail",
        "brand_spoof",
        "reply_to_mismatch",
        "sender_lookalike",
        "sender_new_domain",
        "malicious_url",
        "risky_attachment_extension",
    } <= signals

    good = await triage_email(
        EML_GOOD, brand_terms=["JazzCash"], official_domains=["jazzcash.com.pk"]
    )
    assert good["verdict"] == "clean"


class FakeDorkClient:
    engine = "google_cse"
    error = None

    def __init__(self, results):
        self.results = results
        self.queries = []

    def available(self):
        return True

    async def search(self, query):
        self.queries.append(query)
        return self.results


async def test_dorks_collector_emits_hits():
    client = FakeDorkClient(
        [
            DorkResult("JazzCash scam channel", "https://t.me/jazzcash_scam", "fake payments"),
            DorkResult("Unrelated", "https://t.me/other", "nothing"),
        ]
    )
    col = DorksCollector(client)
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    events = [e async for e in col.run(ctx)]
    assert col.source_ok is True
    assert len(events) == 1
    assert events[0].category == "dork-hit"
    assert str(events[0].asset_id) == BRAND_ID
    assert any("t.me" in q for q in client.queries)


async def test_dorks_collector_not_configured(monkeypatch):
    monkeypatch.delenv("KOOPA_GOOGLE_CSE_KEY", raising=False)
    monkeypatch.delenv("KOOPA_GOOGLE_CSE_CX", raising=False)
    monkeypatch.delenv("KOOPA_APIFY_TOKEN", raising=False)
    from koopa.modules.triage.settings import get_triage_settings

    get_triage_settings.cache_clear()
    col = DorksCollector()
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    with pytest.raises(NotConfigured, match="KOOPA_GOOGLE_CSE_KEY"):
        async for _ in col.run(ctx):
            pass
    need = collector_need("exposure.dorks")
    assert need is not None and need.code == "search_api"
    get_triage_settings.cache_clear()


async def test_dork_client_falls_back_to_apify_when_cse_403(monkeypatch):
    import httpx

    from koopa.modules.exposure import dorks
    from koopa.modules.exposure.dorks import DorkClient

    seen = []

    def handler(request):
        seen.append(str(request.url.host))
        if "googleapis.com" in request.url.host:
            return httpx.Response(403, json={"error": {"code": 403}})
        assert request.headers["Authorization"] == "Bearer s"
        assert json.loads(request.content) == {
            "queries": "site:t.me JazzCash",
            "maxPagesPerQuery": 1,
        }
        page = {"organicResults": [{"title": "T", "url": "https://t.me/x", "description": "s"}]}
        return httpx.Response(200, json=[page])

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        dorks.httpx,
        "AsyncClient",
        lambda **kw: real_client(transport=httpx.MockTransport(handler)),
    )
    monkeypatch.setenv("KOOPA_GOOGLE_CSE_KEY", "k")
    monkeypatch.setenv("KOOPA_GOOGLE_CSE_CX", "cx")
    monkeypatch.setenv("KOOPA_APIFY_TOKEN", "s")
    settings = TriageSettings()
    client = DorkClient(settings)
    results = await client.search("site:t.me JazzCash")
    assert seen == ["www.googleapis.com", "api.apify.com"]
    assert client.engine == "apify" and client.error is None
    assert [r.link for r in results] == ["https://t.me/x"]


async def test_nrd_collector_matches_newly_registered():
    async def loader():
        return ["jazzcash-login.top", "jazzcash-verify.xyz", "example.com", "jazzcash.com.pk"], None

    col = NrdCollector(loader)
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    events = [e async for e in col.run(ctx)]
    assert col.source_ok is True
    assert {e.observables[0].value for e in events} == {"jazzcash-login.top", "jazzcash-verify.xyz"}
    assert all(e.category == "lookalike-domain" for e in events)


async def test_nrd_collector_fails_on_source_error():
    async def loader():
        return [], "whoisds page HTTP 503"

    col = NrdCollector(loader)
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    with pytest.raises(SourceFailed, match="HTTP 503"):
        async for _ in col.run(ctx):
            pass


async def test_phaas_collector_matches_brand():
    feed = PhaaSFeed(
        domains=["olx-pay.verifieer.cc", "jazzcash-pay.top"],
        indicators=[
            {
                "type": "domain",
                "indicator": "jazzcash-pay.top",
                "brand": "JazzCash",
                "operator": "A",
                "first_seen": "2026-12-01",
                "notes": "kit",
            },
            {
                "type": "domain",
                "indicator": "subito.verifieer.cc",
                "brand": "Subito",
                "operator": "A",
            },
        ],
    )

    async def loader():
        return feed

    col = PhaasCollector(loader)
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    events = [e async for e in col.run(ctx)]
    assert col.source_ok is True
    assert any(e.category == "fake-scheme" for e in events)
    assert {e.observables[0].value for e in events} == {"jazzcash-pay.top"}


async def test_screenshot_ssrf_and_not_configured():
    with pytest.raises(screenshot.ScreenshotError, match="not configured"):
        await screenshot.capture_screenshot("https://example.com/", settings=TriageSettings())
    s = TriageSettings(screenshot_url="http://127.0.0.1:9")
    with pytest.raises(screenshot.ScreenshotError, match="non-public"):
        await screenshot.capture_screenshot("http://127.0.0.1/admin", settings=s)


def test_evidence_zip_includes_screenshot():
    from koopa.takedowns.evidence import evidence_zip_bytes

    data = evidence_zip_bytes({"reference": "R1"}, screenshot=b"\x89PNGfake")
    assert b"screenshot.png" in data


async def test_dork_client_batches_queries_into_one_apify_run(monkeypatch):
    import httpx

    from koopa.modules.exposure import dorks
    from koopa.modules.exposure.dorks import DorkClient

    seen = []

    def handler(request):
        seen.append(str(request.url.host))
        if "googleapis.com" in request.url.host:
            return httpx.Response(403, json={"error": {"code": 403}})
        terms = json.loads(request.content)["queries"].split("\n")
        pages = [
            {
                "searchQuery": {"term": t},
                "organicResults": [{"title": t, "url": f"https://t.me/{i}", "description": ""}],
            }
            for i, t in enumerate(terms)
        ]
        return httpx.Response(200, json=pages)

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        dorks.httpx,
        "AsyncClient",
        lambda **kw: real_client(transport=httpx.MockTransport(handler)),
    )
    monkeypatch.setenv("KOOPA_GOOGLE_CSE_KEY", "k")
    monkeypatch.setenv("KOOPA_GOOGLE_CSE_CX", "cx")
    monkeypatch.setenv("KOOPA_APIFY_TOKEN", "s")
    client = DorkClient(TriageSettings())
    await client.prefetch(["q one", "q two"])
    assert seen == ["www.googleapis.com", "api.apify.com"]
    assert [r.link for r in await client.search("q two")] == ["https://t.me/1"]
    assert client.engine == "apify" and client.error is None
    assert len(seen) == 2  # served from the batch, no extra request
