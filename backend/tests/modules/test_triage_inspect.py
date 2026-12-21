"""triage.inspect: sandbox capture -> LLM verdict stored on the finding, phishing raises risk."""

from koopa.collectors import CollectorContext
from koopa.core.models import Finding
from koopa.db import tenant_session
from koopa.modules.analyst.llm import FakeProvider, LLMError, LLMRequest, openai_messages
from koopa.modules.triage import sandbox
from koopa.modules.triage.collectors import SandboxInspectCollector
from koopa.scheduler.service import tenant_assets_snapshot

ASSETS = [
    {"type": "domain", "value": "meezanbank.com", "criticality": 5},
    {"type": "brand", "value": "Meezan Bank", "attributes": {"aliases": ["Meezan"]}},
]

VERDICT = {
    "kind": "phishing_login",
    "impersonates_brand": True,
    "brand": "Meezan Bank",
    "data_requested": ["password", "otp"],
    "risk": "critical",
    "confidence": 0.93,
    "summary": "Fake Meezan Bank login asking for password and OTP.",
    "reasons": ["Meezan logo", "posts to api.telegram.org"],
}


def _phish_page(url: str) -> sandbox.PageCapture:
    return sandbox.PageCapture(
        url=url,
        final_url=url + "/login",
        title="Meezan Bank Internet Banking",
        text="Login to Meezan Bank. Enter your CNIC and the OTP sent to your phone.",
        inputs=[
            {"type": "text", "name": "cnic", "placeholder": "CNIC", "autocomplete": ""},
            {"type": "password", "name": "p", "placeholder": "", "autocomplete": ""},
            {"type": "text", "name": "otp", "placeholder": "", "autocomplete": "one-time-code"},
            {"type": "hidden", "name": "email_token", "placeholder": "", "autocomplete": ""},
        ],
        request_hosts=["api.telegram.org", "cdn.example.net"],
        screenshot=b"\xff\xd8jpeg",
    )


class FakeClient:
    def __init__(self, page=_phish_page, fail_https=False):
        self.page, self.fail_https, self.seen = page, fail_https, []

    async def capture(self, url):
        self.seen.append(url)
        if self.fail_https and url.startswith("https://"):
            raise sandbox.SandboxError("connection closed")
        return self.page(url)


def test_page_heuristics():
    cap = _phish_page("https://x")
    assert sandbox.data_requested(cap.inputs) == ["cnic", "otp", "password"]  # hidden skipped
    assert sandbox.exfil_hosts(cap.request_hosts) == ["api.telegram.org"]
    assert not sandbox.is_challenge(cap)
    cf = sandbox.PageCapture(url="https://x", title="Just a moment...", text="")
    assert sandbox.is_challenge(cf)


def test_openai_messages_carry_images():
    req = LLMRequest(
        system="s",
        messages=[
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "what is this"},
                    {
                        "type": "image",
                        "source": {"type": "base64", "media_type": "image/jpeg", "data": "QUJD"},
                    },
                ],
            }
        ],
    )
    user = openai_messages(req)[1]
    assert user["content"][0] == {"type": "text", "text": "what is this"}
    assert user["content"][1]["image_url"]["url"] == "data:image/jpeg;base64,QUJD"


async def test_classify_falls_back_to_text_when_images_rejected():
    fake = FakeProvider([LLMError("no vision"), FakeProvider.json({**VERDICT, "risk": "bogus"})])
    out = await sandbox.classify(
        _phish_page("https://x"), fake, brand_terms=["Meezan"], official=["meezanbank.com"]
    )
    assert out["kind"] == "phishing_login" and out["risk"] == "low"  # unknown risk normalised
    assert len(fake.requests[0].messages[0]["content"]) == 2  # with screenshot
    assert len(fake.requests[1].messages[0]["content"]) == 1  # text only
    assert fake.requests[0].output_schema is sandbox.CLASSIFY_SCHEMA


async def test_inspect_collector_stores_verdict_and_rescores(client):
    for a in ASSETS:
        assert (await client.post("/v1/assets", json=a)).status_code == 201
    event = {
        "source": "test",
        "module": "brand",
        "category": "lookalike-domain",
        "observables": [{"type": "domain-name", "value": "meezan-bank-pay.top"}],
    }
    [res] = (await client.post("/v1/events?mode=sync", json=[event])).json()
    fid = res["finding_id"]
    before = (await client.get(f"/v1/findings/{fid}")).json()["risk_score"]

    async with tenant_session(client.tenant_id) as s:
        assets = await tenant_assets_snapshot(s)
    ctx = CollectorContext(tenant_id=client.tenant_id, assets=assets, config={})
    fc = FakeClient(fail_https=True)
    col = SandboxInspectCollector(client=fc, provider=FakeProvider([FakeProvider.json(VERDICT)]))
    assert [e async for e in col.run(ctx)] == []
    assert fc.seen == ["https://meezan-bank-pay.top", "http://meezan-bank-pay.top"]
    assert col.stats == {"checked": 1, "blocked": 0, "failed": 0, "raised": 1, "limited": 0}

    async with tenant_session(client.tenant_id) as s:
        f = await s.get(Finding, fid)
        ins = f.evidence["inspection"]
        assert ins["status"] == "ok" and ins["ai"]["risk"] == "critical"
        assert ins["exfil_hosts"] == ["api.telegram.org"]
        assert ins["screenshot"].startswith("data:image/jpeg;base64,")
        assert f.risk_score == 90 > before and f.severity == "critical"
        assert f.risk_factors["ai_risk"] == "critical"
        assert f.risk_factors["pre_ai_score"] == before

    # A re-sighting of the same domain keeps the AI score instead of the rule score.
    [again] = (await client.post("/v1/events?mode=sync", json=[event])).json()
    assert again["finding_id"] == fid
    f2 = (await client.get(f"/v1/findings/{fid}")).json()
    assert (f2["risk_score"], f2["severity"], f2["occurrences"]) == (90, "critical", 2)

    # Checked within recheck_days: not opened again.
    col2 = SandboxInspectCollector(client=FakeClient(), provider=FakeProvider())
    _ = [e async for e in col2.run(ctx)]
    assert col2.stats["checked"] == 0


async def test_inspect_collector_marks_challenge_pages_blocked(client):
    assert (await client.post("/v1/assets", json=ASSETS[1])).status_code == 201
    event = {
        "source": "test",
        "module": "brand",
        "category": "phishing-url",
        "observables": [{"type": "url", "value": "https://meezan-verify.top/a"}],
    }
    [res] = (await client.post("/v1/events?mode=sync", json=[event])).json()

    def cf(url):
        return sandbox.PageCapture(url=url, title="Just a moment...", text="Verify you are human")

    async with tenant_session(client.tenant_id) as s:
        assets = await tenant_assets_snapshot(s)
    ctx = CollectorContext(tenant_id=client.tenant_id, assets=assets, config={})
    fake = FakeProvider()  # must not be called
    col = SandboxInspectCollector(client=FakeClient(page=cf), provider=fake)
    _ = [e async for e in col.run(ctx)]
    assert col.stats["blocked"] == 1 and fake.requests == []
    async with tenant_session(client.tenant_id) as s:
        f = await s.get(Finding, res["finding_id"])
        assert f.evidence["inspection"]["status"] == "blocked"
        assert "ai" not in f.evidence["inspection"]


async def test_ai_none_closes_false_positive_and_lowers_score(client):
    assert (await client.post("/v1/assets", json=ASSETS[1])).status_code == 201
    event = {
        "source": "test",
        "module": "brand",
        "category": "dork-hit",
        "observables": [{"type": "url", "value": "https://cooking-blog.example.org/meezan"}],
    }
    [res] = (await client.post("/v1/events?mode=sync", json=[event])).json()
    benign = {**VERDICT, "kind": "unrelated_legit", "impersonates_brand": False, "risk": "none"}

    def page(url):
        return sandbox.PageCapture(url=url, title="Recipes", text="Halwa recipe")

    async with tenant_session(client.tenant_id) as s:
        assets = await tenant_assets_snapshot(s)
    ctx = CollectorContext(tenant_id=client.tenant_id, assets=assets, config={})
    fake = FakeProvider([FakeProvider.json(benign)])
    col = SandboxInspectCollector(client=FakeClient(page=page), provider=fake)
    _ = [e async for e in col.run(ctx)]
    assert '"reputation": null' in fake.requests[0].messages[0]["content"][0]["text"]
    f = (await client.get(f"/v1/findings/{res['finding_id']}")).json()
    assert (f["status"], f["risk_score"], f["severity"]) == ("false_positive", 5, "info")


def test_low_confidence_verdict_is_only_stored():
    from koopa.modules.triage.collectors import apply_ai_verdict

    f = Finding(risk_score=60, severity="high", status="new", risk_factors={})
    assert not apply_ai_verdict(f, {**VERDICT, "risk": "none", "confidence": 0.3})
    assert (f.risk_score, f.status, f.risk_factors) == (60, "new", {})
