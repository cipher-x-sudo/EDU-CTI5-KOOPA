"""Contract tests: replay recorded live fixtures through collectors / parsers."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from koopa.collectors import CollectorContext
from koopa.core.pipeline.events import RawEvent
from koopa.core.pipeline.processor import evaluate_acceptance
from koopa.modules.exposure.collectors import CTStreamCollector, TyposquatCollector
from koopa.modules.exposure.ct import FakeCTSource, parse_crtsh_row
from koopa.modules.exposure.resolver import FakeResolver
from koopa.modules.fraud.collectors import ReportsFileCollector
from koopa.verify.harness import FIXTURES_ROOT, _hbl_assets, _matcher_from_assets

LIVE = FIXTURES_ROOT


def _load(path: Path) -> dict | list:
    return json.loads(path.read_text(encoding="utf-8"))


def test_fixtures_exist_and_are_small():
    required = [
        LIVE / "exposure.typosquat" / "events.json",
        LIVE / "exposure.ct-stream" / "events.json",
        LIVE / "exposure.ct-stream" / "crtsh.json",
        LIVE / "fraud.reports-file" / "sample_complaints.jsonl",
        LIVE / "fraud.reports-file" / "events.json",
        LIVE / "helper.rdap" / "domain.json",
        LIVE / "helper.pypi" / "info.json",
        LIVE / "helper.npm" / "info.json",
        LIVE / "helper.huggingface" / "search.json",
        LIVE / "surface.crtsh" / "crtsh.json",
        LIVE / "surface.subdomains" / "events.json",
        LIVE / "helper.kev" / "catalog.json",
        LIVE / "helper.epss" / "scores.json",
    ]
    missing = [str(p) for p in required if not p.is_file()]
    assert not missing, missing
    for p in LIVE.rglob("*"):
        if p.is_file():
            assert p.stat().st_size < 200_000, f"{p} is {p.stat().st_size} bytes"


def test_crtsh_fixture_parses():
    rows = _load(LIVE / "exposure.ct-stream" / "crtsh.json")
    assert isinstance(rows, list) and rows
    entries = [parse_crtsh_row(r) for r in rows]
    assert any(e is not None for e in entries)
    assert all(e is None or e.domains for e in entries)


async def test_ct_stream_fixture_replay():
    raw = _load(LIVE / "exposure.ct-stream" / "crtsh.json")
    entries = [e for e in (parse_crtsh_row(r) for r in raw) if e]
    assets = _hbl_assets("HBL", ["hbl.com", "hblibank.com.pk"])
    col = CTStreamCollector(source=FakeCTSource(entries))
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        assets=assets,
        config={"ct_max_events": 10, "ct_min_score": 0.7},
    )
    events = [e async for e in col.run(ctx)]
    assert col.stats["certificates"] == len(entries)
    # Brand filter may drop some; recorded live run found lookalikes.
    recorded = _load(LIVE / "exposure.ct-stream" / "events.json")
    assert isinstance(recorded["events"], list)
    matcher = _matcher_from_assets(assets)
    for ev in events:
        assert evaluate_acceptance(ev, matcher).accepted


async def test_typosquat_recorded_events_validate():
    raw = _load(LIVE / "exposure.typosquat" / "events.json")
    events = [RawEvent.model_validate(e) for e in raw["events"]]
    assert events
    assert raw["stats"]["registered"] >= 1
    assets = _hbl_assets("HBL", ["hbl.com", "hblibank.com.pk"])
    matcher = _matcher_from_assets(assets)
    accepted = sum(1 for e in events if evaluate_acceptance(e, matcher).accepted)
    assert accepted == len(events)


async def test_typosquat_fake_resolver_contract():
    """Collector still works when DNS is stubbed (offline contract)."""
    zones = {
        "hbl-bank.com": {"A": ["198.51.100.10"], "NS": ["ns1.example.net"]},
        "hbl-login.com": {"A": ["198.51.100.11"], "MX": ["mx.example.net"]},
    }
    assets = _hbl_assets("HBL", ["hbl.com", "hblibank.com.pk"])
    col = TyposquatCollector(FakeResolver(zones))
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        assets=assets,
        config={
            "domains": ["hbl.com"],
            "max_candidates": 200,
            "fuzzers": ["dictionary", "hyphenation"],
            "dictionary": ["bank", "login"],
        },
    )
    events = [e async for e in col.run(ctx)]
    found = {e.observables[0].value for e in events}
    assert "hbl-bank.com" in found or "hbl-login.com" in found


async def test_fraud_reports_file_fixture():
    path = LIVE / "fraud.reports-file" / "sample_complaints.jsonl"
    assets = _hbl_assets("HBL", ["hbl.com"])
    col = ReportsFileCollector()
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        assets=assets,
        config={"path": str(path), "store": False, "require_match": False},
    )
    events = [e async for e in col.run(ctx)]
    assert events
    recorded = _load(LIVE / "fraud.reports-file" / "events.json")
    assert len(recorded["events"]) >= 1


def test_surface_crtsh_fixture_parses():
    from koopa.modules.surface.crtsh import parse_crtsh_row

    rows = _load(LIVE / "surface.crtsh" / "crtsh.json")
    entries = [parse_crtsh_row(r) for r in rows]
    assert all(e is not None for e in entries)


def test_helper_fixtures_shape():
    rdap = _load(LIVE / "helper.rdap" / "domain.json")
    assert "ldhName" in rdap or "objectClassName" in rdap or "entities" in rdap
    pypi = _load(LIVE / "helper.pypi" / "info.json")
    assert (pypi.get("info") or {}).get("name")
    npm = _load(LIVE / "helper.npm" / "info.json")
    assert npm.get("name") or npm.get("versions_count") is not None
    hf = _load(LIVE / "helper.huggingface" / "search.json")
    assert isinstance(hf, list) and hf


def test_evaluate_acceptance_rejects_official():
    from koopa.core.models.enums import EntityType, Module
    from koopa.core.pipeline.events import ObservableIn

    assets = _hbl_assets("HBL", ["hbl.com"])
    matcher = _matcher_from_assets(assets)
    ev = RawEvent(
        source="test",
        module=Module.BRAND,
        category="lookalike-domain",
        observables=[ObservableIn(type=EntityType.DOMAIN, value="hbl.com")],
    )
    assert evaluate_acceptance(ev, matcher).accepted is False
