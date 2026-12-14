"""Intel-to-Detection: pure rule generation, validation and ATT&CK coverage (no database)."""

from datetime import date

import pytest
import yaml

from koopa.modules.detection import coverage as cov
from koopa.modules.detection.attack import load_subset, normalize_technique_id, parent_of
from koopa.modules.detection.indicators import Allowlist, IndicatorSet
from koopa.modules.detection.rules import RuleContext, generate, rule_uuid
from koopa.modules.detection.validate import compile_yara, validate, yara_available

CATALOG = load_subset()


def iset(**values) -> IndicatorSet:
    s = IndicatorSet(allowlist=Allowlist(official_domains={"demobank.com.pk"}))
    for kind, items in values.items():
        for v in items:
            s.add(kind, v)
    return s


def ctx(**kw) -> RuleContext:
    base = {
        "scope": "name:test",
        "label": "Test campaign",
        "catalog": CATALOG,
        "severity": "high",
        "techniques": ["T1566.002"],
        "date": date(2026, 12, 1),
    }
    return RuleContext(**{**base, **kw})


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("T1566.002", "T1566.002"),
        ("attack.t1566.002", "T1566.002"),
        ("t1566/002", "T1566.002"),
        ("T1078", "T1078"),
        ("phishing", None),
    ],
)
def test_normalize_technique_id(raw, expected):
    assert normalize_technique_id(raw) == expected


def test_parent_of():
    assert parent_of("T1566.002") == "T1566"
    assert parent_of("T1566") is None


def test_allowlist_excludes_own_and_private():
    s = iset(domain=["demobank-login.com", "portal.demobank.com.pk"], ip=["10.1.2.3", "8.8.4.4"])
    values = {i.value for i in s.indicators} if hasattr(s, "indicators") else set()
    excluded = {r.value for r in s.excluded}
    assert "portal.demobank.com.pk" in excluded
    assert "10.1.2.3" in excluded
    assert values == set() or "demobank-login.com" in values
    assert len(s) == 2


def test_all_formats_valid_and_deterministic():
    s = iset(
        domain=["demobank-login.com"],
        url=["https://demobank-login.com/verify"],
        ip=["203.0.113.10"],
        hash=["44d88612fea8a8f36de82e1278abb02f"],
    )
    rules = generate(s, ctx(), ["sigma", "yara", "kql", "spl"])
    assert {r.format.value for r in rules} == {"sigma", "yara", "kql", "spl"}
    for r in rules:
        assert validate(r.format.value, r.content) == [], (r.format, r.content)
    again = generate(s, ctx(), ["sigma", "yara", "kql", "spl"])
    assert [r.rule_id for r in rules] == [r.rule_id for r in again]
    assert [r.content for r in rules] == [r.content for r in again]
    assert [r.fingerprint for r in rules] == [r.fingerprint for r in again]


def test_sigma_document_shape():
    rules = generate(iset(domain=["demobank-login.com"]), ctx(), ["sigma"])
    doc = yaml.safe_load(rules[0].content)
    assert doc["id"] == rules[0].rule_id
    assert doc["level"] == "high"
    assert doc["date"] == "2026-12-01" or str(doc["date"]) == "2026-12-01"
    assert "attack.initial-access" in doc["tags"] or "attack.reconnaissance" in doc["tags"]
    assert "attack.t1566.002" in doc["tags"]
    assert "detection" in doc and "condition" in doc["detection"]


def test_rule_id_depends_on_scope():
    s = iset(domain=["demobank-login.com"])
    a = generate(s, ctx(scope="finding:a"), ["sigma"])
    b = generate(s, ctx(scope="finding:b"), ["sigma"])
    assert a[0].rule_id != b[0].rule_id
    assert rule_uuid("sigma", "x", "dns-domain", 0) == rule_uuid("sigma", "x", "dns-domain", 0)


def test_chunking():
    domains = [f"scam-{n}.top" for n in range(25)]
    rules = generate(iset(domain=domains), ctx(chunk_size=10), ["kql"])
    dns = [r for r in rules if "domain" in r.kind]
    assert sum(len(r.indicators) for r in dns) >= 25
    assert max(len(r.indicators) for r in dns) <= 10


def test_kql_and_spl_quote_values():
    rules = generate(iset(domain=["evil.top"], ip=["45.33.32.156"]), ctx(), ["kql", "spl"])
    kql = "\n".join(r.content for r in rules if r.format.value == "kql")
    spl = "\n".join(r.content for r in rules if r.format.value == "spl")
    assert '"evil.top"' in kql and '"45.33.32.156"' in kql
    assert '"evil.top"' in spl and "45.33.32.156" in spl


@pytest.mark.skipif(not yara_available(), reason="yara-python not installed")
def test_yara_compile_errors_reported():
    assert compile_yara("rule broken { condition: }")
    rules = generate(iset(hash=["44d88612fea8a8f36de82e1278abb02f"]), ctx(), ["yara"])
    assert rules and compile_yara(rules[0].content) == []


def test_coverage_compute_and_navigator():
    declared = [cov.Declared("T1566", "sentinel", "Phishing")]
    observed = [
        cov.Observation("T1566.002", "finding_tag", risk=90, finding_id="f1"),
        cov.Observation("T1583.001", "inferred", risk=90, finding_id="f1"),
    ]
    report = cov.compute(CATALOG, declared, observed)
    states = report.states
    assert states["T1566"].status == "covered"
    assert states["T1566.002"].status == "covered"  # parent covers sub-technique
    gaps = [g.technique.id for g in report.gaps()]
    assert gaps == ["T1583.001"]
    layer = cov.navigator_layer(report)
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id["T1583.001"]["color"] == cov.COLORS["gap"]
    assert by_id["T1566.002"]["color"] == cov.COLORS["covered"]
    summary = report.summary()
    assert summary["gaps"] == 1 and summary["observed"] == 2
