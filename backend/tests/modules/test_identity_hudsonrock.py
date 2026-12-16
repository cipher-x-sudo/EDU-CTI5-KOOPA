"""Hudson Rock Cavalier search-by-domain parser (real schema)."""

import json
from pathlib import Path

from koopa.modules.identity.hudsonrock import _parse_domain_payload

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "live"
    / "identity.hudsonrock"
    / "search-by-domain.json"
)


def test_parse_domain_payload_reads_toplevel_counts():
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    agg = _parse_domain_payload("example-bank.test", payload)

    assert agg.total == 42
    assert agg.employees == 7
    assert agg.users == 22
    assert agg.third_party == 13
    assert agg.total_urls == 9
    assert agg.last_employee_compromised == "2024-11-02T14:22:00.000Z"
    assert agg.last_user_compromised == "2025-03-18T09:01:00.000Z"

    # stealerFamilies dict: sorted by count, without "total"
    assert agg.stealer_families[0] == "RedLine"
    assert "total" not in agg.stealer_family_counts
    assert agg.stealer_family_counts["Lumma"] == 12
    assert agg.employee_passwords["HardToGuess"] == 2
    assert agg.user_passwords["EasyToGuess"] == 8

    # URL lists become counts + masked examples — never full dumps in evidence
    assert agg.url_counts["employees_urls"] == 3
    assert agg.url_counts["all_urls"] == 4
    assert len(agg.url_examples["employees_urls"]) <= 3
    assert all("…" in u or u.count("/") <= 3 for u in agg.url_examples["employees_urls"])

    evidence = agg.as_evidence()
    assert evidence["total_compromised"] == 42
    assert "data" not in evidence
    blob = json.dumps(evidence)
    assert "hr.example-bank.test/portal/login" not in blob


def test_parse_ignores_nested_data_dict_for_counts():
    """Regression: do not treat ``data`` (URL lists) as the stats object."""
    payload = {
        "total": 5,
        "employees": 2,
        "users": 3,
        "third_parties": 1,
        "totalUrls": 2,
        "stealerFamilies": {"total": 5, "RedLine": 5},
        "data": {
            "employees_urls": ["https://a.test/x"],
            "clients_urls": [],
            "all_urls": ["https://a.test/x", "https://b.test/y"],
        },
    }
    agg = _parse_domain_payload("a.test", payload)
    assert agg.total == 5
    assert agg.employees == 2
    assert agg.third_party == 1
    assert agg.stealer_families == ["RedLine"]
