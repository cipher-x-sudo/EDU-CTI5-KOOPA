"""Intel-to-Detection API: rule generation from findings and IOC lists, stored rules,
ATT&CK coverage and tenant isolation."""

import uuid

import yaml

from koopa.core.models.enums import Role

ASSET = {"type": "domain", "value": "demobank.com.pk", "criticality": 5}


def phishing(domain: str, ip: str = "203.0.113.10") -> dict:
    return {
        "source": "test",
        "module": "brand",
        "category": "phishing-site",
        "observables": [
            {"type": "url", "value": f"https://{domain}/verify"},
            {"type": "ipv4-addr", "value": ip},
        ],
        "signals": {"live": True, "credential_harvesting": True},
    }


async def seed_finding(client, domain: str = "demobank-login.com") -> str:
    assert (await client.post("/v1/assets", json=ASSET)).status_code == 201
    r = await client.post("/v1/events?mode=sync", json=[phishing(domain)])
    assert r.status_code == 202, r.text
    findings = (await client.get("/v1/findings")).json()
    items = findings["items"] if isinstance(findings, dict) else findings
    match = [f for f in items if domain in f["title"]]
    assert match, items
    return match[0]["id"]


async def test_generate_from_finding_all_formats(client):
    fid = await seed_finding(client)
    r = await client.post("/v1/detection/rules/generate", json={"finding_ids": [fid]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scope"] == f"finding:{fid}"
    formats = {rule["format"] for rule in body["rules"]}
    assert {"sigma", "kql", "spl"} <= formats
    assert all(rule["valid"] for rule in body["rules"]), body["rules"]
    assert body["stored"] == len(body["rules"])
    assert "T1566.002" in body["techniques"]

    sigma = [x for x in body["rules"] if x["format"] == "sigma"]
    doc = yaml.safe_load(sigma[0]["content"])
    assert doc["id"] == sigma[0]["rule_id"]
    assert any(t.startswith("attack.t1566") for t in doc["tags"])
    assert "demobank-login.com" in sigma[0]["content"] or any(
        "demobank-login.com" in x["content"] for x in sigma
    )


async def test_regenerate_is_idempotent(client):
    fid = await seed_finding(client)
    first = (await client.post("/v1/detection/rules/generate", json={"finding_ids": [fid]})).json()
    second = (await client.post("/v1/detection/rules/generate", json={"finding_ids": [fid]})).json()
    assert [r["rule_id"] for r in first["rules"]] == [r["rule_id"] for r in second["rules"]]
    assert all(r["created"] for r in first["rules"])
    assert not any(r["created"] or r["changed"] for r in second["rules"])
    listed = (await client.get("/v1/detection/rules")).json()
    assert listed["total"] == len(first["rules"])


async def test_generate_from_iocs_without_storing(client):
    r = await client.post(
        "/v1/detection/rules/generate",
        json={
            "name": "Scam wave",
            "iocs": {
                "domains": ["meezan-kyc.top", "google.com"],
                "ips": ["198.51.100.7", "10.0.0.1"],
                "hashes": ["44d88612fea8a8f36de82e1278abb02f"],
            },
            "formats": ["sigma", "yara"],
            "store": False,
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scope"] == "name:scam-wave"
    assert body["stored"] == 0
    excluded = {x["value"] for x in body["excluded"]}
    assert "google.com" in excluded  # allowlisted platform
    assert "10.0.0.1" in excluded  # private address
    assert {r["format"] for r in body["rules"]} == {"sigma", "yara"}
    yara = [x for x in body["rules"] if x["format"] == "yara"]
    assert yara and "44d88612fea8a8f36de82e1278abb02f" in yara[0]["content"]
    assert (await client.get("/v1/detection/rules")).json()["total"] == 0


async def test_generate_validation_errors(client):
    r = await client.post("/v1/detection/rules/generate", json={})
    assert r.status_code == 422
    r = await client.post("/v1/detection/rules/generate", json={"finding_ids": [str(uuid.uuid4())]})
    assert r.status_code == 404


async def test_rule_lifecycle_and_raw(client):
    fid = await seed_finding(client)
    body = (
        await client.post(
            "/v1/detection/rules/generate", json={"finding_ids": [fid], "formats": ["sigma"]}
        )
    ).json()
    rule = body["rules"][0]
    r = await client.get(f"/v1/detection/rules/{rule['id']}/raw")
    assert r.status_code == 200
    assert r.text.startswith("title:")
    assert "attachment" in r.headers["content-disposition"]

    r = await client.patch(f"/v1/detection/rules/{rule['id']}", json={"status": "stable"})
    assert r.status_code == 200 and r.json()["status"] == "stable"

    listed = (await client.get("/v1/detection/rules", params={"status": "stable"})).json()
    assert [x["id"] for x in listed["items"]] == [rule["id"]]
    listed = (await client.get("/v1/detection/rules", params={"finding_id": fid})).json()
    assert listed["total"] == len(body["rules"])

    # a stable rule counts as coverage for its techniques
    report = (await client.get("/v1/detection/coverage")).json()
    covered = {
        t["technique_id"]
        for tactic in report["matrix"]
        for t in tactic["techniques"]
        if t["status"] == "covered"
    }
    assert set(rule["techniques"]) & covered


async def test_coverage_gaps_and_declared(client):
    await seed_finding(client)
    report = (await client.get("/v1/detection/coverage")).json()
    gap_ids = [g["technique_id"] for g in report["gaps"]]
    assert "T1566.002" in gap_ids
    assert report["summary"]["observed"] >= 1

    r = await client.post(
        "/v1/detection/coverage",
        json={
            "entries": [{"technique_id": "attack.t1566", "source": "sentinel", "rule_name": "P"}]
        },
    )
    assert r.status_code == 201 and r.json()["stored"] == 1
    report = (await client.get("/v1/detection/coverage")).json()
    assert "T1566.002" not in [g["technique_id"] for g in report["gaps"]]  # parent covers sub

    bad = await client.post("/v1/detection/coverage", json={"entries": [{"technique_id": "x"}]})
    assert bad.status_code == 422

    layer = (await client.get("/v1/detection/coverage/navigator")).json()
    assert layer["domain"] == "enterprise-attack"
    assert any(t["techniqueID"] == "T1566.002" for t in layer["techniques"])


async def test_tenant_isolation(client, other_client):
    fid = await seed_finding(client)
    body = (await client.post("/v1/detection/rules/generate", json={"finding_ids": [fid]})).json()
    rid = body["rules"][0]["id"]
    assert (await other_client.get(f"/v1/detection/rules/{rid}")).status_code == 404
    assert (await other_client.get("/v1/detection/rules")).json()["total"] == 0
    r = await other_client.post("/v1/detection/rules/generate", json={"finding_ids": [fid]})
    assert r.status_code == 404


async def test_roles(make_client):
    viewer = await make_client(Role.VIEWER)
    assert (await viewer.get("/v1/detection/rules")).status_code == 200
    assert (await viewer.get("/v1/detection/coverage")).status_code == 200
    r = await viewer.post("/v1/detection/rules/generate", json={"iocs": {"domains": ["a.top"]}})
    assert r.status_code == 403
    r = await viewer.post("/v1/detection/coverage", json={"entries": []})
    assert r.status_code == 403
