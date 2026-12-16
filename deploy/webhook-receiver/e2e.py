"""Host-side alerts e2e against docker compose (API :8000, receiver :18080).

Prereq: docker compose up -d --build (api, worker, notifier, webhook-receiver).

  python deploy/webhook-receiver/e2e.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
API = "http://localhost:8000"
HOOK = "http://localhost:18080"
INTERNAL_HOOK = "http://webhook-receiver:8080/hook"
SECRET = "e2e-signing-secret"


def sh(*args: str) -> str:
    r = subprocess.run(
        args, cwd=ROOT, check=True, capture_output=True, text=True
    )
    return (r.stdout or "").strip()


def http(method: str, url: str, body: dict | list | None = None, key: str | None = None) -> dict | list:
    data = None if body is None else json.dumps(body).encode()
    headers = {"content-type": "application/json"}
    if key:
        headers["X-API-Key"] = key
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode()
        raise SystemExit(f"{method} {url} -> {exc.code}: {detail}") from exc


def main() -> None:
    print("== reset receiver ==")
    http("GET", f"{HOOK}/reset")

    slug = f"e2e-alerts-{int(time.time())}"
    print("== tenant", slug, "==")
    sh("docker", "compose", "exec", "-T", "api", "koopa", "create-tenant", "--name", "E2E", "--slug", slug)
    key = sh(
        "docker", "compose", "exec", "-T", "api",
        "koopa", "create-api-key", "--tenant", slug, "--name", "e2e", "--role", "admin",
    ).splitlines()[-1].strip()
    print("key prefix", key[:12], "...")

    print("== assets ==")
    http("POST", f"{API}/v1/assets", {"type": "domain", "value": "meezanbank.com", "criticality": 5}, key)
    http(
        "POST",
        f"{API}/v1/assets",
        {
            "type": "brand",
            "value": "Meezan Bank",
            "attributes": {"aliases": ["Meezan"]},
            "criticality": 5,
        },
        key,
    )

    print("== channel + rule ==")
    ch = http(
        "POST",
        f"{API}/v1/alerts/channels",
        {
            "type": "webhook",
            "name": "e2e",
            "secrets": {"url": INTERNAL_HOOK, "signing_secret": SECRET},
        },
        key,
    )
    http(
        "POST",
        f"{API}/v1/alerts/rules",
        {
            "name": "e2e-high",
            "min_severity": "high",
            "channel_ids": [ch["id"]],
            "change_kinds": ["created", "escalated", "reopened"],
        },
        key,
    )

    event = {
        "source": "e2e",
        "module": "brand",
        "category": "phishing-site",
        "observables": [
            {"type": "url", "value": "https://meezanbank-e2e.top/login"},
            {"type": "ipv4-addr", "value": "198.51.100.10"},
        ],
        "signals": {"live": True, "credential_harvesting": True},
    }

    print("== ingest created ==")
    res = http("POST", f"{API}/v1/events?mode=sync", [event], key)
    assert isinstance(res, list) and res[0]["change_kind"] == "created", res
    fid = res[0]["finding_id"]
    print("finding", fid)

    print("== wait for webhook ==")
    items: list = []
    for _ in range(20):
        items = http("GET", f"{HOOK}/deliveries")["items"]  # type: ignore[index]
        if items:
            break
        time.sleep(1)
    assert items, "notifier never hit webhook-receiver"
    assert items[0]["signature_valid"] is True, items[0]
    assert items[0]["body"]["kind"] == "created", items[0]
    print("delivery1 sig_ok=", items[0]["signature_valid"], "kind=", items[0]["body"]["kind"])

    deliveries = http("GET", f"{API}/v1/alerts/deliveries?limit=20", key=key)
    sent = [d for d in deliveries["items"] if d["status"] == "sent" and d["kind"] == "created"]  # type: ignore[index]
    assert sent, deliveries
    print("db sent created=", len(sent))

    print("== re-ingest identical ==")
    before = len(items)
    http("POST", f"{API}/v1/events?mode=sync", [event], key)
    time.sleep(4)
    items = http("GET", f"{HOOK}/deliveries")["items"]  # type: ignore[index]
    assert len(items) == before, f"duplicate delivery: before={before} after={len(items)}"
    print("no second delivery ok")

    print("== reopen ==")
    http("PATCH", f"{API}/v1/findings/{fid}", {"status": "resolved"}, key)
    res2 = http("POST", f"{API}/v1/events?mode=sync", [event], key)
    assert res2[0]["change_kind"] == "reopened", res2  # type: ignore[index]
    for _ in range(20):
        items = http("GET", f"{HOOK}/deliveries")["items"]  # type: ignore[index]
        if len(items) >= 2:
            break
        time.sleep(1)
    kinds = [i["body"]["kind"] for i in items]
    assert "created" in kinds and "reopened" in kinds, kinds
    assert all(i["signature_valid"] for i in items), items
    print("e2e PASS kinds=", kinds)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        print(exc.stderr or exc.stdout, file=sys.stderr)
        raise SystemExit(exc.returncode) from exc
