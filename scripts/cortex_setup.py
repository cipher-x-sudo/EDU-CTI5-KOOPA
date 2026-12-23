"""Set up Cortex for KOOPA after its superadmin exists.

Before running: open Cortex (http://localhost:19001), create the superadmin with your own
password, create an API key for it, and put that key in the root .env as
KOOPA_CORTEX_ADMIN_KEY. This script then creates the organisation `koopa` and a key-only
org-admin user `koopa-triage` (no password; a user may not share the org's id), enables
every analyzer for IPs, domains and hashes that needs no API key of its own, writes that
user's key to .env as KOOPA_CORTEX_API_KEY
and removes KOOPA_CORTEX_ADMIN_KEY. Keys are never printed. Safe to re-run.

    python scripts/cortex_setup.py
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / ".env"
URL = f"http://localhost:{os.environ.get('KOOPA_CORTEX_HOST_PORT', '19001')}"
TYPES = {"ip", "domain", "hash"}  # what KOOPA's triage sends to Cortex
# Keyless but useless here: two test analyzers, and two that expect their own local server.
SKIP = ("DevTools_Echo_Analyzer", "TestAnalyzer", "Elasticsearch_Analysis", "Lookyloo_Screenshot")


def env_get(name: str) -> str:
    m = re.search(rf"^{name}=(.*)$", ENV.read_text(encoding="utf-8"), re.M)
    return m.group(1).strip() if m else ""


def env_set(name: str, value: str | None) -> None:
    text = ENV.read_text(encoding="utf-8")
    text = re.sub(rf"^{name}=.*\n?", "", text, flags=re.M)
    if value is not None:
        text = text.rstrip("\n") + f"\n{name}={value}\n"
    ENV.write_text(text, encoding="utf-8")


def call(key: str, method: str, path: str, body: dict | None = None):
    req = urllib.request.Request(
        URL + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:200]
    try:
        return 200, json.loads(raw)
    except ValueError:
        return 200, raw.strip()


def needs_own_key(definition: dict) -> bool:
    return any(
        c.get("required") and c.get("defaultValue") in (None, "", [])
        for c in definition.get("configurationItems", [])
    )


def main() -> None:
    admin = env_get("KOOPA_CORTEX_ADMIN_KEY")
    if not admin:
        raise SystemExit("Put the superadmin API key in .env as KOOPA_CORTEX_ADMIN_KEY first.")
    code, out = call(admin, "GET", "/api/user/current")
    if code != 200 or "superadmin" not in out.get("roles", []):
        raise SystemExit(f"KOOPA_CORTEX_ADMIN_KEY is not a superadmin key ({code}).")

    code, out = call(
        admin,
        "POST",
        "/api/organization",
        {"name": "koopa", "description": "KOOPA triage", "status": "Active"},
    )
    print("organisation koopa:", "created" if code == 200 else f"exists/skipped ({code})")
    code, out = call(
        admin,
        "POST",
        "/api/user",
        {
            "login": "koopa-triage",
            "name": "KOOPA",
            "roles": ["read", "analyze", "orgadmin"],
            "organization": "koopa",
        },
    )
    print("user koopa-triage:", "created" if code == 200 else f"exists/skipped ({code})")
    code, key = call(admin, "POST", "/api/user/koopa-triage/key/renew")
    if code != 200 or not isinstance(key, str) or not key:
        raise SystemExit(f"Could not create the koopa-triage API key ({code}).")

    code, enabled = call(key, "GET", "/api/analyzer?range=all")
    have = {a.get("analyzerDefinitionId") for a in enabled} if code == 200 else set()
    code, defs = call(key, "GET", "/api/analyzerdefinition?range=all")
    if code != 200:
        raise SystemExit(f"Could not list analyzer definitions ({code}).")
    ok = skipped = 0
    for d in defs:
        if d["id"] in have or d["id"].startswith(SKIP):
            continue
        if not TYPES & set(d.get("dataTypeList", [])):
            continue
        if needs_own_key(d):
            skipped += 1
            continue
        code, _ = call(
            key,
            "POST",
            f"/api/organization/analyzer/{d['id']}",
            {
                "name": d["id"],
                "configuration": {
                    "auto_extract_artifacts": False,
                    "check_tlp": True,
                    "max_tlp": 2,
                    "check_pap": True,
                    "max_pap": 2,
                },
                "jobCache": 60,
            },
        )
        ok += code == 200
    print(f"analyzers enabled: {ok} new, {len(have)} already; {skipped} need their own API key")

    env_set("KOOPA_CORTEX_API_KEY", key)
    env_set("KOOPA_CORTEX_ADMIN_KEY", None)
    print("KOOPA_CORTEX_API_KEY written to .env; KOOPA_CORTEX_ADMIN_KEY removed.")
    print("Now: docker compose up -d api worker scheduler notifier")


if __name__ == "__main__":
    main()
