"""IOC detection, refanging and lookup (IP, domain, URL, hash, email, CVE)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from pathlib import Path
from typing import Any

import httpx

from koopa.modules.triage import enrich
from koopa.modules.triage.settings import TriageSettings, get_triage_settings
from koopa.modules.triage.url import triage_url

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_HEX = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.I)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


def detect_ioc(value: str) -> str | None:
    v = enrich.refang(value).strip()
    if not v:
        return None
    if _CVE.match(v):
        return "cve"
    if _HEX.match(v):
        return "hash"
    if _EMAIL.match(v):
        return "email"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if " " not in v and "." in v:
        from koopa.core.models.enums import EntityType
        from koopa.core.pipeline.normalize import InvalidObservable, normalize

        try:
            normalize(EntityType.DOMAIN, v)
            return "domain"
        except InvalidObservable:
            return None
    return None


async def _kev_epss(
    cve: str, settings: TriageSettings
) -> tuple[bool | None, float | None, str | None]:
    cve = cve.upper()
    cache = Path(settings.cache_dir) / "kev.json"
    kev: bool | None = None
    err: str | None = None
    try:
        body: dict[str, Any] | None = None
        if cache.is_file() and time.time() - cache.stat().st_mtime < 24 * 3600:
            body = json.loads(cache.read_text(encoding="utf-8"))
        else:
            async with httpx.AsyncClient(timeout=settings.http_timeout, follow_redirects=True) as c:
                r = await c.get(KEV_URL)
                r.raise_for_status()
                body = r.json()
            try:
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text(json.dumps(body), encoding="utf-8")
            except OSError:
                pass
        cves = {
            str(v.get("cveID") or "").upper() for v in (body or {}).get("vulnerabilities") or []
        }
        kev = cve in cves
    except Exception as exc:
        err = f"KEV {type(exc).__name__}: {exc}"[:200]
    epss: float | None = None
    try:
        async with httpx.AsyncClient(timeout=settings.http_timeout) as c:
            r = await c.get(EPSS_URL, params={"cve": cve})
            r.raise_for_status()
            rows = r.json().get("data") or []
            if rows:
                epss = float(rows[0].get("epss") or 0)
    except Exception as exc:
        err = (err + "; " if err else "") + f"EPSS {type(exc).__name__}: {exc}"[:200]
    return kev, epss, err


async def triage_ioc(
    value: str,
    *,
    settings: TriageSettings | None = None,
    brand_terms: list[str] | None = None,
    official_domains: list[str] | None = None,
) -> dict[str, Any]:
    settings = settings or get_triage_settings()
    refanged = enrich.refang(value)
    kind = detect_ioc(refanged)
    if kind is None:
        return {
            "input": value,
            "refanged": refanged,
            "type": None,
            "verdict": "unknown",
            "score": 0,
            "factors": [],
            "error": (
                "unrecognised indicator (expected ip, domain, url, md5/sha1/sha256, email or CVE)"
            ),
            "sources": {},
        }
    timeout = settings.http_timeout
    factors: list[dict[str, Any]] = []

    def add(signal: str, weight: int, detail: Any = None) -> None:
        factors.append(
            {
                "signal": signal,
                "weight": weight,
                **({"detail": detail} if detail is not None else {}),
            }
        )

    if kind == "cve":
        kev, epss, err = await _kev_epss(refanged, settings)
        if kev:
            add("in_cisa_kev", 60, refanged)
        if epss is not None:
            if epss >= 0.1:
                add("epss_high", 15, epss)
            elif epss >= 0.01:
                add("epss_medium", 5, epss)
        sources = {
            "cisa_kev": enrich.SourceResult(
                "cisa_kev",
                "ok" if kev is not None else "error",
                {"in_kev": kev},
                err if kev is None else None,
            ).as_dict(),
            "epss": enrich.SourceResult(
                "epss", "ok" if epss is not None else "error", {"epss": epss}
            ).as_dict(),
        }
        score = min(100, sum(int(f["weight"]) for f in factors))
        verdict = "malicious" if kev else "suspicious" if score >= 25 else "clean"
        return {
            "input": value,
            "refanged": refanged,
            "type": kind,
            "verdict": verdict,
            "score": score,
            "factors": factors,
            "sources": sources,
        }

    if kind in ("domain", "url"):
        url = refanged if kind == "url" else f"http://{refanged}/"
        res = await triage_url(
            url,
            brand_terms=brand_terms or [],
            official_domains=official_domains or [],
            settings=settings,
        )
        return {
            "input": value,
            "refanged": refanged,
            "type": kind,
            "verdict": res.get("verdict", "clean"),
            "score": res.get("score", 0),
            "factors": res.get("factors", []),
            "sources": res.get("sources", {}),
            "domain": res.get("registered_domain"),
            "age_days": res.get("age_days"),
        }

    if kind == "ip":
        vt, aip, shodan, feodo, tf, iowl, cx = await asyncio.gather(
            enrich.virustotal_lookup(
                refanged, "ip", key=settings.key("virustotal_api_key"), timeout=timeout
            ),
            enrich.abuseipdb_lookup(
                refanged, key=settings.key("abuseipdb_api_key"), timeout=timeout
            ),
            enrich.shodan_internetdb(refanged, timeout=timeout),
            enrich.feodo_lookup(refanged, settings=settings, timeout=timeout),
            enrich.threatfox_lookup(
                refanged, key=settings.key("abusech_auth_key"), timeout=timeout
            ),
            enrich.intelowl_lookup(refanged, "ip", settings=settings),
            enrich.cortex_lookup(refanged, "ip", settings=settings),
        )
        sources = {r.source: r.as_dict() for r in (vt, aip, shodan, feodo, tf, iowl, cx)}
        if vt.status == "ok":
            add("virustotal_malicious", 35 if vt.data.get("malicious") else 15, vt.data)
        if aip.status == "ok":
            sc = int(aip.data.get("abuse_confidence_score") or 0)
            add(
                "abuseipdb_high" if sc >= 75 else "abuseipdb_medium",
                25 if sc >= 75 else 10,
                aip.data,
            )
        if feodo.status == "ok":
            add("feodo_listed", 30, feodo.data)
        if tf.status == "ok":
            add("threatfox_match", 30, tf.data.get("matches", [])[:2])
    elif kind == "hash":
        vt, tf, iowl, cx = await asyncio.gather(
            enrich.virustotal_lookup(
                refanged, "file", key=settings.key("virustotal_api_key"), timeout=timeout
            ),
            enrich.threatfox_lookup(
                refanged, key=settings.key("abusech_auth_key"), timeout=timeout
            ),
            enrich.intelowl_lookup(refanged, "hash", settings=settings),
            enrich.cortex_lookup(refanged, "hash", settings=settings),
        )
        sources = {r.source: r.as_dict() for r in (vt, tf, iowl, cx)}
        if vt.status == "ok":
            add("virustotal_malicious", 40 if vt.data.get("malicious") else 15, vt.data)
        if tf.status == "ok":
            add("threatfox_match", 30, tf.data.get("matches", [])[:2])
    if kind in ("ip", "hash") and iowl.status == "ok":
        bad = iowl.data.get("verdict") == "malicious"
        add("intelowl_malicious" if bad else "intelowl_suspicious", 35 if bad else 15, iowl.data)
    if kind in ("ip", "hash") and cx.status == "ok":
        bad = cx.data.get("verdict") == "malicious"
        add("cortex_malicious" if bad else "cortex_suspicious", 35 if bad else 15, cx.data)
    if kind == "email":
        hibp, hr = await asyncio.gather(
            enrich.hibp_lookup(refanged, key=settings.key("hibp_api_key"), timeout=timeout),
            enrich.hudsonrock_email_lookup(refanged, timeout=timeout),
        )
        sources = {hibp.source: hibp.as_dict(), "hudsonrock": hr.as_dict()}
        if hibp.status == "ok":
            add("hibp_breaches", 30, hibp.data)
        if hr.status == "ok":
            add("hudsonrock_email_compromised", 40, hr.data)

    score = min(100, sum(int(f["weight"]) for f in factors))
    verdict = "malicious" if score >= 60 else "suspicious" if score >= 25 else "clean"
    return {
        "input": value,
        "refanged": refanged,
        "type": kind,
        "verdict": verdict,
        "score": score,
        "factors": factors,
        "sources": sources,
    }
