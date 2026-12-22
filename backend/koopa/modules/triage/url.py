"""Explainable URL/domain triage: keyless signals + optional threat-intel lookups."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from koopa.core.pipeline.normalize import domain_parts
from koopa.core.pipeline.textmatch import similarity, skeleton
from koopa.modules.triage import enrich
from koopa.modules.triage.settings import TriageSettings, get_triage_settings


def _registered(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return domain_parts(host)["registered_domain"] or host


def typosquat_signals(
    domain: str, brand_terms: list[str], official_domains: list[str]
) -> dict[str, Any]:
    """Compare a registered domain label with the tenant brand terms."""
    host = domain.lower().strip(".")
    try:
        parts = domain_parts(host)
        label = parts["label"] or host.split(".")[0]
    except Exception:
        label = host.split(".")[0]
    idn = "xn--" in host or not host.isascii()
    label_sk = skeleton(label).replace("-", "")
    matches: list[dict[str, Any]] = []
    for term in brand_terms:
        t = re.sub(r"[^a-z0-9]", "", skeleton(term).casefold())
        if len(t) < 3:
            continue
        sim = round(similarity(label_sk, t), 3)
        compact_hit = len(t) >= 4 and (t in label_sk or label_sk in t)
        if sim >= 0.78 or compact_hit:
            matches.append({"term": term, "similarity": sim, "compact": compact_hit})
    official = host in {d.lower().strip(".") for d in official_domains}
    matches.sort(key=lambda m: m["similarity"], reverse=True)
    return {
        "label": label,
        "idn": idn,
        "official": official,
        "matches": matches,
        "lookalike": bool(matches) and not official,
    }


async def triage_url(
    url: str,
    *,
    brand_terms: list[str] | None = None,
    official_domains: list[str] | None = None,
    settings: TriageSettings | None = None,
) -> dict[str, Any]:
    settings = settings or get_triage_settings()
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    host = (parts.hostname or "").lower()
    if not host:
        return {"url": raw, "error": "invalid URL", "verdict": "unknown", "score": 0, "factors": []}
    host_ip = enrich.is_ip(host)
    reg = host if host_ip else _registered(host)
    brand_terms = brand_terms or []
    official_domains = official_domains or []
    timeout = settings.http_timeout

    # keyless first: RDAP + DNS + typosquat
    rdap, dns = await asyncio.gather(
        enrich.rdap_lookup(reg, timeout=timeout), enrich.dns_lookup(reg)
    )
    typo = (
        typosquat_signals(reg, brand_terms, official_domains)
        if not host_ip
        else {"label": host, "idn": False, "official": False, "matches": [], "lookalike": False}
    )
    a_ips: list[str] = [ip for ip in (dns.data.get("a") or []) if enrich.is_public_ip(ip)]
    first_ip = host if host_ip else (a_ips[0] if a_ips else None)

    async def _keyed() -> dict[str, enrich.SourceResult]:
        vt_kind = "ip" if host_ip else "url"
        tasks = {
            "virustotal": enrich.virustotal_lookup(
                raw, vt_kind, key=settings.key("virustotal_api_key"), timeout=timeout
            ),
            "google_safe_browsing": enrich.gsb_lookup(
                raw, key=settings.key("google_safe_browsing_key"), timeout=timeout
            ),
            "urlhaus": enrich.urlhaus_lookup(
                host, key=settings.key("abusech_auth_key"), timeout=timeout
            ),
            "threatfox": enrich.threatfox_lookup(
                raw if parts.scheme in ("http", "https") else host,
                key=settings.key("abusech_auth_key"),
                timeout=timeout,
            ),
            "urlscan": enrich.urlscan_lookup(
                host, key=settings.key("urlscan_api_key"), timeout=timeout
            ),
            "phaas_tracker": enrich.phaas_lookup(host, settings=settings, timeout=timeout),
            "intelowl": enrich.intelowl_lookup(
                host if host_ip else reg, "ip" if host_ip else "domain", settings=settings
            ),
            "cortex": enrich.cortex_lookup(
                host if host_ip else reg, "ip" if host_ip else "domain", settings=settings
            ),
        }
        if host_ip:
            tasks["abuseipdb"] = enrich.abuseipdb_lookup(
                host, key=settings.key("abuseipdb_api_key"), timeout=timeout
            )
            tasks["shodan_internetdb"] = enrich.shodan_internetdb(host, timeout=timeout)
            tasks["feodo"] = enrich.feodo_lookup(host, settings=settings, timeout=timeout)
        else:
            tasks["leakix"] = enrich.leakix_lookup(
                reg, key=settings.key("leakix_api_key"), timeout=timeout
            )
            tasks["hudsonrock"] = enrich.hudsonrock_domain_lookup(reg, timeout=timeout)
            if first_ip:
                tasks["abuseipdb"] = enrich.abuseipdb_lookup(
                    first_ip, key=settings.key("abuseipdb_api_key"), timeout=timeout
                )
                tasks["shodan_internetdb"] = enrich.shodan_internetdb(first_ip, timeout=timeout)
                tasks["feodo"] = enrich.feodo_lookup(first_ip, settings=settings, timeout=timeout)
        names = list(tasks)
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)
        out: dict[str, enrich.SourceResult] = {}
        for name, res in zip(names, results, strict=True):
            if isinstance(res, Exception):
                out[name] = enrich.SourceResult(name, "error", error=f"{type(res).__name__}: {res}")
            else:
                out[name] = res
        return out

    keyed = await _keyed()
    sources: dict[str, enrich.SourceResult] = {"rdap": rdap, "dns": dns, **keyed}

    factors: list[dict[str, Any]] = []

    def add(signal: str, weight: int, detail: Any = None) -> None:
        factors.append(
            {
                "signal": signal,
                "weight": weight,
                **({"detail": detail} if detail is not None else {}),
            }
        )

    # keyless factors
    age = rdap.data.get("age_days") if rdap.status == "ok" else None
    if age is not None:
        if age < 30:
            add("new_domain", 15, f"{age} days old")
        elif age < 90:
            add("recent_domain", 8, f"{age} days old")
    if dns.data.get("fast_flux"):
        add(
            "fast_flux_dns",
            10,
            {"a_count": len(dns.data.get("a") or []), "ttl": dns.data.get("ttl")},
        )
    if typo.get("lookalike"):
        best = typo["matches"][0]
        add("typosquat", 20 if best["similarity"] >= 0.85 else 12, best)
    if typo.get("idn"):
        add("idn_homograph", 15, typo.get("label"))

    # keyed factors
    def s(name: str) -> enrich.SourceResult:
        return keyed.get(name) or enrich.SourceResult(name, "not_configured")

    vt = s("virustotal")
    if vt.status == "ok":
        mal = vt.data.get("malicious", 0)
        susp = vt.data.get("suspicious", 0)
        if mal:
            add("virustotal_malicious", 35, vt.data)
        elif susp:
            add("virustotal_suspicious", 15, vt.data)
    gsb = s("google_safe_browsing")
    if gsb.status == "ok":
        add("safe_browsing_match", 40, gsb.data.get("matches"))
    uh = s("urlhaus")
    if uh.status == "ok":
        add("urlhaus_listed", 30, uh.data)
    tf = s("threatfox")
    if tf.status == "ok":
        add("threatfox_match", 30, tf.data.get("matches", [])[:2])
    us = s("urlscan")
    if us.status == "ok" and us.data.get("malicious"):
        add("urlscan_malicious", 25, us.data)
    ph = s("phaas_tracker")
    if ph.status == "ok":
        add("phaas_tracker_listed", 30, ph.data.get("meta") or {})
    aip = s("abuseipdb")
    if aip.status == "ok":
        score = int(aip.data.get("abuse_confidence_score") or 0)
        if score >= 75:
            add("abuseipdb_high", 25, aip.data)
        elif score >= 25:
            add("abuseipdb_medium", 10, aip.data)
    fd = s("feodo")
    if fd.status == "ok":
        add("feodo_listed", 30, fd.data)
    io = s("intelowl")
    if io.status == "ok":
        if io.data.get("verdict") == "malicious":
            add("intelowl_malicious", 35, io.data)
        else:
            add("intelowl_suspicious", 15, io.data)
    cx = s("cortex")
    if cx.status == "ok":
        bad = cx.data.get("verdict") == "malicious"
        add("cortex_malicious" if bad else "cortex_suspicious", 35 if bad else 15, cx.data)
    lx = s("leakix")
    if lx.status == "ok":
        add("leakix_events", 12, lx.data)
    hr = s("hudsonrock")
    if hr.status == "ok":
        add("hudsonrock_infostealer", 20, hr.data)

    score = min(100, sum(int(f["weight"]) for f in factors))
    verdict = "malicious" if score >= 60 else "suspicious" if score >= 25 else "clean"
    ok_sources = [n for n, r in sources.items() if r.status == "ok"]
    return {
        "url": raw,
        "host": host,
        "registered_domain": reg,
        "verdict": verdict,
        "score": score,
        "factors": factors,
        "typosquat": typo,
        "age_days": age,
        "fast_flux": bool(dns.data.get("fast_flux")),
        "resolved_ips": a_ips[:10],
        "sources": {n: r.as_dict() for n, r in sources.items()},
        "sources_ok": ok_sources,
    }
