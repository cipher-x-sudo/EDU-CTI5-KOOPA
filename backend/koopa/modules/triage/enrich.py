"""Enrichment sources for triage (all optional / gracefully not-configured).

Keyless: RDAP domain age, DNS (fast-flux), Shodan InternetDB, URLScan search, PhaaS tracker feed.
Keyed: VirusTotal, Google Safe Browsing, AbuseIPDB, abuse.ch URLhaus/ThreatFox/Feodo, LeakIX, HIBP.
Self-hosted: IntelOwl (one job runs a playbook of many analyzers).
"""

from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from koopa.modules.triage.settings import TriageSettings

log = logging.getLogger("koopa.triage.enrich")

UA = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"
PHAAS_DOMAINS_URL = (
    "https://raw.githubusercontent.com/malek-alhu/marketplace-phaas-tracker/main/feeds/domains.txt"
)
PHAAS_INDICATORS_URL = "https://raw.githubusercontent.com/malek-alhu/marketplace-phaas-tracker/main/docs/indicators.csv"


@dataclass
class SourceResult:
    source: str
    status: str  # ok | no_result | not_configured | error
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "status": self.status,
            "data": self.data,
            **({"error": self.error} if self.error else {}),
        }


def _na(source: str) -> SourceResult:
    return SourceResult(source, "not_configured")


def _err(source: str, exc: Exception) -> SourceResult:
    return SourceResult(source, "error", error=f"{type(exc).__name__}: {exc}"[:300])


async def _get_json(
    client: httpx.AsyncClient, url: str, *, headers: dict[str, str] | None = None, **kw: Any
) -> httpx.Response:
    return await client.get(url, headers=headers, **kw)


# ---------------------------------------------------------------- keyless


async def rdap_lookup(
    domain: str, *, timeout: float = 15.0, client: httpx.AsyncClient | None = None
) -> SourceResult:
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout, follow_redirects=True)
    try:
        resp = await client.get(f"https://rdap.org/domain/{quote(domain)}")
        if resp.status_code == 404:
            return SourceResult("rdap", "no_result")
        resp.raise_for_status()
        body = resp.json()
        created: datetime | None = None
        for ev in body.get("events") or []:
            if str(ev.get("eventAction") or "").lower() in ("registration", "creation"):
                try:
                    created = datetime.fromisoformat(
                        str(ev.get("eventDate") or "").replace("Z", "+00:00")
                    )
                except ValueError:
                    created = None
                break
        if created and created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        age_days = None
        if created:
            age_days = max(0, (datetime.now(UTC) - created).days)
        data: dict[str, Any] = {
            "created": created.isoformat() if created else None,
            "age_days": age_days,
        }
        entities = body.get("entities") or []
        for ent in entities:
            if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray") or []
                if len(vcard) > 1 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            data["registrar"] = str(item[3])
                            break
                break
        return SourceResult("rdap", "ok", data)
    except Exception as exc:
        return _err("rdap", exc)
    finally:
        if own:
            await client.aclose()


def _dns_blocking(domain: str) -> dict[str, Any]:
    import dns.resolver

    out: dict[str, Any] = {"a": [], "aaaa": [], "mx": 0, "ns": 0, "ttl": None}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 6.0
    resolver.timeout = 4.0
    try:
        ans = resolver.resolve(domain, "A")
        out["a"] = sorted(str(r) for r in ans)
        if ans.rrset is not None:
            out["ttl"] = int(ans.rrset.ttl)
    except Exception:
        pass
    for rtype, key in (("AAAA", "aaaa"), ("MX", "mx"), ("NS", "ns")):
        try:
            ans = resolver.resolve(domain, rtype)
            if key in ("mx", "ns"):
                out[key] = len(list(ans))
            else:
                out[key] = sorted(str(r) for r in ans)
        except Exception:
            pass
    out["fast_flux"] = len(out["a"]) >= 4 or (
        out["ttl"] is not None and out["ttl"] <= 60 and len(out["a"]) >= 2
    )
    return out


async def dns_lookup(domain: str) -> SourceResult:
    try:
        data = await asyncio.to_thread(_dns_blocking, domain)
        status = "ok" if (data["a"] or data["aaaa"] or data["mx"] or data["ns"]) else "no_result"
        return SourceResult("dns", status, data)
    except Exception as exc:
        return _err("dns", exc)


async def shodan_internetdb(
    ip: str, *, timeout: float = 12.0, client: httpx.AsyncClient | None = None
) -> SourceResult:
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.get(f"https://internetdb.shodan.io/{quote(ip)}")
        if resp.status_code == 404:
            return SourceResult("shodan_internetdb", "no_result")
        resp.raise_for_status()
        body = resp.json()
        data = {
            "ports": body.get("ports") or [],
            "hostnames": body.get("hostnames") or [],
            "tags": body.get("tags") or [],
            "vulns": body.get("vulns") or [],
        }
        return SourceResult("shodan_internetdb", "ok" if any(data.values()) else "no_result", data)
    except Exception as exc:
        return _err("shodan_internetdb", exc)
    finally:
        if own:
            await client.aclose()


async def urlscan_lookup(
    target: str,
    *,
    key: str | None = None,
    timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    headers = {"User-Agent": UA, **({"API-Key": key} if key else {})}
    try:
        resp = await client.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{target}", "size": 10},
            headers=headers,
        )
        if resp.status_code >= 400:
            return SourceResult("urlscan", "error", error=f"HTTP {resp.status_code}")
        body = resp.json()
        results = body.get("results") or []
        malicious = sum(
            1 for r in results if ((r.get("verdicts") or {}).get("overall") or {}).get("malicious")
        )
        data = {
            "total": body.get("total", len(results)),
            "malicious": malicious,
            "samples": [
                {
                    "url": (r.get("page") or {}).get("url"),
                    "time": r.get("task", {}).get("time"),
                    "malicious": bool(
                        ((r.get("verdicts") or {}).get("overall") or {}).get("malicious")
                    ),
                }
                for r in results[:5]
            ],
        }
        return SourceResult("urlscan", "ok" if results else "no_result", data)
    except Exception as exc:
        return _err("urlscan", exc)
    finally:
        if own:
            await client.aclose()


async def _phaas_sets(
    settings: TriageSettings, timeout: float
) -> tuple[set[str], dict[str, dict[str, str]], str | None]:
    cache = Path(settings.cache_dir) / "phaas.json"
    if cache.is_file():
        age = time.time() - cache.stat().st_mtime
        if age < 6 * 3600:
            try:
                raw = json.loads(cache.read_text(encoding="utf-8"))
                return set(raw.get("domains") or []), raw.get("indicators") or {}, None
            except (OSError, json.JSONDecodeError):
                pass
    domains: set[str] = set()
    indicators: dict[str, dict[str, str]] = {}
    err: str | None = None
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            r = await client.get(PHAAS_DOMAINS_URL, headers={"User-Agent": UA})
            if r.status_code == 200:
                for line in r.text.splitlines():
                    line = line.strip().lower()
                    if line and not line.startswith("#"):
                        domains.add(line)
            else:
                err = f"domains HTTP {r.status_code}"
            r2 = await client.get(PHAAS_INDICATORS_URL, headers={"User-Agent": UA})
            if r2.status_code == 200:
                for row in csv.DictReader(io.StringIO(r2.text)):
                    ind = str(row.get("indicator") or "").strip().lower()
                    if ind:
                        indicators[ind] = {k: str(v or "") for k, v in row.items()}
            elif not err:
                err = f"indicators HTTP {r2.status_code}"
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
    if domains or indicators:
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(
                json.dumps({"domains": sorted(domains), "indicators": indicators}), encoding="utf-8"
            )
        except OSError:
            pass
    return domains, indicators, err


async def phaas_lookup(
    host: str, *, settings: TriageSettings, timeout: float = 15.0
) -> SourceResult:
    try:
        domains, indicators, err = await _phaas_sets(settings, timeout)
        if err and not domains and not indicators:
            return SourceResult("phaas_tracker", "error", error=err)
        host = host.lower().strip(".")
        meta = indicators.get(host) or {}
        hit = host in indicators or host in domains
        if not hit:
            for d in domains:
                if host.endswith("." + d):
                    hit = True
                    meta = meta or indicators.get(d, {})
                    break
        if not hit:
            return SourceResult("phaas_tracker", "no_result")
        return SourceResult(
            "phaas_tracker",
            "ok",
            {
                "hit": True,
                "meta": meta,
                "tracked_domains": len(domains),
                "indicators": len(indicators),
            },
        )
    except Exception as exc:
        return _err("phaas_tracker", exc)


# ---------------------------------------------------------------- keyed


def _vt_stats(body: dict[str, Any]) -> dict[str, Any]:
    attrs = (body.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    return {
        "malicious": int(stats.get("malicious") or 0),
        "suspicious": int(stats.get("suspicious") or 0),
        "harmless": int(stats.get("harmless") or 0),
        "undetected": int(stats.get("undetected") or 0),
        "reputation": attrs.get("reputation"),
    }


async def virustotal_lookup(
    value: str,
    kind: str,
    *,
    key: str | None,
    timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    if not key:
        return _na("virustotal")
    import base64

    if kind == "url":
        vid = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        path = f"urls/{vid}"
    elif kind == "domain":
        path = f"domains/{quote(value)}"
    elif kind == "ip":
        path = f"ip_addresses/{quote(value)}"
    else:
        path = f"files/{quote(value)}"
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.get(
            f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key}
        )
        if resp.status_code == 404:
            return SourceResult("virustotal", "no_result")
        if resp.status_code == 401:
            return SourceResult("virustotal", "error", error="API key rejected")
        resp.raise_for_status()
        stats = _vt_stats(resp.json())
        status = "ok" if stats["malicious"] or stats["suspicious"] else "no_result"
        return SourceResult("virustotal", status, stats)
    except Exception as exc:
        return _err("virustotal", exc)
    finally:
        if own:
            await client.aclose()


async def gsb_lookup(
    url: str,
    *,
    key: str | None,
    timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    if not key:
        return _na("google_safe_browsing")
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    payload = {
        "client": {"clientId": "koopa", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = await client.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": key},
            json=payload,
        )
        if resp.status_code >= 400:
            return SourceResult("google_safe_browsing", "error", error=f"HTTP {resp.status_code}")
        matches = resp.json().get("matches") or []
        if not matches:
            return SourceResult("google_safe_browsing", "no_result")
        return SourceResult(
            "google_safe_browsing",
            "ok",
            {"matches": [m.get("threatType") for m in matches]},
        )
    except Exception as exc:
        return _err("google_safe_browsing", exc)
    finally:
        if own:
            await client.aclose()


async def abuseipdb_lookup(
    ip: str,
    *,
    key: str | None,
    timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    if not key:
        return _na("abuseipdb")
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
        )
        if resp.status_code == 401:
            return SourceResult("abuseipdb", "error", error="API key rejected")
        resp.raise_for_status()
        d = resp.json().get("data") or {}
        score = int(d.get("abuseConfidenceScore") or 0)
        data = {
            "abuse_confidence_score": score,
            "total_reports": d.get("totalReports"),
            "country": d.get("countryCode"),
            "usage_type": d.get("usageType"),
            "is_public": d.get("isPublic"),
        }
        return SourceResult("abuseipdb", "ok" if score > 0 else "no_result", data)
    except Exception as exc:
        return _err("abuseipdb", exc)
    finally:
        if own:
            await client.aclose()


INTELOWL_DONE = {"reported_without_fails", "reported_with_fails", "failed", "killed"}


def _intelowl_raw_eval(name: str, report: dict[str, Any]) -> str:
    """Verdict for analyzers that leave IntelOwl's data-model evaluation empty."""
    if name == "Pulsedive":
        risk = str(report.get("risk") or "").lower()
        return (
            "malicious"
            if risk in ("high", "critical")
            else "suspicious"
            if risk == "medium"
            else ""
        )
    if name == "HybridAnalysis_Get_Observable":
        found = {str(r.get("verdict") or "").lower() for r in report.get("reports") or []}
        return next((v for v in ("malicious", "suspicious") if v in found), "")
    return ""  # OTX only lists pulses; even harmless test files have some, so it does not score


async def intelowl_lookup(
    value: str,
    classification: str,
    *,
    settings: TriageSettings,
    poll: float = 3.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    """Run the configured IntelOwl playbook on an ip/domain/url and collect analyzer verdicts."""
    base, key = settings.intelowl_url.strip().rstrip("/"), settings.key("intelowl_api_key")
    if not (base and key):
        return _na("intelowl")
    own = client is None
    client = client or httpx.AsyncClient(timeout=settings.http_timeout)
    headers = {"Authorization": f"Token {key}", "User-Agent": UA}
    try:
        resp = await client.post(
            f"{base}/api/analyze_observable",
            json={
                "observable_name": value,
                "observable_classification": classification,
                "playbook_requested": settings.intelowl_playbook,
            },
            headers=headers,
        )
        if resp.status_code in (401, 403):
            return SourceResult("intelowl", "error", error="API key rejected")
        if resp.status_code >= 400:
            return SourceResult("intelowl", "error", error=f"HTTP {resp.status_code}")
        job_id = resp.json()["job_id"]
        deadline = time.monotonic() + settings.intelowl_wait
        while True:
            job = (await client.get(f"{base}/api/jobs/{job_id}", headers=headers)).json()
            if job.get("status") in INTELOWL_DONE:
                break
            if time.monotonic() > deadline:
                return SourceResult("intelowl", "error", error=f"job {job_id} still running")
            await asyncio.sleep(poll)
        # shortcut: verdicts come from IntelOwl's data model plus raw reports of Pulsedive and
        # Hybrid Analysis; add a reader to _intelowl_raw_eval for other analyzers you key.
        verdicts: dict[str, list[str]] = {"malicious": [], "suspicious": []}
        reports = job.get("analyzer_reports") or []
        for r in reports:
            ev = str((r.get("data_model") or {}).get("evaluation") or "").lower()
            ev = ev or _intelowl_raw_eval(str(r.get("name")), r.get("report") or {})
            if ev in verdicts:
                verdicts[ev].append(str(r.get("name")))
        # One analyzer alone is not enough: Phishstats calls 8.8.8.8 and example.com malicious
        # because phishing once touched them. A signal needs two analyzers to flag it.
        hit = len(verdicts["malicious"]) + len(verdicts["suspicious"]) >= 2
        data = {
            "job_id": job_id,
            "job_url": f"{base}/jobs/{job_id}",
            "analyzers": len(reports),
            "verdict": "malicious"
            if len(verdicts["malicious"]) >= 2
            else "suspicious"
            if hit
            else "clean",
            **verdicts,
        }
        return SourceResult("intelowl", "ok" if hit else "no_result", data)
    except Exception as exc:
        return _err("intelowl", exc)
    finally:
        if own:
            await client.aclose()


CORTEX_LEVELS = {"malicious", "suspicious"}
# Noise on domains: TorBlutmagie matches node names ("5 nodes" for example.com), TweetFeed
# flags any domain someone tweeted (example.com). Both are fine for IPs.
CORTEX_SKIP = {"domain": ("TorBlutmagie", "TweetFeed")}


async def cortex_lookup(
    value: str,
    data_type: str,
    *,
    settings: TriageSettings,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    """Run every Cortex analyzer the org enabled for ``data_type`` (ip/domain/url/hash).

    Same rule as IntelOwl: a signal needs two analyzers whose taxonomies say malicious or
    suspicious; one alone is shown but does not score.
    """
    base, key = settings.cortex_url.strip().rstrip("/"), settings.key("cortex_api_key")
    if not (base and key):
        return _na("cortex")
    own = client is None
    client = client or httpx.AsyncClient(timeout=settings.cortex_wait + settings.http_timeout)
    headers = {"Authorization": f"Bearer {key}", "User-Agent": UA}
    try:
        resp = await client.get(f"{base}/api/analyzer/type/{data_type}", headers=headers)
        if resp.status_code in (401, 403):
            return SourceResult("cortex", "error", error="API key rejected")
        if resp.status_code >= 400:
            return SourceResult("cortex", "error", error=f"HTTP {resp.status_code}")
        skip = CORTEX_SKIP.get(data_type, ())
        analyzers = [a for a in resp.json() if not str(a.get("name", "")).startswith(skip)]
        analyzers = analyzers[: settings.cortex_max_analyzers]
        if not analyzers:
            return SourceResult("cortex", "no_result", {"analyzers": 0})

        async def run(a: dict[str, Any]) -> tuple[str, str]:
            name = str(a.get("name") or a.get("id"))
            try:
                job = await client.post(
                    f"{base}/api/analyzer/{a['id']}/run",
                    json={"data": value, "dataType": data_type, "tlp": 2, "message": "KOOPA"},
                    headers=headers,
                )
                job.raise_for_status()
                rep = await client.get(
                    f"{base}/api/job/{job.json()['id']}/waitreport",
                    params={"atMost": f"{int(settings.cortex_wait)}seconds"},
                    headers=headers,
                )
                body = rep.json()
                if body.get("status") != "Success":  # Failure, or still running after atMost
                    return name, "error"
                tax = ((body.get("report") or {}).get("summary") or {}).get("taxonomies")
                levels = {str(t.get("level", "")).lower() for t in tax or []}
                top = "malicious" if "malicious" in levels else "suspicious"
                return name, top if levels & CORTEX_LEVELS else "clean"
            except Exception:  # noqa: BLE001 - one broken analyzer must not hide the rest
                return name, "error"

        results = await asyncio.gather(*(run(a) for a in analyzers))
        verdicts: dict[str, list[str]] = {"malicious": [], "suspicious": []}
        for name, v in results:
            if v in verdicts:
                verdicts[v].append(name)
        hit = len(verdicts["malicious"]) + len(verdicts["suspicious"]) >= 2
        data = {
            "analyzers": len(analyzers),
            "failed": [n for n, v in results if v == "error"],
            "verdict": "malicious"
            if len(verdicts["malicious"]) >= 2
            else "suspicious"
            if hit
            else "clean",
            **verdicts,
        }
        return SourceResult("cortex", "ok" if hit else "no_result", data)
    except Exception as exc:
        return _err("cortex", exc)
    finally:
        if own:
            await client.aclose()


async def urlhaus_lookup(
    host: str,
    *,
    key: str | None,
    timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    if not key:
        return _na("urlhaus")
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": host},
            headers={"Auth-Key": key},
        )
        if resp.status_code == 401:
            return SourceResult("urlhaus", "error", error="Auth-Key rejected")
        if resp.status_code >= 400:
            return SourceResult("urlhaus", "error", error=f"HTTP {resp.status_code}")
        body = resp.json()
        if body.get("query_status") != "ok":
            return SourceResult("urlhaus", "no_result")
        urls = body.get("urls") or []
        return SourceResult(
            "urlhaus",
            "ok",
            {"url_count": len(urls), "urlhaus_reference": body.get("urlhaus_reference")},
        )
    except Exception as exc:
        return _err("urlhaus", exc)
    finally:
        if own:
            await client.aclose()


async def threatfox_lookup(
    ioc: str,
    *,
    key: str | None,
    timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    if not key:
        return _na("threatfox")
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "search_ioc", "search_term": ioc},
            headers={"Auth-Key": key},
        )
        if resp.status_code == 401:
            return SourceResult("threatfox", "error", error="Auth-Key rejected")
        if resp.status_code >= 400:
            return SourceResult("threatfox", "error", error=f"HTTP {resp.status_code}")
        body = resp.json()
        rows = body.get("data") if body.get("query_status") == "ok" else None
        if not isinstance(rows, list) or not rows:
            return SourceResult("threatfox", "no_result")
        return SourceResult(
            "threatfox",
            "ok",
            {
                "matches": [
                    {
                        "ioc": r.get("ioc"),
                        "threat_type": r.get("threat_type"),
                        "malware": r.get("malware_printable") or r.get("malware"),
                        "confidence_level": r.get("confidence_level"),
                        "first_seen": r.get("first_seen"),
                    }
                    for r in rows[:5]
                ]
            },
        )
    except Exception as exc:
        return _err("threatfox", exc)
    finally:
        if own:
            await client.aclose()


async def _feodo_ips(settings: TriageSettings, timeout: float) -> tuple[set[str], str | None]:
    cache = Path(settings.cache_dir) / "feodo_ips.json"
    if cache.is_file() and time.time() - cache.stat().st_mtime < 3600:
        try:
            return set(json.loads(cache.read_text(encoding="utf-8"))), None
        except (OSError, json.JSONDecodeError):
            pass
    key = settings.key("abusech_auth_key")
    if not key:
        return set(), "not_configured"
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(
                "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
                headers={"Auth-Key": key},
            )
        if resp.status_code >= 400:
            return set(), f"HTTP {resp.status_code}"
        rows = resp.json()
        ips = {
            str(r.get("ip_address")) for r in rows if isinstance(r, dict) and r.get("ip_address")
        }
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(sorted(ips)), encoding="utf-8")
        except OSError:
            pass
        return ips, None
    except Exception as exc:
        return set(), f"{type(exc).__name__}: {exc}"


async def feodo_lookup(ip: str, *, settings: TriageSettings, timeout: float = 15.0) -> SourceResult:
    ips, err = await _feodo_ips(settings, timeout)
    if err == "not_configured":
        return _na("feodo")
    if err:
        return SourceResult("feodo", "error", error=err)
    if ip in ips:
        return SourceResult("feodo", "ok", {"listed": True})
    return SourceResult("feodo", "no_result")


async def leakix_lookup(
    domain: str,
    *,
    key: str | None,
    timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    if not key:
        return _na("leakix")
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.get(
            f"https://leakix.net/api/host/{quote(domain)}",
            headers={"api-key": key, "Accept": "application/json"},
        )
        if resp.status_code == 404:
            return SourceResult("leakix", "no_result")
        if resp.status_code in (401, 403):
            return SourceResult("leakix", "error", error="API key rejected")
        resp.raise_for_status()
        body = resp.json()
        events = body.get("Events") or body.get("events") or []
        if not events:
            return SourceResult("leakix", "no_result")
        return SourceResult(
            "leakix",
            "ok",
            {
                "events": len(events),
                "severity": [e.get("severity") for e in events[:5] if isinstance(e, dict)],
            },
        )
    except Exception as exc:
        return _err("leakix", exc)
    finally:
        if own:
            await client.aclose()


async def hibp_lookup(
    account: str,
    *,
    key: str | None,
    timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> SourceResult:
    if not key:
        return _na("hibp")
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(account)}",
            params={"truncateResponse": "true"},
            headers={"hibp-api-key": key, "User-Agent": UA},
        )
        if resp.status_code == 404:
            return SourceResult("hibp", "no_result")
        if resp.status_code == 401:
            return SourceResult("hibp", "error", error="API key rejected")
        resp.raise_for_status()
        rows = resp.json() or []
        return SourceResult(
            "hibp", "ok" if rows else "no_result", {"breaches": [r.get("Name") for r in rows]}
        )
    except Exception as exc:
        return _err("hibp", exc)
    finally:
        if own:
            await client.aclose()


HUDSONROCK_BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"


async def hudsonrock_domain_lookup(
    domain: str, *, timeout: float = 15.0, client: httpx.AsyncClient | None = None
) -> SourceResult:
    """Hudson Rock free Cavalier API: infostealer exposure counts for a domain."""
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.get(
            f"{HUDSONROCK_BASE}/search-by-domain",
            params={"domain": domain},
            headers={"User-Agent": UA, "Accept": "application/json"},
        )
        if resp.status_code in (400, 404):
            return SourceResult("hudsonrock", "no_result")
        if resp.status_code >= 400:
            return SourceResult("hudsonrock", "error", error=f"HTTP {resp.status_code}")
        body = resp.json()
        stats = body.get("stats") if isinstance(body.get("stats"), dict) else {}
        employees = int(stats.get("totalEmployees") or body.get("totalEmployees") or 0)
        users = int(stats.get("totalUsers") or body.get("totalUsers") or 0)
        third = int(stats.get("totalThirdParties") or body.get("totalThirdParties") or 0)
        families = body.get("stealerFamilies") or {}
        total = employees + users + third
        if total <= 0:
            return SourceResult("hudsonrock", "no_result")
        return SourceResult(
            "hudsonrock",
            "ok",
            {
                "employees": employees,
                "users": users,
                "third_party": third,
                "total": total,
                "stealer_families": sorted(families)[:10] if isinstance(families, dict) else [],
            },
        )
    except Exception as exc:
        return _err("hudsonrock", exc)
    finally:
        if own:
            await client.aclose()


async def hudsonrock_email_lookup(
    email: str, *, timeout: float = 15.0, client: httpx.AsyncClient | None = None
) -> SourceResult:
    """Hudson Rock free Cavalier API: stealer exposure for an email address."""
    own = client is None
    client = client or httpx.AsyncClient(timeout=timeout)
    try:
        resp = await client.get(
            f"{HUDSONROCK_BASE}/search-by-email",
            params={"email": email},
            headers={"User-Agent": UA, "Accept": "application/json"},
        )
        if resp.status_code in (400, 404):
            return SourceResult("hudsonrock", "no_result")
        if resp.status_code >= 400:
            return SourceResult("hudsonrock", "error", error=f"HTTP {resp.status_code}")
        body = resp.json()
        data = body.get("data") if isinstance(body.get("data"), dict) else body
        stealers = data.get("stealers") or body.get("stealers") or []
        compromised = bool(
            data.get("compromised")
            or body.get("compromised")
            or stealers
            or data.get("users")
            or data.get("employees")
            or data.get("total")
        )
        if not compromised:
            return SourceResult("hudsonrock", "no_result")
        return SourceResult(
            "hudsonrock",
            "ok",
            {
                "compromised": True,
                "stealers": stealers[:10] if isinstance(stealers, list) else [],
                "keys": sorted(k for k in data if isinstance(k, str))[:15],
            },
        )
    except Exception as exc:
        return _err("hudsonrock", exc)
    finally:
        if own:
            await client.aclose()


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
        return ip.is_global
    except ValueError:
        return False


def host_of(url: str) -> str:
    from urllib.parse import urlsplit

    raw = url if "://" in url else f"http://{url}"
    try:
        return (urlsplit(raw).hostname or "").lower()
    except ValueError:
        return ""


_REFANG = (
    (re.compile(r"hxxp", re.I), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[:\]|\(:\)"), ":"),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.I), "@"),
    (re.compile(r"h\[tt\]p", re.I), "http"),
)


def refang(value: str) -> str:
    out = value.strip()
    for pat, repl in _REFANG:
        out = pat.sub(repl, out)
    return out
