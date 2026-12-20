"""Explainable .eml email phishing triage."""

from __future__ import annotations

import asyncio
import email
import email.utils
import hashlib
import re
from email import policy
from typing import Any

from koopa.core.pipeline.textmatch import skeleton
from koopa.modules.triage import enrich
from koopa.modules.triage.settings import TriageSettings, get_triage_settings
from koopa.modules.triage.url import triage_url, typosquat_signals

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
RISKY_EXT = {
    ".exe",
    ".scr",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".hta",
    ".bat",
    ".cmd",
    ".ps1",
    ".lnk",
    ".iso",
    ".img",
    ".docm",
    ".xlsm",
    ".pptm",
    ".jar",
    ".apk",
    ".msi",
}
AUTH_RE = {k: re.compile(rf"\b{k}=(\w+)", re.I) for k in ("spf", "dkim", "dmarc")}
_HEADERS_KEEP = {
    "from",
    "to",
    "subject",
    "reply-to",
    "return-path",
    "date",
    "message-id",
    "received-spf",
    "authentication-results",
    "dkim-signature",
    "arc-authentication-results",
    "content-type",
}


def _addr_domain(value: str) -> str:
    m = re.search(r"@([\w.-]+)", value or "")
    return m.group(1).lower().strip(".") if m else ""


def _text_terms(text: str, terms: list[str]) -> list[str]:
    folded = text.casefold()
    sk = skeleton(folded)
    compact = re.sub(r"[\s\-_.]+", "", sk)
    found: list[str] = []
    for t in terms:
        t_cf = t.casefold().strip()
        if len(t_cf) < 3:
            continue
        t_compact = re.sub(r"[\s\-_.]+", "", skeleton(t_cf))
        if t_cf in folded or (len(t_compact) >= 4 and t_compact in compact):
            found.append(t)
    return found


def parse_eml(raw: bytes) -> dict[str, Any]:
    msg = email.message_from_bytes(raw, policy=policy.default)
    headers = {k: str(v) for k, v in msg.items() if k.lower() in _HEADERS_KEEP}
    auth_headers = " ".join(
        str(v)
        for k, v in msg.items()
        if k.lower() in ("authentication-results", "arc-authentication-results", "received-spf")
    )
    auth: dict[str, str | None] = {k: None for k in AUTH_RE}
    for k, pat in AUTH_RE.items():
        m = pat.search(auth_headers)
        if m:
            auth[k] = m.group(1).lower()
    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = str(part.get_content_disposition() or "")
        filename = part.get_filename()
        if filename or disp == "attachment":
            payload = part.get_payload(decode=True) or b""
            ext = (
                ("." + filename.rsplit(".", 1)[-1].lower()) if filename and "." in filename else ""
            )
            attachments.append(
                {
                    "filename": filename or "attachment",
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "content_type": ctype,
                    "extension": ext,
                }
            )
            continue
        if ctype in ("text/plain", "text/html"):
            try:
                content = str(part.get_content())
            except Exception:
                payload = part.get_payload(decode=True) or b""
                content = payload.decode("utf-8", errors="replace")
            (html_parts if ctype == "text/html" else text_parts).append(content)
    text = "\n".join(text_parts) or re.sub(r"<[^>]+>", " ", "\n".join(html_parts))
    all_text = "\n".join([text, *html_parts])
    urls = list(dict.fromkeys(u.rstrip(".,;:") for u in URL_RE.findall(all_text)))
    from_hdr = str(msg.get("From") or "")
    from_display, from_addr = email.utils.parseaddr(from_hdr)
    reply_to = str(msg.get("Reply-To") or "")
    return_path = str(msg.get("Return-Path") or "")
    return {
        "subject": str(msg.get("Subject") or ""),
        "from": from_hdr,
        "from_address": from_addr.lower(),
        "from_display": from_display,
        "from_domain": _addr_domain(from_addr),
        "reply_to": reply_to,
        "reply_to_domain": _addr_domain(reply_to),
        "return_path": return_path,
        "return_path_domain": _addr_domain(return_path),
        "auth": auth,
        "headers": headers,
        "urls": urls[:50],
        "attachments": attachments,
        "text": text[:20000],
    }


async def triage_email(
    raw: bytes,
    *,
    brand_terms: list[str] | None = None,
    official_domains: list[str] | None = None,
    settings: TriageSettings | None = None,
) -> dict[str, Any]:
    settings = settings or get_triage_settings()
    brand_terms = brand_terms or []
    official_domains = [d.lower().strip(".") for d in (official_domains or [])]
    parsed = parse_eml(raw)
    factors: list[dict[str, Any]] = []

    def add(signal: str, weight: int, detail: Any = None) -> None:
        factors.append(
            {
                "signal": signal,
                "weight": weight,
                **({"detail": detail} if detail is not None else {}),
            }
        )

    auth = parsed["auth"]
    if auth.get("dmarc") == "fail":
        add("dmarc_fail", 15)
    if auth.get("spf") == "fail":
        add("spf_fail", 8)
    if auth.get("dkim") == "fail":
        add("dkim_fail", 8)
    for k in ("spf", "dkim", "dmarc"):
        if auth.get(k) in ("softfail", "neutral"):
            add(f"{k}_softfail", 4)

    from_domain = parsed["from_domain"]
    official_sender = bool(from_domain and from_domain in official_domains)
    display_terms = _text_terms(f"{parsed['from_display']} {parsed['subject']}", brand_terms)
    if display_terms and from_domain and not official_sender:
        add("brand_spoof", 25, {"terms": display_terms, "from_domain": from_domain})
    if parsed["reply_to_domain"] and from_domain and parsed["reply_to_domain"] != from_domain:
        add("reply_to_mismatch", 15, {"reply_to": parsed["reply_to_domain"], "from": from_domain})
    if parsed["return_path_domain"] and from_domain and parsed["return_path_domain"] != from_domain:
        add(
            "return_path_mismatch",
            10,
            {"return_path": parsed["return_path_domain"], "from": from_domain},
        )
    typo = (
        typosquat_signals(from_domain, brand_terms, official_domains)
        if from_domain and not official_sender
        else {"lookalike": False, "matches": []}
    )
    if typo.get("lookalike"):
        add("sender_lookalike", 20, typo["matches"][0] if typo.get("matches") else {})

    async def _domain_and_urls() -> tuple[enrich.SourceResult, list[dict[str, Any]]]:
        rdap = (
            await enrich.rdap_lookup(from_domain, timeout=settings.http_timeout)
            if from_domain
            else enrich.SourceResult("rdap", "no_result")
        )
        urls = parsed["urls"][:5]
        results = await asyncio.gather(
            *(
                triage_url(
                    u,
                    brand_terms=brand_terms,
                    official_domains=official_domains,
                    settings=settings,
                )
                for u in urls
            ),
            return_exceptions=True,
        )
        url_out: list[dict[str, Any]] = []
        for u, res in zip(urls, results, strict=True):
            if isinstance(res, Exception):
                url_out.append({"url": u, "verdict": "unknown", "score": 0, "error": str(res)})
            else:
                url_out.append(
                    {
                        "url": u,
                        "verdict": res.get("verdict"),
                        "score": res.get("score"),
                        "factors": res.get("factors", []),
                    }
                )
        return rdap, url_out

    rdap, url_results = await _domain_and_urls()
    if rdap.status == "ok" and rdap.data.get("age_days") is not None and not official_sender:
        age = int(rdap.data["age_days"])
        if age < 30:
            add("sender_new_domain", 15, f"{age} days old")
        elif age < 90:
            add("sender_recent_domain", 8, f"{age} days old")
    mal_urls = [u for u in url_results if u.get("verdict") == "malicious"]
    sus_urls = [u for u in url_results if u.get("verdict") == "suspicious"]
    if mal_urls:
        add("malicious_url", 40, mal_urls[0]["url"])
    elif sus_urls:
        add("suspicious_url", 20, sus_urls[0]["url"])

    attachment_results: list[dict[str, Any]] = []
    risky_count = 0
    for att in parsed["attachments"]:
        item = dict(att)
        if att.get("extension") in RISKY_EXT:
            risky_count += 1
            item["risky_extension"] = True
        vt = await enrich.virustotal_lookup(
            att["sha256"],
            "file",
            key=settings.key("virustotal_api_key"),
            timeout=settings.http_timeout,
        )
        item["virustotal"] = vt.as_dict()
        if vt.status == "ok" and vt.data.get("malicious"):
            add("malicious_attachment", 30, att["filename"])
        attachment_results.append(item)
    if risky_count:
        add("risky_attachment_extension", min(30, 15 * risky_count), risky_count)

    score = min(100, sum(int(f["weight"]) for f in factors))
    verdict = "malicious" if score >= 60 else "suspicious" if score >= 25 else "clean"
    return {
        "subject": parsed["subject"],
        "from": parsed["from"],
        "from_domain": from_domain,
        "official_sender": official_sender,
        "verdict": verdict,
        "score": score,
        "factors": factors,
        "auth": auth,
        "reply_to_domain": parsed["reply_to_domain"],
        "return_path_domain": parsed["return_path_domain"],
        "urls": url_results,
        "attachments": attachment_results,
        "headers": parsed["headers"],
        "sender_age_days": rdap.data.get("age_days") if rdap.status == "ok" else None,
    }
