# Triage module

Package: `backend/koopa/modules/triage/` · API prefix `/v1/triage` · Dashboard page **Triage**

Explainable, multi-signal triage for URLs/domains, `.eml` emails and IOCs. Every source
degrades to `not_configured` when its API key is missing; keyless sources (RDAP, DNS,
Shodan InternetDB, URLScan search, PhaaS tracker feed, **Hudson Rock Cavalier** domain/email
infostealer lookup) always run.

**HIBP free alternative:** HIBP's account/domain API is paid; KOOPA uses Hudson Rock's free
keyless Cavalier API for domain infostealer counts (`hudsonrock_infostealer`, +20) and email
stealer exposure (`hudsonrock_email_compromised`, +40). HIBP remains optional
(`KOOPA_HIBP_API_KEY`).

## Endpoints

| Method | Path | Role | What it does |
|---|---|---|---|
| GET | `/v1/triage/sources` | viewer | Which enrichment sources are configured (never returns keys). |
| POST | `/v1/triage/url` | viewer | URL/domain triage: RDAP age, DNS fast-flux, typosquat/IDN, optional VT/GSB/AbuseIPDB/URLhaus/ThreatFox/Feodo/URLScan/LeakIX + PhaaS feed; returns verdict, 0–100 score, factors, per-source status. |
| POST | `/v1/triage/ioc` | viewer | Detect + refang an IOC (ip, domain, url, md5/sha1/sha256, email, CVE) and look it up (KEV/EPSS for CVEs; VT/AbuseIPDB/Shodan/Feodo/ThreatFox for IPs; URL triage for domains/URLs; HIBP for emails). |
| POST | `/v1/triage/email?filename=msg.eml&submit=false` | analyst | Raw `.eml` bytes → SPF/DKIM/DMARC auth results, sender domain age, brand spoof, Reply-To/Return-Path mismatch, embedded URL triage, attachment hashes/risky extensions (+ VT), score and factors. `submit=true` creates a `phishing-email` finding for malicious/suspicious mail. |
| POST | `/v1/triage/screenshot` | analyst | PNG screenshot via the optional browser service (`KOOPA_SCREENSHOT_URL`; compose profile `browser`). SSRF-guarded; returns 503 when not configured. |

## Scoring

Factors are additive weights capped at 100; verdict: `malicious` ≥ 60, `suspicious` ≥ 25,
else `clean`. Examples: Safe Browsing match +40, VirusTotal malicious +35, URLhaus/ThreatFox/
Feodo/PhaaS listed +30, AbuseIPDB ≥75 +25, typosquat +12..20, new domain (<30d) +15,
fast-flux DNS +10, IDN homograph +15, email DMARC fail +15, brand spoof +25, reply-to
mismatch +15, malicious embedded URL +40, risky attachment +15 each.

## Keys (optional; `.env.example`)

`KOOPA_ABUSECH_AUTH_KEY` (URLhaus, ThreatFox, Feodo), `KOOPA_VIRUSTOTAL_API_KEY`,
`KOOPA_GOOGLE_SAFE_BROWSING_KEY`, `KOOPA_ABUSEIPDB_API_KEY`, `KOOPA_URLSCAN_API_KEY`,
`KOOPA_HIBP_API_KEY`, `KOOPA_LEAKIX_API_KEY`, `KOOPA_GOOGLE_CSE_KEY` +
`KOOPA_GOOGLE_CSE_CX` / `KOOPA_APIFY_TOKEN` (dorks collector), `KOOPA_SCREENSHOT_URL`.

## Related collectors

- `exposure.dorks` — Google CSE / Apify dorks for brand mentions on t.me, Scribd, Pastebin
  (category `dork-hit`; needs a search API key). Google closed Custom Search JSON API to new
  projects (HTTP 403 `PERMISSION_DENIED`), so use `KOOPA_APIFY_TOKEN` (actor
  `apify/google-search-scraper`, about $1.80 per 1,000 result pages; the free plan's $5 credit
  covers roughly 2,700 pages). The client falls back to Apify when CSE fails. Each query starts a
  synchronous actor run, so one query can take 10–60 s.
- `exposure.nrd` — whoisds.com daily newly-registered-domains zip, matched against brand
  terms (category `lookalike-domain`; keyless).
- `fraud.phaas` — marketplace PhaaS tracker (`malek-alhu/marketplace-phaas-tracker`
  `feeds/domains.txt` + `docs/indicators.csv`) brand/domain matches (category `fake-scheme`).

## Live status (2026-12-21)

- URL triage `https://jazzcash-app.live/` → `clean 12` (typosquat, domain age 341d);
  official `https://jazzcash.com.pk/` → `clean 0`.
- IOC `CVE-2021-44228` → `malicious 75` (`in_cisa_kev` + `epss_high`).
- IOC `hxxp://jazzcash-app[.]live` → `url`, `clean 12` (typosquat after refang).
- `.eml` test (spoofed JazzCash sender, DMARC fail) → `malicious 91`.
- `exposure.nrd` and `fraud.phaas` ran `ok` with 0 brand matches for HBL/JazzCash today.
- `exposure.dorks` (2026-12-21, brand JazzCash): CSE 403 → Apify, `ok`, 31 `dork-hit` findings
  (Telegram/Scribd/Pastebin mentions to review). Screenshot endpoint returns 503 until the
  `browser` profile service is started.
