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

There is no Triage page in the dashboard: `triage.auto` and `triage.inspect` run on their own
and their results show in each finding's drawer. The scam-message checker is API-only
(`POST /v1/fraud/analyze`). The endpoints below stay for scripts and integrations.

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
Feodo/PhaaS listed +30, IntelOwl +35 when two analyzers say malicious, else +15 when two flag it at all (same for Cortex), AbuseIPDB ≥75 +25, typosquat +12..20, new domain (<30d) +15,
fast-flux DNS +10, IDN homograph +15, email DMARC fail +15, brand spoof +25, reply-to
mismatch +15, malicious embedded URL +40, risky attachment +15 each.

## Keys (optional; `.env.example`)

`KOOPA_ABUSECH_AUTH_KEY` (URLhaus, ThreatFox, Feodo), `KOOPA_VIRUSTOTAL_API_KEY`,
`KOOPA_GOOGLE_SAFE_BROWSING_KEY`, `KOOPA_ABUSEIPDB_API_KEY`, `KOOPA_URLSCAN_API_KEY`,
`KOOPA_HIBP_API_KEY`, `KOOPA_LEAKIX_API_KEY`, `KOOPA_GOOGLE_CSE_KEY` +
`KOOPA_GOOGLE_CSE_CX` / `KOOPA_APIFY_TOKEN` (dorks collector), `KOOPA_SCREENSHOT_URL`.

## IntelOwl (optional, self-hosted)

[IntelOwl](https://github.com/intelowlproject/IntelOwl) (AGPL-3.0) runs many analyzers in one
job. It lives in this repo as the git submodule `integrations/intelowl` (pinned release); its services are part of the main `docker-compose.yml` (`intelowl-*`, own private network,
existing `intelowl_*` volumes), so `docker compose up -d` starts it and KOOPA reaches it at
`http://intelowl-nginx` (the default `KOOPA_INTELOWL_URL`); its web UI is on port 80. Run
`git submodule update --init` first on a fresh clone and copy
`integrations/intelowl/docker/env_file_app_template` / `env_file_postgres_template` to
`env_file_app` / `env_file_postgres` with your secrets. Set `KOOPA_INTELOWL_API_KEY` (an
IntelOwl API token); `KOOPA_INTELOWL_PLAYBOOK` picks the playbook (default
`FREE_TO_USE_ANALYZERS`). URL, email, IP and hash triage submit the domain/IP/hash, wait up to
150 s for the job, and count analyzers whose data-model `evaluation` is `malicious` or
`suspicious`. A single flagging analyzer does not score (Phishstats alone flags 8.8.8.8 and example.com); it still shows in the result. The result links to the job in IntelOwl. Put the analyzers' own API keys in
IntelOwl, not KOOPA.

## Cortex (optional, self-hosted)

[Cortex](https://github.com/TheHive-Project/Cortex) (AGPL-3.0) is TheHive Project's analyzer
engine. `docker compose up -d` starts `cortex` (image `thehiveproject/cortex:4.2.0-2`) with its
own Elasticsearch 7 (`cortex-elasticsearch`). Analyzers run in Cortex's own Docker daemon
(`--start-docker`), so the container is privileged; it does not get the host Docker socket.
UI: `http://localhost:19001` (`KOOPA_CORTEX_HOST_PORT`). First run: open the UI, update the
database, create the superadmin, an organisation and an org-admin user, enable the analyzers
you want (put their API keys in Cortex), then create an API key for that user and set
`KOOPA_CORTEX_API_KEY`. KOOPA reaches it at `http://cortex:9001` (`KOOPA_CORTEX_URL`).
URL, IP and hash triage run up to `KOOPA_CORTEX_MAX_ANALYZERS` (15) enabled analyzers for the
data type, wait up to `KOOPA_CORTEX_WAIT` (45 s; slower analyzers count as failed), and read each report's taxonomy levels;
like IntelOwl, it scores only when two analyzers flag the value.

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

## Sandbox inspection (`triage.inspect`)

Every 2 hours (`15 */2 * * *`, up to `max_findings: 8`, recheck after `recheck_days: 7`) it
takes the same open domain/URL findings as `triage.auto` (lookalike, phishing, parked,
fake-scheme, dork-hit; public platforms skipped) and opens each one in the
[Obscura](https://github.com/h4ckf0r0day/obscura) headless browser (`obscura` service,
started with the stack once `KOOPA_OBSCURA_TOKEN` is set, no host ports, private IPs blocked by Obscura and by KOOPA's public-host
check). Bare domains try `https://` first, then `http://`.

For each page it records the landing URL, title, visible text, form fields, outbound hosts and
a JPEG screenshot, then sends them (screenshot included; text only if the model rejects images)
to the AI Analyst LLM with a strict JSON schema: `kind` (phishing_login,
card_or_payment_harvest, fake_giveaway_or_scheme, scam_shop, malware_download, parked_or_for_sale,
brand_official, news_or_forum, unrelated_legit, under_construction, error_or_empty, other),
`impersonates_brand`, `data_requested`, `risk` (none/low/medium/high/critical), `confidence`,
`summary`, `reasons`. Page content is treated as untrusted data in the prompt.

Stored in `finding.evidence["inspection"]` (`status`: `ok`, `blocked` for Cloudflare/captcha
challenge pages, which are not classified, or `unreachable`). Heuristics stored next to the
verdict: `data_requested` (password, OTP, card, CNIC, phone, email inputs) and `exfil_hosts`
(api.telegram.org, Discord, Formspree, ngrok). The `triage.auto` reputation result is sent to
the model too.

**The AI verdict is the finding's severity.** With confidence ≥ 0.5 the risk sets the score:
critical 90, high 70, medium 50, low 25, none 5 (severity follows the usual bands). Risk `none`
(unrelated or official page) moves a `new`/`triaged` finding to `false_positive`. The old score
is kept in `risk_factors.pre_ai_score` and `risk_factors.ai_risk` marks it: re-sightings of the
same finding and `triage.auto` no longer change that score. Unreachable or bot-protected pages
keep their rule-based score. The finding drawer shows the
verdict and the screenshot; the screenshot is never exported (MISP/STIX/TAXII).

Setup: `KOOPA_OBSCURA_TOKEN` (32+ chars) in `.env`, `COMPOSE_PROFILES=sandbox`, and an AI
Analyst provider. Without an LLM the capture and heuristics are still stored.

## Live status (2026-12-22)

- `triage.inspect` first run (JazzCash): 8 findings. `jazzcash-app.live` → nginx default page,
  `under_construction`, medium; `jazzcash.com` → GoDaddy parked, low;
  `jazzc.ash.com.pk` → 404, low; 5 domains unreachable from this network (plain HTTP fails too).
  The official `jazzcash.com.pk` serves a Cloudflare Turnstile challenge to the sandbox.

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
