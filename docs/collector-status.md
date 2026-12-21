# Collector status

Live verification matrix for KOOPA collectors and the network helpers they depend on.
Re-run with:

```bash
koopa verify-collectors --live --record --brand HBL --domains hbl.com,hblibank.com.pk
```

Fixtures (trimmed, redacted) live under `backend/tests/fixtures/live/`. Contract tests:
`backend/tests/test_verify_collectors.py`.

## Real end-to-end run (2026-12-20)

Fresh stack (`docker compose up -d --build`), tenant `real-proof` created with the CLI, assets
brand `JazzCash` + domain `jazzcash.com.pk` (passive only, not `scan_authorized`). Collectors were
queued through `POST /v1/collectors/<name>/run`, so the real scheduler → collector → Redis stream
→ worker → finding path ran (no fixtures, no `--ingest`).

| Collector | Status | Events | What landed |
|---|---|---|---|
| `exposure.typosquat` | ok | 12 | 12 `lookalike-domain` findings (7 high, 5 medium) |
| `identity.hudsonrock` | ok | 1 | 1 critical `infostealer-infection` finding (Hudson Rock: 12,390 compromised credentials — 12,384 users, 3 employees, 3 third-party) |
| `surface.subdomains` | ok | 79 | 79 hosts + 79 `new-subdomain` exposures |
| `surface.email-security` | ok | 3 | `dmarc_missing` (high), `mta_sts_missing` (low), `tls_rpt_missing` (low) |
| `exposure.page-check` | ok | 0 | no live candidate page flagged |
| `exposure.phish-feeds` | ok | 0 | no OpenPhish hit this run |
| `surface.tls-cert` | ok | 0 | no certificate warning |
| `exposure.ct-stream` | error | 0 | `ct-stream timeout after 60s` (public CT); fixed in Slice 3 with self-hosted certstream-server-go |
| `ai_threats.model-watch` | ok | 0 | no matching Hugging Face model |
| `darkweb.ransomware-feed` | ok | 0 | no victim mention |

Alert path: webhook channel to `webhook-receiver` + rule `min_severity=high`. Test delivery sent.
A real high finding (`jazzcash-app.live`) was resolved, then re-observed live by a typosquat re-run:
finding reopened → one delivery with valid HMAC signature (`alert_deliveries.status = sent`).

Notes from the run:
- `jazzcash.com` and `jazzcash.pk` came back as tld-swap candidates; they may be official or
  defensive registrations. Candidates, not proof of abuse.
- Fixed: scheduler no longer exits when Postgres is still starting up at boot; `abandon_stale_runs`
  runs only inside the guarded tick loop (regression test added).
- Fixed: lookalike titles now say `(<kind> permutation of <domain>)` instead of `subdomain of`.

### Slice 1 feeds (2026-12-20)

- `exposure.phish-feeds` now reads OpenPhish + phishdestroy/destroylist (`list.txt`, 243,990
  domains) + Phishing.Database (`phishing-links-ACTIVE.txt` 60,664 URLs and
  `phishing-domains-ACTIVE.txt` 393,366 domains) + optional URLhaus. Live verify for HBL:
  **ok, 6 events**; ingested for tenant `real-proof` → 6 `phishing-url` findings (medium, risk 42).
  `phishing-domains-ACTIVE.txt` returned HTTP 403 on two runs; the run stays ok if any feed answers.
- Matching tightened: only host + path are matched (query strings ignored), and short brand terms
  (<4 chars, e.g. HBL/UBL) need a host-label/path-token boundary match with digit lookalikes only
  (`hb1`→`hbl`, but `hbi` no longer matches). Before this, `hbl` matched inside `ahblackstone.com`
  and URL query strings.
- `darkweb.ransomware-feed` adds `cyberiskvision/dls-monitor` `posts.json` as a third source.
  Live run: **ok, 0 events** (no HBL/JazzCash victim match). Its latest post is 2026-11-07, so the
  client returned 0 fresh rows within `recent_days=30` — the source is currently stale, not active.
- Fixed: `koopa verify-collectors` crashed inside the Docker image writing a sample fixture into
  site-packages; `FIXTURES_ROOT` now falls back to a writable temp dir when tests/ is not present.

### Slice 2 collectors (2026-12-20)

- New `exposure.social-impersonation` (maigret 0.6.7 CLI, MIT) and `exposure.fake-apps`
  (google-play-scraper 1.4.0, MIT), both in the `exposure` extra and Docker image.
  Live run for tenant `real-proof` (HBL + JazzCash assets):
  - social-impersonation: **ok, 18 events** → 18 medium `social-impersonation` findings for
    `@jazzcash` (Facebook, TikTok, YouTube, Twitter, GitHub, SoundCloud, …).
    Filters: only `Claimed` profiles whose URL (without query) contains the handle; dedupe by
    host+handle; brand handles shorter than 4 chars (e.g. `hbl`) are skipped unless listed in
    `config.usernames` or `social_min_username_length` is lowered.
  - fake-apps: **ok, 7 events** → 7 medium `fake-app` findings (HBL Mobile, JazzCash, …).
    `developer_matches_brand` lowers confidence to 0.45 (medium); a non-matching developer gives
    0.7 (high). Tenant `mobile_app` assets are excluded as official.
- Both are candidates: official social pages / apps must be confirmed by the tenant and can be
  suppressed by adding `social_account` / `mobile_app` assets.

### Slice 3 (2026-12-20)

- Compose now runs `0rickyy0/certstream-server-go:v1.10.2` (MIT) as service `certstream`; backend
  env defaults `KOOPA_CT_CERTSTREAM_URL=ws://certstream:8080/` (lite endpoint, parsed by
  `parse_certstream`). Live `exposure.ct-stream` run for `real-proof`: **ok, 0 events** in 64s
  (connection + live cert parse worked; no brand match in the window). Previous public-CT timeout
  is gone.
- Visual brand match: `exposure.page-check` now also compares a 64-bit dHash (Pillow) of the
  candidate favicon with the official favicon(s); distance ≤ 8 sets `brand_visual_match` and adds
  `similar-favicon` (distinct from the exact `official-favicon` MurmurHash match). Live run:
  **ok, 0 events** (no candidate triggered). Full-page Playwright screenshots remain deferred:
  they need a sandboxed browser image.

**Test brand (2026-12-16):** HBL — domains `hbl.com`, `hblibank.com.pk` (not owned; passive checks only).
**User-Agent:** `KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)`.

| Collector / helper | Source URL(s) | Auth | Rate limits / etiquette | Last live verify | Result | Notes |
|---|---|---|---|---|---|---|
| `exposure.typosquat` | DNS (A/AAAA/MX/NS); public resolvers `1.1.1.1`/`8.8.8.8` + system fallback | none | concurrency 30; per-query timeout 3s; combosquat dictionary + TLDs | 2026-12-16 | **ok** (50 events) | Combosquats (`login`, `pk`, …) across `.com` / `.pk` / …; `max_candidates` cap. |
| `exposure.ct-stream` | self-hosted certstream-server-go (compose) · `https://crt.sh/` fallback | none | crt.sh backoff; certstream down cached 1h; incremental `last_id` | 2026-12-20 | **ok** (0 events, 64s) | Compose runs `0rickyy0/certstream-server-go:v1.10.2`, `KOOPA_CT_CERTSTREAM_URL=ws://certstream:8080/`. Connected and parsed live certs; no HBL/JazzCash match in the 60s window. Earlier public-CT run timed out after 60s. |
| `exposure.phish-feeds` | OpenPhish; phishdestroy/destroylist; Phishing.Database; optional URLhaus | URLhaus: `KOOPA_URLHAUS_AUTH_KEY` | backoff on 429; host/path brand match (query ignored; short brands boundary-only) | 2026-12-20 | **ok** (6 events HBL) | New MIT feeds added. `phish.co.za` domains endpoint returned HTTP 403 on some runs; other feeds still answer. Category `phishing-url`. |
| `exposure.page-check` | Candidate lookalike URLs only (GET, follow redirects + SSRF guard) | none | concurrency 2; no form submit; parked fingerprints → `parked-domain` | 2026-12-20 | **ok** (0 events) | Brand keywords + login forms + favicon exact hash + favicon dHash perceptual match (`similar-favicon`, distance ≤ 8). Parked ≠ clean. |
| `exposure.social-impersonation` | maigret CLI (`--top-sites 100`, `--json simple`) | none | `--no-recursion --no-extracting --no-autoupdate`; per-request timeout 8s; run cap 180s | 2026-12-20 | **ok** (18 events) | Brand handle `jazzcash` claimed on 18 sites (Facebook, TikTok, YouTube, GitHub, …). `hbl` skipped (3 chars < min 4). Search/root URLs rejected; dedupe by host+handle. Candidates only — verify ownership. |
| `exposure.fake-apps` | Google Play search (`google-play-scraper`) | none | 20 results per brand/alias term, country `pk` | 2026-12-20 | **ok** (7 events) | 7 brand-named apps for HBL/JazzCash; developer name contains brand → confidence 0.45 (medium). Official `mobile_app` assets are excluded when configured. Candidates only. |
| `exposure.news` | Google News RSS (feedparser) + optional `news_feeds` | none | 20 items per brand/alias term, `hl=en-PK` | 2026-12-21 | **ok** (40 events) | Real brand news mentions for HBL/JazzCash (HBL PSL, company profiles, …). Category `news-mention`; risk keywords flagged in evidence; candidates (mentions, not proof). |
| `exposure.nrd` | whoisds.com daily newly-registered-domains zip | none | one 1.1MB zip/day; max 100 events/run | 2026-12-21 | **ok** (0 matches) | 100k+ new domains scanned against brand terms (compact + fuzzy ≥0.8); no HBL/JazzCash match today. Category `lookalike-domain`. |
| `exposure.dorks` | Google CSE or Apify (Google Search Scraper) dorks (t.me, Scribd, Pastebin) | `KOOPA_GOOGLE_CSE_KEY`+`_CX` or `KOOPA_APIFY_TOKEN` | 4 queries/brand, 10 results each | 2026-12-21 | **ok**, 31 events | Brand JazzCash: CSE 403 → one Apify run for all 4 queries (~80 s). Hits are brand mentions to review, not confirmed abuse. Category `dork-hit`. |
| `fraud.phaas` | marketplace-phaas-tracker `feeds/domains.txt` + `docs/indicators.csv` | none | public GitHub raw, ~250 domains + indicator CSV | 2026-12-21 | **ok** (0 matches) | Source answered; no HBL/JazzCash matches in the OLX/Subito/Telekopye dataset. Category `fake-scheme`. |
| `fraud.reports-file` | Local path (CSV/JSONL) | none | n/a | 2026-12-16 | **ok** | Verified with `store=false` sample under fixtures. |
| `fraud.telegram` | Telegram MTProto (Telethon) | `KOOPA_TELEGRAM_API_ID` + `KOOPA_TELEGRAM_API_HASH` | Telethon limits | — | **not verified** | No credentials in `.env`. |
| `ai_threats.model-watch` | `https://huggingface.co/api/models` | optional `KOOPA_AI_HF_TOKEN` | Hub fair-use; small `brand_search_limit` | 2026-12-16 | **ok-empty** | Public search works without token; no malicious HBL-named models this run. |
| `ai_threats.package-watch` | `https://pypi.org` · `https://registry.npmjs.org` | none | low concurrency; no bulk download | 2026-12-16 | **ok-empty** | Brand probes ran; no malicious verdicts. |
| `identity.hudsonrock` | `https://cavalier.hudsonrock.com/api/json/v2/osint-tools` | none | gentle rate limit in module | 2026-12-17 | **ok** (2 events, 2 accepted) | Top-level Cavalier counts + `stealerFamilies` dict; URL lists → counts/masked examples only. No `--ingest`. |
| `identity.stealer-import` | Local path (txt/zip) | none | zip-bomb / path-traversal guards | 2026-12-17 | **ok** (fixture) | Sample under `fixtures/live/identity.stealer-import/`. |
| `identity.hibp` | — | — | — | — | **not-configured** | Intentionally stubbed. |
| `identity.secret-leaks` | GitHub code search API | `KOOPA_GITHUB_TOKEN` | GitHub search limits | — | **not-configured** until token | Fine-grained PAT, public repos read-only. |
| `darkweb.ransomware-feed` | ransomware.live + RansomLook API + dls-monitor `posts.json` | none | ≈1 req/min; dedupe victim across sources | 2026-12-20 | **ok-empty** (0 victim matches) | dls-monitor source added (fresh rows only); its `posts.json` latest post is 2026-11-07, so 0 rows within `recent_days=30` on this run. Same victim collapsed across feeds. |
| `darkweb.onion-watch` | Curated `.onion` via SOCKS | Tor SOCKS | size-capped HTML | 2026-12-17 | **not-configured** | Tor OFF (`KOOPA_DARKWEB_TOR_ENABLED=false`); fixtures offline. |
| `darkweb.telegram` | Telegram MTProto (Telethon) | `KOOPA_TELEGRAM_API_ID` + `KOOPA_TELEGRAM_API_HASH` | Telethon limits | — | **not-configured** | Same creds as fraud.telegram. |
| `darkweb.keyword-feed` | Local JSON/CSV path | none | n/a | 2026-12-17 | **ok-empty** (fixture) | Sample under `fixtures/live/darkweb.keyword-feed/`. |
| `surface.subdomains` | crt.sh · HackerTarget · Anubis · Wayback CDX (+ optional subfinder; OTX deferred) | OTX key optional (not wired) | per-source timeout; merge/dedupe | 2026-12-17 | fixture **ok**; live **ok** (unique_names=3) | Live verify does **not** ingest. |
| `surface.email-security` | DNS (SPF/DMARC/…) | none | resolver timeout | 2026-12-17 | fixture **ok**; live **ok** (score=30) | `FakeDns` offline; not stored on preview API. |
| `surface.http-probe` | httpx / Python GET | none | authorised assets; SSRF guard | — | fixture / lab | **skipped** on `--live` HBL; lab compose profile. |
| `surface.vuln-scan` | nuclei + KEV + EPSS | none | safe templates only | — | fixture / lab | **skipped** on `--live` HBL; needs `jsonl_path` or nuclei binary. |
| `surface.tls-cert` | crt.sh expiry | none | passive | 2026-12-17 | fixture **ok**; live **ok-empty** | Warns inside `cert_warn_days`. |
| `helper.kev` | CISA KEV JSON | none | file cache | 2026-12-17 | fixture **ok**; live **ok** (catalog≈1850) | Reachability helper; no findings. |
| `helper.epss` | FIRST EPSS API | none | file cache | 2026-12-17 | fixture **ok**; live **ok** | Batch CVE lookup / reachability helper. |
| `helper.rdap` | `https://rdap.org/domain/{name}` | none | short timeout | 2026-12-16 | **ok** | Abuse contact discovery for `hbl.com`. |
| `helper.pypi` | `https://pypi.org/pypi/{name}/json` | none | — | 2026-12-16 | **ok** | Metadata probe (`requests`). |
| `helper.npm` | `https://registry.npmjs.org/{name}` | none | — | 2026-12-16 | **ok** | Metadata probe (`lodash`). |
| `helper.huggingface` | `https://huggingface.co/api/models?search=` | optional token | — | 2026-12-16 | **ok** | Public search for `hbl`. |
| `helper.analyst-fetch` | Arbitrary public URL (SSRF-guarded in product) | none | — | 2026-12-16 | **ok** | Probe GET `example.com`. |
| `helper.analyst-llm` | Anthropic API | `KOOPA_ANTHROPIC_API_KEY` | provider limits | — | **not verified** | No API key. |
| `helper.smtp` | Tenant SMTP / takedown mail | `KOOPA_TAKEDOWN_SMTP_*` | — | — | **not verified** | No SMTP host configured. |

## Decisions

- Passive only for the HBL brand: CT / typosquat DNS / RDAP / registry metadata; page-check only on discovered lookalikes.
- `--ingest` off by default: acceptance is evaluated in-memory; nothing is written unless requested.
- `ct_backend=auto`: probe certstream, else incremental crt.sh; `NotConfigured` only if both fail.
- Verify status: `ok-empty` = source answered with zero matches; source failure = `not-verified (source error: …)`.
- Collectors that need secrets stay **not verified** until the operator adds env vars (never paste tokens into chat).

## Known limitations

- crt.sh is intermittently unavailable; verify marks that **not-verified**, not ok-empty.
- Set `KOOPA_CT_CERTSTREAM_URL` to a self-hosted certstream when the public feed is blocked.
- Short permutation domains (`bl.com`, `ubl.com`, …) may resolve but are weak lookalikes; page-check prefers brand-containing names.
- Hugging Face gated repos need `KOOPA_AI_HF_TOKEN`.
- Telegram / LLM / SMTP paths are intentionally gated on credentials.
- Identity: Hudson Rock free API returns public aggregates; HIBP stays off; GitHub secret search waits on `KOOPA_GITHUB_TOKEN`.
- Dark Web: Tor crawler stays OFF unless explicitly enabled; live ransomware.live verify is metadata search only (no ingest of real victim rows). Matches below confidence 0.6 are dropped.
- Attack Surface: live HBL verify is passive (crt.sh counts, DNS email audit, KEV/EPSS reachability). httpx/nuclei are fixture/lab-only until a tenant asset is explicitly `scan_authorized`.
