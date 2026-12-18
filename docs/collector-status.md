# Collector status

Live verification matrix for KOOPA collectors and the network helpers they depend on.
Re-run with:

```bash
koopa verify-collectors --live --record --brand HBL --domains hbl.com,hblibank.com.pk
```

Fixtures (trimmed, redacted) live under `backend/tests/fixtures/live/`. Contract tests:
`backend/tests/test_verify_collectors.py`.

**Test brand (2026-12-16):** HBL — domains `hbl.com`, `hblibank.com.pk` (not owned; passive checks only).
**User-Agent:** `KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)`.

| Collector / helper | Source URL(s) | Auth | Rate limits / etiquette | Last live verify | Result | Notes |
|---|---|---|---|---|---|---|
| `exposure.typosquat` | DNS (A/AAAA/MX/NS); public resolvers `1.1.1.1`/`8.8.8.8` + system fallback | none | concurrency 30; per-query timeout 3s; combosquat dictionary + TLDs | 2026-12-16 | **ok** (50 events) | Combosquats (`login`, `pk`, …) across `.com` / `.pk` / …; `max_candidates` cap. |
| `exposure.ct-stream` | certstream · `https://crt.sh/` (Cert Spotter deferred — needs SSLMate key) | none | crt.sh backoff; certstream down cached 1h; incremental `last_id` | 2026-12-16 | fixture **ok** (3 events); live crt.sh often 502 → **not-verified (source error)** | Default `ct_backend=auto`. Certstream timeout → crt.sh. |
| `exposure.phish-feeds` | OpenPhish community feed; optional URLhaus | URLhaus: `KOOPA_URLHAUS_AUTH_KEY` | backoff on 429; brand/alias match | — | **added** | OpenPhish free; URLhaus skipped until Auth-Key. Category `phishing-url`. |
| `exposure.page-check` | Candidate lookalike URLs only (GET, follow redirects + SSRF guard) | none | concurrency 2; no form submit; parked fingerprints → `parked-domain` | 2026-12-16 | **ok-empty** (5 candidates, 2 live, 0 phishing) | Brand keywords + login forms + favicon; parked ≠ clean. |
| `fraud.reports-file` | Local path (CSV/JSONL) | none | n/a | 2026-12-16 | **ok** | Verified with `store=false` sample under fixtures. |
| `fraud.telegram` | Telegram MTProto (Telethon) | `KOOPA_TELEGRAM_API_ID` + `KOOPA_TELEGRAM_API_HASH` | Telethon limits | — | **not verified** | No credentials in `.env`. |
| `ai_threats.model-watch` | `https://huggingface.co/api/models` | optional `KOOPA_AI_HF_TOKEN` | Hub fair-use; small `brand_search_limit` | 2026-12-16 | **ok-empty** | Public search works without token; no malicious HBL-named models this run. |
| `ai_threats.package-watch` | `https://pypi.org` · `https://registry.npmjs.org` | none | low concurrency; no bulk download | 2026-12-16 | **ok-empty** | Brand probes ran; no malicious verdicts. |
| `identity.hudsonrock` | `https://cavalier.hudsonrock.com/api/json/v2/osint-tools` | none | gentle rate limit in module | 2026-12-17 | **ok** (2 events, 2 accepted) | Top-level Cavalier counts + `stealerFamilies` dict; URL lists → counts/masked examples only. No `--ingest`. |
| `identity.stealer-import` | Local path (txt/zip) | none | zip-bomb / path-traversal guards | 2026-12-17 | **ok** (fixture) | Sample under `fixtures/live/identity.stealer-import/`. |
| `identity.hibp` | — | — | — | — | **not-configured** | Intentionally stubbed. |
| `identity.secret-leaks` | GitHub code search API | `KOOPA_GITHUB_TOKEN` | GitHub search limits | — | **not-configured** until token | Fine-grained PAT, public repos read-only. |
| `darkweb.ransomware-feed` | ransomware.live + RansomLook API | none | ≈1 req/min; dedupe victim across sources | 2026-12-17 | **ok-empty** | Search hits scored by matcher; same victim collapsed across feeds; **never ingests** on verify. |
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
