# Dark Web module

Package: `backend/koopa/modules/darkweb/` · Migration: `7001` (branch label `darkweb`) · Module id: `darkweb`

Tells a tenant when it, its brands or its vendors appear on ransomware leak sites, in
Telegram chatter or in analyst-imported mentions — **as early as possible, metadata only**.

## Safety and ethics (enforced)

- Store only: victim name, domain, ransomware group, post date, title/description snippet
  (≤500 chars), and the leak-site / claim URL.
- **Never** download leaked files, archives or dumps; never follow download links; never
  log in, purchase or post.
- Tor fetching is **OFF** by default (`KOOPA_DARKWEB_TOR_ENABLED=false`).
- The only image kept is the tracker's own public screenshot of the leak post
  (`darkweb.inspect`, downloaded from ransomware.live hosts only, image types only, ≤3 MB).
  `darkweb.capture` also keeps a screenshot and up to 3,000 characters of text of the
  matched .onion page (Lacus over Tor); it never follows download links.
  No personal data of victims' staff.
- Live verify against ransomware.live may *search* for HBL / Habib Bank / hbl.com and
  report hit counts; it does **not** ingest real victim rows.

## Sources

| Collector | Source | Notes |
|---|---|---|
| `darkweb.ransomware-feed` | [ransomware.live](https://api.ransomware.live/v2) free API | Primary. Incremental high-water + fingerprint dedupe. |
| *(legacy)* ransomwatch `posts.json` | optional when `ransomwatch_enabled` | Archived; treat as stale. |
| `darkweb.onion-watch` | Curated `.onion` index list via SOCKS | NotConfigured unless Tor enabled; fixtures for tests. |
| `darkweb.onion-search` | OnionSearch CLI (GPL-3.0, external process) over Tor SOCKS | NotConfigured unless Tor enabled and `onionsearch` is installed (`config.onionsearch_path`). Emits `darkweb-chatter` URL hits (confidence 0.5, verify relevance) and keeps each hit as a mention (source `onion-search`, one per link). Tor could not bootstrap on the test network, so this collector is unit-tested but not live-verified. |
| `darkweb.telegram` | Telethon public channels | NotConfigured without `KOOPA_TELEGRAM_*`. |
| `darkweb.keyword-feed` | Analyst JSON/CSV import | Same matching pipeline. |
| `darkweb.inspect` | ransomware.live leak-post screenshot + LLM | For each open dark-web finding: downloads the post screenshot (looked up by victim name for older rows), stores it in `finding.evidence.inspection` and has the AI rate it (names the victim? data claimed? published?). The AI risk sets the score like `triage.inspect`; `none` closes it as a false positive. Needs the analyst LLM for the rating; without it only the screenshot is stored. |
| `darkweb.capture` | [Lacus](https://github.com/ail-project/lacus) over the compose Tor service | Opens each matched .onion link (onion-search hits, leak posts without a tracker screenshot) in Lacus, stores the screenshot and page text in `finding.evidence.inspection` and has the AI rate it the same way. NotConfigured without `KOOPA_DARKWEB_LACUS_URL`. Lacus starts with the stack (heavy image, ~2 GB RAM per capture); the default `KOOPA_DARKWEB_LACUS_URL` is `http://lacus:7100`. |

## Matching / confidence

| Signal | Confidence | Finding |
|---|---|---|
| Exact / registrable domain (tenant or vendor) | 0.95 | Always (if ≥ min) |
| Exact brand / vendor name (word-boundary) | 0.80 | Always |
| Alias (word-boundary) | 0.60 | Created as **suspicious** |
| Fuzzy alone | ≤0.40 | **Dropped** (needs domain corroboration and still ≤0.40) |

Guards (false-positive control):

- **Domain conflict.** If the victim lists a website/domain that does **not** match any
  tenant/vendor domain (registrable-domain compare), name-based scores are capped at **0.40**
  and dropped. Name matches only when the victim domain is missing or matches.
- **Short / acronym brands** (≤4 letters, or `attributes.acronym=true`): require an
  **exact-case** token match **and** (domain corroboration **or** a country/sector hint on
  the asset that matches the victim record); otherwise confidence ≤ **0.50**.

Default `min_confidence = 0.6`: anything below is dropped (near-misses logged in import
summary output). Prefix false-positives (`HBL`≠`HBLX`, distinct full tokens)
are rejected in code. Real ransomware.live `searchvictims/HBL` hits such as *Hbl Cpas, P.C.*
(`hblcpa.com`) stay rejected.

Categories: `ransomware-victim`, `vendor-breach`, `data-leak-mention`, `darkweb-chatter`.

## Tor setup (optional)

1. Run a SOCKS proxy (compose `tor` profile or local Tor Browser/daemon on `9050`).
2. Set `KOOPA_DARKWEB_TOR_ENABLED=true` and `KOOPA_DARKWEB_TOR_SOCKS=socks5h://127.0.0.1:9050`.
3. Only curated `.onion` index URLs from `data/leak_sites.json` are fetched (HTML/text,
   size-capped, no JS/images).

## API

`/v1/darkweb/status`, `/mentions`, `/mentions/{id}`, `/groups`, `POST /search` (preview, no
storage), `POST /import` (raw JSON/CSV body).

## Cross-module

When a mention's domain also has Identity exposures, the finding gets
`identity_correlated` (risk bump) and remediation points analysts at Identity.
