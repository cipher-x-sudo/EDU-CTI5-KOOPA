# Exposure Intelligence module

Package: `backend/koopa/modules/exposure/` · Install: `uv pip install -e ".[exposure]"`
(dnspython, httpx, websockets; the package imports them lazily, so the core runs without them).

The first version finds **lookalike and phishing domains that target the tenant's brand** and
feeds them into the CTI core as `RawEvent`s. The core pipeline does normalisation, asset
matching, risk scoring, graph updates and deduplication.

```
domain assets ──► permutation engine ──► DNS (A/AAAA/MX/NS) ──► lookalike-domain events
CT log stream ──► brand filter (AssetMatcher) ────────────────► lookalike-domain events
lookalike findings / URLs ──► page fetch + analysis ──────────► phishing-site events
```

## Components

| File | What it does |
|---|---|
| `permutations.py` | Own permutation engine (types inspired by dnstwist, Apache-2.0). |
| `resolver.py` | `Resolver` interface, `DnsPythonResolver`, `FakeResolver`, `resolve_many` (bounded concurrency). |
| `ct.py` | `CTSource` interface, `CertstreamSource` (websocket, reconnect with backoff), `FakeCTSource`, `BrandFilter`. |
| `page.py` | `PageFetcher` interface, `HttpxFetcher` (SSRF guard, size cap, redirects), `FakeFetcher`, `PageAnalyzer`. |
| `hashing.py` | Favicon MurmurHash3 (same value as Shodan `http.favicon.hash`), 64-bit HTML simhash. |
| `social.py` | maigret CLI wrapper (external process) for brand-named social accounts. |
| `apps.py` | Google Play search wrapper (`google-play-scraper`) for brand-named apps. |
| `news.py` | RSS brand-news fetcher/parser (Google News RSS, `feedparser`). |
| `collectors.py` | The collectors below. |
| `api.py` | REST endpoints under `/v1/exposure`. |
| `settings.py` | Module settings (`KOOPA_EXPOSURE_*` env vars, overridden per run by collector config). |

### Permutation engine
Types: `addition`, `bitsquatting`, `homoglyph` (ASCII swaps such as `0/o`, `1/l`, `rn/m`;
Latin with diacritics; Cyrillic and Greek confusables), `hyphenation`, `insertion` and
`replacement` (QWERTY neighbours), `omission`, `repetition`, `transposition`, `vowel-swap`,
`subdomain` (dot inserted into the label), `tld-swap` (configurable list, includes `.pk`,
`.com.pk`, `.net.pk`, `.org.pk`) and `dictionary` combosquats (`login`, `secure`, `verify`,
`support`, `online`, `app`, `portal`, `account`, `update`, `help`, ... as
`brand-word`, `word-brand`, `brandword`, `wordbrand`).

The registered domain (via the public-suffix list, so `bank.com.pk` permutes `bank`) is
permuted. Output is deterministic, deduplicated, excludes the original and the tenant's own
domains, and is bounded by `max_candidates`. Types are interleaved round-robin so a bounded
run still covers every type. Every candidate is IDNA-valid: ASCII (`xn--` for IDNs) plus its
Unicode form and permutation type.

## Collectors

| Name | Schedule | Output |
|---|---|---|
| `exposure.typosquat` | daily (`17 3 * * *`) | `lookalike-domain` for every registered permutation of each `domain` asset |
| `exposure.ct-stream` | every 2 h (`23 */2 * * *`) | `lookalike-domain` for brand lookalike names in new certificates |
| `exposure.page-check` | every 6 h (`47 */6 * * *`) | `phishing-site` for candidate sites whose page analysis shows phishing |
| `exposure.phish-feeds` | every 3 h (`17 */3 * * *`) | `phishing-url` from OpenPhish, destroylist, Phishing.Database (+ URLhaus) |
| `exposure.social-impersonation` | daily (`20 5 * * *`) | `social-impersonation` from maigret claimed profiles (brand handles >= 4 chars) |
| `exposure.fake-apps` | daily (`50 5 * * *`) | `fake-app` brand-named Google Play apps (official `mobile_app` assets excluded) |
| `exposure.news` | every 4 h (`25 */4 * * *`) | `news-mention` brand news from Google News RSS / `news_feeds` |

All events use `module = brand`. The dashboard page is **Brand Protection**; the lookalike
generator preview is not part of the UI (the permutation engine is used only by
`exposure.typosquat` together with real DNS resolution).

**`exposure.typosquat`.** A candidate is *registered* when it has any A, AAAA, MX or NS
record. Observables: the domain (attributes `permutation`, `original_domain`) and its IPv4/IPv6
addresses with `resolves-to` relations. Signals: `live` (A/AAAA), `mx_configured`, `parked`
(name servers of a parking service). Evidence: `permutation` (type, original domain, Unicode)
and `dns` records. Confidence depends on the permutation type (homoglyph 0.9 … bitsquatting
0.6). The collector runs the core `AssetMatcher` on every candidate: when the core recognises
it, the pipeline matches it itself; when it does not (short brands such as `hbl.com`), the
event carries `asset_id` of the imitated domain. Candidates that are official assets are
dropped.

**`exposure.ct-stream`.** Default `ct_backend=auto`: probe the certstream websocket
(`KOOPA_CT_CERTSTREAM_URL` / `certstream_url`, default calidog); on failure poll
[crt.sh](https://crt.sh) incrementally from the tenant's stored high-water `crtsh_id`
(in `collector_schedules.config.crtsh_state`). Scheduled every 2 hours so polling runs
without a long-lived stream process. Raise `NotConfigured` only when both backends fail.
A cheap pre-filter (Aho-Corasick on brand skeletons / label length) sends only plausible
names to `AssetMatcher.match`; official names and scores below `ct_min_score` are dropped.
Hosts are deduplicated with an LRU set (`ct_dedupe_size`). Observables: hostname and
certificate fingerprint with `x-koopa-certificate-for`. Signals: `valid_tls`, `created_at`.

**`exposure.page-check`.** Candidates come from config (`urls` / `domains`) or, by default,
from the tenant's open `lookalike-domain` findings (read through a tenant-scoped session,
highest risk first). Each candidate is fetched over HTTPS, then HTTP. The analyser:

- parses forms: password fields, user/e-mail/CNIC fields, sensitive fields (OTP, PIN, CVV,
  card), form actions that leave the site, post to known exfiltration endpoints (Telegram
  Bot API, Discord, form services, Google Apps Script), to IP addresses or `mailto:`;
- looks for brand terms (names, aliases, keywords, domain labels; homoglyph-aware) in the
  title and HTML;
- computes the favicon hash and the HTML simhash and compares them with the official
  site(s), which are fetched first (`fetch_official`) or given as `official_favicon_hashes`;
- records redirects (HTTP and meta refresh), cross-domain redirects, redirects to the
  official site, parked pages and TLS validity.

Signals: `live`, `has_login_form`, `credential_harvesting` (login form on a non-official
site that is branded, posts to a suspicious endpoint or asks for OTP/PIN/card data),
`brand_visual_match` (official favicon hash or simhash distance ≤ 6), `valid_tls`, `parked`.
A page is *phishing* when it is live and harvests credentials, or has a login form and a
visual brand match. Events: the final URL (plus the requested URL with an
`x-koopa-redirects-to` relation when they differ); the core derives the host domain.

Run a collector by hand:

```bash
koopa run-collector exposure.typosquat --tenant demo --config '{"max_candidates": 500}'
koopa run-collector exposure.page-check --tenant demo --config '{"domains": ["meezan-verify.top"]}'
koopa run-collector exposure.ct-stream --tenant demo --limit 50 \
  --config '{"certstream_url": "ws://certstream:8080/"}'
```

## Configuration

Environment variables `KOOPA_EXPOSURE_<KEY>` set defaults; a run's `config` overrides them.

| Key | Default | Used by |
|---|---|---|
| `domains` | all `domain` assets | typosquat: restrict to these domains |
| `max_candidates` | `2000` | typosquat: candidates per domain |
| `tlds` | 26 TLDs incl. `pk`, `com.pk` | typosquat: TLD swap list |
| `dictionary` | 25 words | typosquat: combosquat words |
| `fuzzers` | all | typosquat: permutation types to use |
| `exclude_domains` | `[]` | typosquat: extra domains never to report |
| `dns_nameservers` | system resolver | typosquat |
| `dns_timeout` | `3.0` s | typosquat |
| `dns_concurrency` | `50` | typosquat: lookups in flight |
| `certstream_url` | `wss://certstream.calidog.io/` | ct-stream (self-hosting certstream-server-go is recommended) |
| `ct_min_score` | `0.80` | ct-stream: minimum match score |
| `ct_dedupe_size` | `100000` | ct-stream: hosts remembered |
| `urls` | — | page-check: explicit URLs |
| `page_max_findings` | `200` | page-check: findings read when no candidates are given |
| `page_concurrency` | `10` | page-check |
| `official_favicon_hashes` | `[]` | page-check / analyze-url |
| `fetch_official` | `true` | page-check / analyze-url: fetch official sites for comparison |
| `http_timeout` | `10.0` s | page fetching |
| `http_max_bytes` | `2000000` | page fetching: body size cap |
| `http_user_agent` | desktop Chrome | page fetching |
| `http_allow_private` | `false` | page fetching: allow private/loopback targets (SSRF guard off) |

## API

| Method and path | Role | What it does |
|---|---|---|
| `POST /v1/exposure/permutations` | viewer | Preview candidates for `{"domain", "max_candidates"?, "fuzzers"?, "tlds"?, "dictionary"?}`; no DNS. Returns `count`, `by_type`, `candidates[{domain, unicode, kind}]`. |
| `POST /v1/exposure/scan` | admin | Run `exposure.typosquat` for the caller's tenant now. Body: `domains`?, `max_candidates`?, `fuzzers`?, `tlds`?, `mode` (`async` queues events on the bus, `sync` processes them and returns the results). 422 when the tenant has no domain asset. |
| `POST /v1/exposure/analyze-url` | analyst | Analyse one URL (`{"url", "submit"?, "compare_official"?}`); returns verdict, confidence, signals and evidence. With `submit: true` a phishing verdict is processed into a finding. |

The resolver and the fetcher are FastAPI dependencies (`koopa.modules.exposure.api.get_resolver`,
`get_page_fetcher`), so tests and deployments can replace them with
`app.dependency_overrides`.

## Tests

`backend/tests/modules/test_exposure_*.py`, fully offline (`FakeResolver`, `FakeCTSource`,
`FakeFetcher`): every permutation type, IDNA validity and bounds, collectors' events,
end-to-end from permutation / CT entry / page to finding, page heuristics on sample HTML,
favicon hash against reference MurmurHash3 values, SSRF guard, and the API routes.

## Limitations

- **Scan duration.** `/scan` runs inline; with real DNS a domain with 2,000 candidates takes
  tens of seconds. Large tenants should use the scheduled collector (or lower `max_candidates`).
- **Registration check by DNS only.** No WHOIS/RDAP yet (creation date, registrar); a
  registered domain without any A/AAAA/MX/NS record is missed. Wildcard DNS on a parent
  zone can make `subdomain` candidates look registered.
- **Parking detection** uses a short list of parking name servers and page phrases.
- **No JavaScript rendering or screenshots.** Pages are downloaded and parsed only, so kits
  that build the form in JavaScript are judged on inputs present in the HTML. A sandboxed
  Playwright worker (screenshots, perceptual logo matching) is the next step.
- **SSRF guard** resolves the host before each request (including redirects) and refuses
  non-public addresses, but does not pin the resolved address, so DNS rebinding is not fully
  excluded. Run page fetching in an egress-restricted worker.
- **CT stream** relies on an external certstream server; the public calidog instance is not
  guaranteed to be available. Brand terms are taken from the asset snapshot at start; restart
  the collector after asset changes.
- The HTML simhash threshold (Hamming distance ≤ 6) is a heuristic tuned on small samples.
