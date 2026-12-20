# Fraud Intelligence module

Package: `backend/koopa/modules/fraud/` · Migration: `2001` (branch label `fraud`) · Module id: `fraud`

Tracks the infrastructure behind scams that target a bank's or wallet's customers in Pakistan:
scam phone numbers and spoofed helplines/UANs, mule accounts (IBANs, Easypaisa/JazzCash
wallets, bank accounts), phishing links and Telegram/WhatsApp channels, in English, Urdu script
and Roman Urdu. Complaints become `fraud` findings in the CTI core, linked in the graph to the
same URLs, domains and accounts that other modules see.

## How it works

```
complaint / message
  └─ extract.py   indicators + redaction (CNIC, card numbers, OTPs masked)
  └─ classify.py  scam type, score 0..1, language, matched cues
  └─ analysis.py  impersonated asset (core AssetMatcher) → RawEvents
        scam-number   (primary: x-koopa-phone-number)   one per suspect number
        scam-campaign (primary: url / social profile / user-account)
  └─ core pipeline: normalise → match → score → graph → finding (module = fraud)
```

The API and both collectors use this same path (`analysis.analyze` + `analysis.build_events`).

### Extraction (`extract.py`)
| Indicator | Formats | Canonical value |
|---|---|---|
| Mobile | `03xx-xxxxxxx`, `03xx xxx xxxx`, `+92 3xx`, `0092 3xx`, `923xx…`, Urdu digits | `+923xxxxxxxxx` (+ operator: Jazz, Zong, Ufone, Telenor, SCOM) |
| UAN | `111-xxx-xxx`, `(021) 111-xxx-xxx`, `+92 21 111…` | `111xxxxxx` (area code kept as attribute) |
| Landline / toll-free / premium | `021-3456789x`, `042 3576…`, `0800-xxxxx`, `0900-xxxxx` | `+92…` / `0800…` / `0900…` |
| International | `+44 …`, `+971 …` | `+<digits>` |
| WhatsApp | `wa.me/92…`, `api.whatsapp.com/send?phone=…` | the number, `whatsapp: true`; `chat.whatsapp.com/…` stays a URL |
| URL | `http(s)://…`, bare hosts on common TLDs, defanged `hxxp`, `[.]`, `(.)`, `{.}`, `[dot]`, `[://]` | core URL normalisation, `defanged`, `shortener` |
| IBAN | `PKkk BBBB …` with or without spaces | validated with ISO 13616 mod-97; bank name from the bank code |
| Wallet | mobile number written next to Easypaisa, JazzCash, SadaPay, NayaPay, UPaisa, Raast | `user-account` `easypaisa:+923…` |
| Bank account | 10–20 digits next to "account", "a/c", "khata", "اکاؤنٹ" | `user-account` digits |
| E-mail, Telegram | addresses; `t.me/<name>`, invite links, `@handles` | `email-addr`; `x-koopa-social-profile` `@name`; invites as `url` |
| Amount | `Rs 25,000`, `PKR 1,500`, `5 lakh`, `50k rupees`, `25000 روپے` | PKR value |

**Redaction.** Before anything is stored, a victim's CNIC (`35202-1234567-1`, or 13 digits next to
"CNIC/NIC/shanakhti/شناختی") becomes `35202-*******-*`; payment card numbers (Luhn-valid, in card
context or 4-4-4-4 groups) keep only the first 6 and last 4 digits; 4–8 digit codes next to
"OTP/code/PIN/password/کوڈ" become `******`. The full CNIC is never written to the database,
the findings or the events. Reporter identifiers are stored as an HMAC-SHA256 keyed by the tenant
id and the optional server secret `KOOPA_FRAUD_REPORTER_PEPPER`.

### Scam classifier (`classify.py`)
Rule- and lexicon-based, no ML dependency. Text is normalised first (`textnorm.py`): NFKC,
Urdu/Arabic-Indic digits, zero-width characters removed, Arabic letter variants unified
(ي/ی, ك/ک, ه/ہ, ؤ/و), diacritics removed, leetspeak (`l0ttery`, `0TP`) undone, stretched letters
collapsed. Cues are regexes with spelling variants (`batayen/bataen/btao`, `inaam/inam`,
`kafaalat`, `block ho gaya`, `بند`, `گھر بیٹھے` …).

Labels: `prize-lottery`, `govt-aid` (BISP, Ehsaas, 8171), `account-block-kyc`, `otp-theft`,
`helpline-impersonation`, `job-investment`, `delivery-parcel`, `romance-other`
(incl. the "sent you money by mistake" scam).

Score: cues of one label combine as a noisy-OR; generic pressure cues (urgency, threats,
payment requests, credential requests, links) and indicators (number, link, payment account)
are added to the best label the same way; reassurance phrases of genuine notices
("never share your OTP", "kisi ko na batayen", "کسی کو نہ بتائیں") reduce it. A message is a scam
at score ≥ 0.5. The output lists every matched cue (`id`, `label`, `weight`, matched text) and
the language (`en`, `ur`, `ur-Latn`, `mixed`).

### Brand detection
The tenant's Asset Registry (core `AssetMatcher`) is checked against every number (official or
one-digit-off lookalike helpline), URL/domain (typosquat, combosquat), e-mail, Telegram handle
and the text itself (brand names and aliases, including Urdu-script aliases). The best match
with score ≥ 0.6 becomes the event's `asset_id` and the report's `matched_asset_id`.

An official helpline that is only *quoted* in a message ("I called the real helpline
111-xxx-xxx") is never reported as a scam number. If the official number is the **caller ID**
of the complaint, the finding is titled *Spoofed official number* and carries
`spoofed_official_number`.

### Events, risk and repeated reports
* `scam-number` (category base 0.55) — primary: the number; related: other numbers, URLs,
  handles, e-mails, IBANs/wallets/accounts (`user-account`). Relations: `x-koopa-promotes`
  (number → URL), `x-koopa-pays-to` (number → account), `x-koopa-wallet-of`
  (wallet → its own number), `x-koopa-same-campaign`.
* `scam-campaign` (base 0.65) — primary: first URL, else Telegram handle/invite, else account.
* Signals: `reported_by_victims` (complaints and victim-report channels), `report_count`,
  `scam_label`, `scam_score`, `whatsapp`, `spoofed_official_number`.
* The pipeline deduplicates findings per number, so each new report sends the current
  number of stored reports naming that number. Event confidence is
  `0.4 + 0.3 × scam score + 0.1 × log2(report count)` (× brand-match strength, max 0.95), so
  repeated reports raise the finding's risk score; `evidence.report_count` and the finding's
  `occurrences` show the count.

## Table `fraud_reports` (migration 2001)
Tenant-owned, `FORCE ROW LEVEL SECURITY`, policy `tenant_isolation`, grants to `koopa_app`.

| Column | Notes |
|---|---|
| `id`, `tenant_id` | |
| `channel` | `call`, `sms`, `whatsapp`, `telegram`, `facebook`, `web`, `other` |
| `source` | `fraud.api`, `fraud.reports-file`, … |
| `external_id` | id in the source system |
| `fingerprint` | unique per tenant; makes re-submission and re-import idempotent |
| `reporter_hash` | keyed hash, nullable |
| `raw_text` | **redacted** text, ≤ 10 000 characters |
| `language`, `scam_label`, `scam_score` | classifier output |
| `entities` | JSONB of all extracted indicators (GIN `jsonb_path_ops`) |
| `numbers` | suspect numbers, canonical (GIN) |
| `matched_asset_id` | impersonated asset |
| `reported_at`, `created_at` | |

## API (`/v1/fraud`)
| Method | Path | Role | |
|---|---|---|---|
| POST | `/reports?mode=auto\|sync\|async` | analyst | Bulk submit up to 1000 complaints: `[{text, channel, number, reporter, reported_at, external_id}]`. Stored, analysed; events processed inline (`auto`: up to 100 events) or queued on the bus. Returns per report: label, score, numbers, matched asset, report counts and (sync) the findings. |
| GET | `/reports` | viewer | Filters `label`, `channel`, `number` (any format), `since`, `until`, `scam_only`; paging. |
| GET | `/reports/{id}` | viewer | One report. |
| GET | `/numbers` | viewer | Per number: report count, first/last seen, labels, channels, impersonated assets; most reported first. Filters `since`, `label`, `min_reports`, `q`. |
| POST | `/analyze` | viewer | Analyse one text (`{text, number?}`) without storing it. |
| POST | `/apk/scan?filename=app.apk` | analyst | Raw APK bytes → MobSF upload + static scan; returns app/package/sha256/size, permissions, trackers, exported components, security score and the tenant asset match. Needs the optional MobSF service (`docker compose --profile mobsf up -d mobsf`; `KOOPA_MOBSF_URL`, `KOOPA_MOBSF_API_KEY`). |

```bash
curl -H "X-API-Key: $KEY" -H 'content-type: application/json' localhost:8000/v1/fraud/reports -d '[{
  "channel": "call", "number": "0300-1234567", "reporter": "0321-5550000",
  "text": "Main Meezan Bank head office se bol raha hoon, aap ka account block ho gaya hai, code batayen"}]'
curl -H "X-API-Key: $KEY" localhost:8000/v1/fraud/numbers
curl -H "X-API-Key: $KEY" --data-binary @app.apk "localhost:8000/v1/fraud/apk/scan?filename=app.apk"
```

MobSF (GPL-3.0) is an optional separate service (`docker compose --profile mobsf up -d mobsf`).
KOOPA only calls its REST API (`/api/v1/upload` then `/api/v1/scan`); live-tested with the
Fossify Calculator APK (app `Calculator`, package `org.fossify.math`, security score 38).

## Collectors
| Name | Schedule | Config |
|---|---|---|
| `fraud.reports-file` | hourly | `path` (CSV/TSV/JSONL), `format`, `channel`, `fields` (column mapping), `store` (default true: stored in `fraud_reports`, idempotent), `require_match` (default false), `batch_size`, `max_records`. Common column names (`complaint`, `caller`, `msisdn`, `medium`, `date`, `complaint_id`, …) are detected. |
| `fraud.telegram` | every 30 min | `chats`, `limit`, `since_hours`, `min_score` (0.5), `victim_reports` (count reports instead of sightings), `require_match` (default true), `source` = `telethon` (default) or `jsonl` + `path`; Telethon credentials `api_id`, `api_hash`, `session` or `KOOPA_TELEGRAM_API_ID`, `KOOPA_TELEGRAM_API_HASH`, `KOOPA_TELEGRAM_SESSION` (a `StringSession`). |

```bash
koopa run-collector fraud.reports-file --tenant demo --config '{"path": "/data/complaints.csv"}'
koopa run-collector fraud.telegram --tenant demo --config '{"chats": ["somechannel"]}'
```

`fraud.telegram` reads through the `MessageSource` interface (`sources.py`):
`TelethonSource` (optional extra `pip install 'koopa[fraud]'`, imported lazily),
`JsonlMessageSource` (offline replay) and `StaticMessageSource` (tests).

## Tests
`backend/tests/modules/test_fraud_*.py` — extractors, classifier (English, Urdu, Roman Urdu,
positives and negatives), API end to end, RLS on `fraud_reports`, findings with module `fraud`,
repeated reports raising risk, both collectors with offline sources.

```bash
cd backend && KOOPA_TEST_DB=koopa_test_fraud KOOPA_TEST_REDIS_DB=2 .venv/bin/pytest -q tests/modules/test_fraud_*.py
```

## Known limitations
* The classifier is lexicon-based; it is explainable and fast but has limited recall on novel
  wording. The `cues` output and `label_scores` are meant as features for a later ML model.
* `report_count` is not a core risk signal yet; repeated reports act through event confidence.
* Bare 10-digit national numbers without a leading `0` or `+92` are not read as phone numbers
  (too ambiguous); the complaint's `number` field covers the caller ID.
* Facebook and WhatsApp have no collector (no lawful public API for message content); reports
  from those channels come in through the API or complaint exports.
