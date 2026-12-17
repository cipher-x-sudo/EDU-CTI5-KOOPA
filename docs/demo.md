# Demo tenant (`koopa seed-demo`)

Offline seed data for presentations. No internet and no external API keys required.
Brand: **Demo Bank** / `demobank.com.pk` (fictional).

## Quick start

```bash
docker compose up -d --build
docker compose exec api koopa seed-demo
# prints counts + a fresh admin API key named "seed-demo"
```

Sign in at <http://localhost:8000/app> with that key.

```bash
koopa seed-demo --slug demo --name "Demo Bank"          # idempotent refresh
koopa seed-demo --slug demo --reset                     # delete + recreate (slug must start with demo)
```

`--reset` refuses non-`demo*` slugs and prints what it will delete.

## What it creates

| Area | Content |
|---|---|
| Assets | Official domain, brand (+ aliases), helpline, Android package, keyword, email domain; VIP people; vendors **Demo Payments Ltd**, **Demo Cloud Hosting** (critical, `democloud.example.invalid`), **Demo Card Services** (`democards.example.invalid`) |
| Exposure | Lookalike domains and live phishing sites; several share `198.51.100.42` (TEST-NET-2) so Campaign Graph shows a cluster. Other IPs use `192.0.2.0/24` / `203.0.113.0/24` (documentation ranges; Detection deliberately excludes them from IP rules) |
| Identity | Masked synthetic stealer / cookie / secret exposures for demo people |
| Dark Web | Synthetic ransomware / vendor listings (Payments + Cloud Hosting); near-miss `DemoBanking Solutions` rejected; Tor stays OFF |
| Attack Surface | Subdomains on `203.0.113.0/24`, KEV CVE, expired cert, DMARC `p=none`, takeover candidate; only `demobank.com.pk` domain asset is scan-authorized |
| Fraud | ~15 complaints (English / Urdu / Roman Urdu) with repeating numbers for Top scam numbers; some IBANs/wallets |
| Cases | “Phishing wave…” and “Fraud helpline spoofing…” with findings attached |
| Detection | Stored Sigma/YARA/KQL/SPL for the phishing case; one rule `stable`; 2 declared coverage entries |
| AI Threats | Watchlist (PyPI openai, npm `@anthropic-ai/sdk`, HF model); offline malicious package + model scans + one clean scan |
| Collectors | Schedule rows + a couple of fake past runs |
| Alerts | Disabled example webhook + “High and critical” rule (includes `takedown_overdue`); seed does **not** publish finding-change events (no deliveries) |
| Takedowns | Three examples (`draft`, submitted+overdue, `taken_down`) with `abuse@example.invalid`; tenant contact in `settings` |
| Time | `observed_at` / report times spread over ~30 days for charts and briefing |

## 5-minute demo script

1. **Overview** — open findings, severity mix, ATT&CK coverage %, top risks, notable changes.
2. **Findings** — filter module `brand` / `fraud`; open a phishing finding (match + entities).
3. **Cases** — Phishing wave vs fraud case; show attached findings.
4. **Campaign Graph** — cluster of phishing sites on shared hosting IP.
5. **Exposure** — domain assets; explain lookalikes came through the pipeline.
6. **Identity** — masked exposures; Hudson Rock check (optional live); reveal as analyst.
7. **Dark Web** — vendor-breach cards for Demo Payments / Demo Cloud Hosting; Tor source OFF; mention confidence ≥ 0.6.
8. **Attack Surface** — inventory, KEV exposure, email-security score; show scan authorisation on Assets.
9. **Fraud** — Top scam numbers ranking; paste a Roman Urdu sample into Check (optional).
10. **AI Analyst** — Briefing (30 days, narrative off if no LLM key).
11. **Detection** — coverage map (covered + gaps); rules list with one `stable`.
12. **AI Threats** — watchlist; malicious `opneai` / model scan history.
13. **Collectors** / **Assets** — schedules with last run; vendor assets with domains; surface authorize UI for the domain asset.
14. **Alerts** — example channel (disabled) and high/critical rule; explain enabling a real webhook.
