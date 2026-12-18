# KOOPA

**AI-powered unified threat intelligence.** Exposure, identity, dark web, fraud, detection and AI threats on one platform.

![KOOPA architecture](docs/img/architecture.svg)

## The problem
Most attacks now begin outside an organisation's perimeter, where its own security tools cannot see: fake sites and apps, stolen credentials, exposed infrastructure, dark-web leaks and fraud campaigns aimed at customers. The intelligence that would reveal them is fragmented across many tools, arrives without context, and stops at the alert. Commercial platforms are expensive and not built for regional markets such as Pakistan.

## What KOOPA does
**See → Understand → Act**

| Module | Purpose |
|---|---|
| **Exposure Intelligence** | Brand abuse, identity exposure, attack surface, dark web |
| **Fraud Intelligence** | Scam numbers, fake helplines and apps, Urdu scam campaigns |
| **AI Analyst** | Plain-language Q&A, report → STIX, briefings, investigation copilot |
| **Intel → Detection** | Sigma/YARA/KQL rules from intelligence, ATT&CK coverage |
| **AI Threat Intelligence** | Malicious models and packages, prompt-injection, AI attack tooling |

All modules share one CTI core: STIX-aligned graph, actor clustering, risk engine, takedown and response.

## Quick start

```bash
docker compose up -d --build
docker compose exec api koopa seed-demo    # Demo Bank tenant + offline data + admin API key
```

Open the web dashboard at <http://localhost:8000/app> and sign in with the printed key (API reference: <http://localhost:8000/docs>). Compose starts the API, pipeline workers and the **collector scheduler**. Details: [Development guide](docs/DEVELOPMENT.md), [Demo data](docs/demo.md), [Scheduler](docs/scheduler.md).

## Documentation
- [Product definition & problem statement](docs/PRODUCT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Demo tenant](docs/demo.md)
- [Collector scheduler](docs/scheduler.md)
- [Web dashboard](docs/dashboard.md)
- [Alerts](docs/alerts.md) · [Takedowns](docs/takedowns.md)
- [Collector status](docs/collector-status.md) (live verification matrix)
- [Sharing (STIX / TAXII / MISP)](docs/sharing.md)
- Modules: [Exposure](docs/modules/exposure.md) · [Identity](docs/modules/identity.md) · [Attack Surface](docs/modules/surface.md) · [Dark Web](docs/modules/darkweb.md) · [Fraud](docs/modules/fraud.md) · [AI Analyst](docs/modules/analyst.md) · [Detection](docs/modules/detection.md) · [AI Threats](docs/modules/ai_threats.md)

## Status: Final (Phase 2 complete)

Phase~2 is complete: scheduled collectors, alerts, dry-run takedowns, TLP-filtered STIX/TAXII/MISP sharing, verify-collectors, and live case studies (HBL passive checks, authorised sudo-fuzzers.com, JazzCash passive run).

### How to run
```bash
docker compose up -d --build
docker compose exec api koopa create-tenant --name "Acme" --slug acme
docker compose exec api koopa create-api-key --tenant acme --name admin --role admin
# Open http://localhost:8000/app, paste the key, add brand/domain assets, then Collectors → Run all
```

Or use the offline Demo Bank path: `docker compose exec api koopa seed-demo`.

### Known limitations
- Lookalike findings are candidates that **may be used for phishing**; they are not proof of compromise. Some hits are false positives (e.g. subdomain-split) or defensive brand registrations.
- Shared CDN/Cloudflare IPs on the campaign graph mean shared hosting, not necessarily the same attacker.
- Certificate Transparency (`exposure.ct-stream`) can be unreliable when public certstream/crt.sh are blocked or slow; runs are hard-capped by `ct_max_run_seconds`.
- Active surface scans require ownership attestation; JazzCash demo used **passive-only** collectors. Takedown email defaults to dry-run.
- Optional sources (Telegram, Tor onion, GitHub PAT, paid LLM, Cert Spotter/URLhaus/OTX) stay NotConfigured until credentials are provided.

Private until release. License: [AGPL-3.0](LICENSE).
