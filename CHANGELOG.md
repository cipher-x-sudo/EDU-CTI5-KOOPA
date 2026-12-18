# Changelog

## v1.0.0 — Final

Phase 2 complete. Tagged release of the KOOPA external threat exposure platform.

### Modules
- **CTI core** — multi-tenant API with RLS, STIX-aligned graph, risk scoring, pipeline (normalise → match → score → graph), event bus and workers
- **Exposure** — typosquat/combosquat, CT stream (certstream → crt.sh) with hard run cap, page-check, OpenPhish feeds
- **Identity** — stealer import, Hudson Rock OSINT aggregates, audited reveal, password hashing
- **Attack Surface** — passive subdomain/TLS/email; gated http-probe and nuclei (KEV/EPSS) behind ownership attestation
- **Dark Web** — ransomware.live / RansomLook matching; Tor and Telegram optional
- **Fraud** — file-based complaint ingest; Telegram client optional
- **AI Analyst / Detection / AI Threats** — report Q&A, Sigma/YARA helpers, package and model watch, pickle/codescan
- **Ops** — collector scheduler with Redis wake, alerts, dry-run takedowns, STIX/TAXII 2.1 / MISP sharing, web dashboard

### Case studies
- HBL passive verification, authorised sudo-fuzzers.com surface scan, JazzCash passive run (12 lookalikes, Hudson Rock aggregate)

### Notes
- Repo remains private. License: AGPL-3.0.
- No new features beyond Phase 2 scope in this tag.
