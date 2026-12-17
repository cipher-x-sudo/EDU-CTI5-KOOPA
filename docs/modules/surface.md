# Attack Surface module

Package: `backend/koopa/modules/surface/` · Migration: `8001` (branch label `surface`) · Module id: `surface`

Maps **tenant-owned** domains and IP ranges to discovered subdomains, live HTTP/TLS
signals, safe vulnerability templates, email authentication (SPF/DMARC/…), certificate
transparency expiry warnings, and passive takeover **candidates**.

## Safety and ethics (enforced)

- **Passive by default:** crt.sh subdomain discovery, CT cert expiry, and DNS email audits
  do not require scan consent.
- **Active probing** (`surface.http-probe`, `surface.vuln-scan`) runs only when a
  `domain` or `ip_range` asset has `attributes.scan_authorized=true` and an admin has
  submitted the exact attestation sentence returned by `GET /v1/surface/status`.
  Consent cannot be set via `POST /v1/assets` (keys are stripped); only
  `POST /v1/surface/assets/{id}/authorize` writes them (with an audit row).
- Both active collectors share `authorized_targets()`: hosts must match authorised
  domain/IP scope. A subdomain whose stored `cname_chain` points outside authorised
  domains (CDN/SaaS) is **passive-only** unless its IPs sit in an authorised `ip_range`.
- Nuclei is invoked with `-etags` / `-exclude-severity`, rate limits (`-rl`/`-c`/`-bs`),
  and an explicit `-t` allowlist only — empty allowlist raises `NotConfigured` (never
  falls back to all templates). httpx uses `-rl`.
- HTTP probes resolve targets and **refuse private, loopback and link-local** addresses
  (SSRF guard) unless `KOOPA_SURFACE_ALLOW_PRIVATE_TARGETS` (lab only).
- Do not point active collectors at third-party brands without written permission; the
  verify harness uses passive checks only for HBL.

## Sources

| Collector | Source | Notes |
|---|---|---|
| `surface.subdomains` | [crt.sh](https://crt.sh/) JSON, optional [subfinder](https://github.com/projectdiscovery/subfinder) | Incremental `after_id` per tenant; subfinder optional |
| `surface.http-probe` | [httpx](https://github.com/projectdiscovery/httpx) JSON or Python fallback | Authorised in-scope hosts only |
| `surface.vuln-scan` | [nuclei](https://github.com/projectdiscovery/nuclei) + CISA KEV + FIRST EPSS | `fake` config for tests; fixture `jsonl_path` for lab |
| `surface.email-security` | DNS (SPF, DMARC, DKIM selectors, MTA-STS, TLS-RPT, CAA) | `FakeDns` in tests |
| `surface.tls-cert` | crt.sh expiry horizon | Warns inside `KOOPA_SURFACE_CERT_WARN_DAYS` |

## Authorisation model

| Asset type | Passive collectors | Active collectors |
|---|---|---|
| `domain`, `email_domain` | yes (DNS / CT for roots) | need `scan_authorized` on matching `domain` / `ip_range` |
| `ip_range` | — | scope check for resolved addresses |
| other types | no active scan | never |

Admin APIs:

- `POST /v1/surface/assets/{id}/authorize` — body `{ "attestation": "<exact text>" }`
- `POST /v1/surface/assets/{id}/revoke`

## Lab target (compose profile `lab`)

```bash
docker compose --profile lab up -d lab-target
# http://localhost:18088/admin  (Server: outdated; TLS cert expired on :443 inside the network)
```

Add a tenant `domain` asset for the hostname your workers use to reach the lab container
(on the Docker network, `http://lab-target/admin`). **Authorize** that asset in the
dashboard (Assets page) or via the API before running `surface.http-probe` / hot-path
nuclei against the lab. Set `KOOPA_SURFACE_ALLOW_PRIVATE_TARGETS=true` on the API/worker
so probes may reach RFC1918 addresses (default off; ProjectDiscovery httpx also drops
private IPs unless the Python fallback path is used).

## Binaries and settings

Environment prefix: `KOOPA_SURFACE_*` (see `.env.example`). Key settings:

- `KOOPA_SURFACE_SUBFINDER_PATH`, `HTPX_PATH`, `NUCLEI_PATH`
- `KOOPA_SURFACE_NUCLEI_EXCLUDED_TAGS` (default `intrusive,dos,fuzzing,brute`)
- `KOOPA_SURFACE_MAX_HOSTS_PER_RUN`, `KOOPA_SURFACE_STALE_AFTER_DAYS`
- `KOOPA_SURFACE_KEV_URL`, `KOOPA_SURFACE_EPSS_URL`, `KOOPA_SURFACE_CACHE_DIR`

Bundled data: `data/nuclei_allowlist.txt`, `data/takeover_fingerprints.json`.

Email audit logic follows ideas from CyberNexus `email_audit.py` (rewritten here; no code
copy). Subfinder / httpx / nuclei are invoked as external MIT binaries, not vendored.

## Verify

```bash
koopa verify-collectors --brand HBL --domains hbl.com,hblibank.com.pk
koopa verify-collectors --live --record --brand HBL --domains hbl.com,hblibank.com.pk
```

Live HBL campaign: passive crt.sh name count, passive email-security DNS, KEV/EPSS
reachability helpers. Active collectors replay fixtures offline and are marked
**fixture/lab only** on `--live`.