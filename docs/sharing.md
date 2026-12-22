# Intelligence sharing (STIX 2.1 / TAXII 2.1 / MISP)

KOOPA exports tenant findings to SOC tools (SIEM, TIP, MISP, OpenCTI) without leaking
internal notes, raw evidence bodies, or **TLP:RED** findings.

## Defaults (Task 6)

| Setting | Value |
|---|---|
| Default TLP on exports | **TLP:AMBER** (per-tenant override: clear / green / amber / amber+strict) |
| Finding `tlp` | `NULL` = inherit tenant default; explicit values override; **RED** never leaves KOOPA |
| TLP:RED | **Never** exported (TAXII, STIX bundle, MISP JSON, IOC CSV); SQL filter `tlp IS DISTINCT FROM 'red'` |
| `koopa-indicators` | severity ≥ high, confidence ≥ 0.7, status not resolved/false_positive |
| MISP push | Behind `KOOPA_SHARING_MISP_PUSH_ENABLED` (default **false**). When on, the scheduler re-pushes each opted-in tenant's daily event every `KOOPA_SHARING_MISP_PUSH_INTERVAL_SECONDS` (default 900); the same event is updated, not duplicated. OpenCTI pulls TAXII on its own schedule. |

## Mapping (finding → STIX)

| KOOPA | STIX 2.1 |
|---|---|
| Finding + primary observable | `indicator` (STIX pattern) + `observed-data` / SCOs |
| lookalike / phishing | `indicator` + `infrastructure` (+ `identity` for brand + `impersonates`) |
| malicious-model / malicious-package | `malware` + `indicator` |
| Graph entities | SCOs (`domain-name`, `url`, `ipv4-addr`, …) |
| Graph relationships | `relationship` SROs where mapped |

Every SDO carries deterministic ids (`UUIDv5` of tenant + dedupe key), `created` /
`modified`, confidence 0–100, labels, TLP `marking-definition`, `external_references`
back to the KOOPA finding URL (`KOOPA_PUBLIC_URL`), and `created_by_ref` to the tenant
`identity`.

## HTTP export API

Prefix `/v1/sharing` (viewer+ unless noted):

| Method | Path | Purpose |
|---|---|---|
| GET | `/config` | TAXII URLs, TLP default, MISP target (key never returned) |
| PUT | `/config` | admin — update TLP / MISP settings |
| GET | `/stix/bundle` | STIX 2.1 bundle (`since`, `severity_min`, `modules`, `status`, `collection`) |
| GET | `/misp/event` | MISP core-format Event JSON |
| GET | `/iocs` / `/iocs.csv` | Plain IOC list for firewalls |
| POST | `/misp/push` | analyst — push today’s event (requires global + tenant flags) |

## TAXII 2.1

Read-only server:

- Discovery: `GET /taxii2/`
- API root: `GET /taxii2/koopa/`
- Collections: `koopa-indicators`, `koopa-all`
- Objects + manifest with `added_after`, `match[type]`, `match[id]`, `limit`, `next` / `more`
- Content-Type: `application/taxii+json;version=2.1`

**Auth** (any one):

1. `X-API-Key: <koopa-api-key>`
2. `Authorization: Bearer <koopa-api-key>`
3. `Authorization: Basic` base64(`anything:<koopa-api-key>`) or (`<key>:`).
   Clients that require both username and password (e.g. `taxii2-client`) should use
   any non-empty username and the KOOPA API key as the password.

RLS: the API key’s tenant only sees its own findings.

### Connect from OpenCTI

1. Data → Connectors / TAXII ingest (or OpenCTI TAXII client).
2. Discovery URL: `https://<koopa>/taxii2/`
3. Auth: Bearer with a KOOPA viewer+ API key.
4. Select collection `koopa-indicators` or `koopa-all`.

### Connect from MISP

- The bundled MISP (`deploy/misp`, started by the main `docker compose up -d`, UI on
  port 18480) is the default target: `KOOPA_SHARING_MISP_URL=http://misp` and
  `KOOPA_SHARING_MISP_API_KEY` (its `ADMIN_KEY`). Workspaces without their own MISP URL push
  there; the server key is never sent to any other URL. The bundled OpenCTI
  (`deploy/opencti`, UI on port 18090) pulls KOOPA's TAXII feed with one connector per workspace; after adding a workspace run
  `python scripts/opencti_connectors.py` (creates its viewer key) and `docker compose up -d`.
- Prefer **download** (`/v1/sharing/misp/event`) and import, or enable push
  (`KOOPA_SHARING_MISP_PUSH_ENABLED=true` + Sharing settings).
- TAXII: use a TAXII 2.1 client pointed at `/taxii2/` with the same API key.

### Connect from Splunk

- Use the IOC CSV (`/v1/sharing/iocs.csv?collection=indicators`) on a scheduled input, or
- Ingest STIX via a TAXII 2.1 modular input against `/taxii2/koopa/collections/…/objects/`.

## Dashboard

**Settings → Sharing**: copyable TAXII discovery URL, TLP selector, download buttons,
optional MISP URL + encrypted API key + Push now.

## Environment

```bash
KOOPA_PUBLIC_URL=https://koopa.example
# KOOPA_SHARING_DEFAULT_TLP=amber
# KOOPA_SHARING_MISP_PUSH_ENABLED=true   # off by default
```
