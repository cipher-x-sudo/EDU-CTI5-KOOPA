# KOOPA — Architecture

> **KOOPA** is an AI-powered unified threat intelligence platform. Five modules (Exposure, Fraud, AI Analyst, Intel → Detection, AI Threats) share one CTI core: it finds what attackers can see and abuse about an organisation, links each finding to the actor behind it, and drives it to action (takedown, alert, detection rule).
>
> Product definition and problem statement: [`PRODUCT.md`](PRODUCT.md)

Status: draft v0.2 · License: AGPL-3.0 (planned)

---

## 1. Design principles

1. **One data model, many modules.** Every module writes into the same entity graph. Brand, identity, attack surface and dark web are views on one graph, not four tools.
2. **Pipeline, not scripts.** Every piece of data flows through *collect → normalise → dedupe → enrich → match → correlate → score → act*.
3. **STIX-aligned.** Internal entities map 1:1 to STIX 2.1 where a STIX type exists, so export/import is lossless.
4. **Multi-tenant from day one.** Every row carries `tenant_id`; isolation is enforced in the database (PostgreSQL Row-Level Security), not only in code.
5. **Untrusted content is sandboxed.** Phishing pages, APKs, leak dumps and onion sites are opened only in isolated workers with no access to the core network.
6. **Integrate, don't fork.** Third-party scanners run as unmodified binaries or services behind adapters, so they can be upgraded or swapped.

---

## 2. High-level view

![KOOPA architecture](img/architecture.svg)

---

## 3. Components

### 3.1 Asset Registry (what we protect)
Tenant-defined inventory. Everything downstream is matched against it.

| Asset type | Example | Used by |
|---|---|---|
| Brand | name, aliases, keywords, logo images, colours | Brand, Dark web |
| Domain | `bank.com.pk`, official TLDs | Brand, Surface |
| Mobile app | package id + signing cert fingerprint | Brand (fake apps) |
| Social account | official handles | Brand (impersonation) |
| Person (VIP/employee) | name, email pattern, email domain | Identity |
| Network | IP ranges, ASNs, cloud accounts | Surface |
| Vendor | third-party names and domains | Dark web (supply chain) |

Logos are stored with perceptual hashes (pHash, dHash) and embedding vectors for visual matching.

### 3.2 Collectors (modules)
Each collector is a plugin implementing one interface:

```python
class Collector(Protocol):
    name: str
    schedule: str | None           # cron, or None for streaming
    def run(self, ctx: TenantContext) -> Iterator[RawEvent]: ...
```

| Module | Collector | Built on |
|---|---|---|
| **Brand** | CT log stream (new certs matching brand) | certstream-python, certificate-transparency-go |
| | Typosquat generator + DNS/RDAP resolve | dnstwist |
| | Phishing page capture (screenshot, HTML, favicon, HAR) | Playwright (sandboxed) |
| | Fake app finder (third-party APK stores) | androguard, apkleaks |
| | Social impersonation | maigret / sherlock |
| **Identity** | Stealer-log intel | Hudson Rock free OSINT (aggregates), own log/zip parser |
| | Secret leaks | GitHub code search (`KOOPA_GITHUB_TOKEN`) |
| | Breach lookups | HIBP stub (NotConfigured in v0.1) |
| **Surface** *(implemented v0.1)* | Subdomain discovery | subfinder, crt.sh |
| | Live hosts and tech stack | httpx (authorised assets only) |
| | Vulnerabilities and misconfigurations | nuclei (+ CISA KEV, EPSS; safe tag filter) |
| | Email security (SPF/DKIM/DMARC) | DNS audit (ideas from CyberNexus `email_audit.py`, rewritten) |
| **Dark web** *(implemented v0.1)* | Ransomware leak sites | ransomware.live v2 API (primary); optional legacy ransomwatch |
| | Onion crawler | Curated `.onion` index list via SOCKS (`KOOPA_DARKWEB_TOR_ENABLED`, OFF by default); fixtures for tests |
| | Telegram channels | Telethon (optional credentials) |
| | Keyword / analyst import | JSON/CSV → same match pipeline |
| **Fraud** | Scam numbers / spoofed helplines (complaint sites, social posts) | own scrapers |
| | Scam campaigns on WhatsApp/Telegram/Facebook (Urdu, Roman Urdu) | Telethon + multilingual NLP |
| | Fake banking/wallet apps | shared with Brand (androguard) |
| | Mule-account indicators (bank-shared, opt-in) | tenant upload / API |
| **AI Threats** | Malicious models on model hubs | own pickle/Keras/GGUF scanner (ideas from modelscan, picklescan) |
| | Malicious AI-related packages (PyPI/npm) | package feed watcher |
| | Prompt-injection and AI-agent attack tooling | GitHub / forum / Telegram watch |

Go binaries (subfinder, httpx, nuclei) run as subprocesses inside worker containers through thin adapters, so they stay unmodified.

### 3.3 Processing pipeline
Every `RawEvent` passes through the same stages:

1. **Normalise.** Convert to an `Observation`: typed observables (domain, url, ip, email, hash, cert, app) plus raw payload.
2. **Dedupe.** Idempotent upserts keyed on the normalised identity (entities: tenant + type + key; findings: tenant + dedupe key). Replays only update `last_seen` and counters. A Bloom-filter fast path can be added for very high-volume collectors.
3. **Enrich.** WHOIS/RDAP, DNS, ASN/GeoIP, TLS certificate, page screenshot, HTML simhash, favicon mmh3 hash, YARA kit rules, reputation lookups.
4. **Match.** Compare against the Asset Registry: keywords (Aho-Corasick/Trie), domain similarity (edit distance, homoglyph), visual similarity (pHash + FAISS vector search).
5. **Score.** Risk engine (3.4.3).
6. **Emit.** A `Finding` is written to the graph and published on the bus.

### 3.4 Intelligence Core

#### 3.4.1 Data model (STIX-aligned)

```mermaid
erDiagram
    TENANT ||--o{ ASSET : owns
    TENANT ||--o{ FINDING : has
    TENANT ||--o{ CASE : has
    FINDING }o--|| ASSET : about
    FINDING }o--o{ OBSERVABLE : evidence
    CASE ||--o{ FINDING : groups
    CASE ||--o{ TAKEDOWN : drives
    OBSERVABLE ||--o{ RELATIONSHIP : src_or_dst
    SDO ||--o{ RELATIONSHIP : src_or_dst

    OBSERVABLE {
        string type "domain | url | ip | email | file | cert | app"
        string value
    }
    SDO {
        string type "threat-actor | campaign | malware | attack-pattern | vulnerability | indicator"
        string name
    }
    RELATIONSHIP {
        string type
        float weight
        float confidence
        datetime first_seen
        datetime last_seen
        string source
    }
```

Stored in PostgreSQL (`entities`, `relationships` tables), with the graph also loaded into memory for analytics (the CyberNexus graph DSA). Neo4j or Apache AGE can be added later if the graph outgrows memory.

#### 3.4.2 Correlation and actor clustering (USP)
Findings are linked through **shared pivots**, each with a weight:

| Pivot | Weight |
|---|---|
| Same phishing-kit YARA match / HTML simhash | high |
| Same favicon hash or tracking/exfil endpoint (Telegram bot token, panel URL) | high |
| Same registrant email / TLS cert / SSH key | high |
| Same IP / hosting ASN / nameserver | medium |
| Registered within the same time window, same registrar | low |

Weighted connected components and community detection (Louvain) group findings into **campaigns**; recurring campaigns become **actor clusters**. Each cluster is mapped to ATT&CK (for example T1566 Phishing, T1583.001 Acquire Domains).

#### 3.4.3 Risk engine
`risk = likelihood × impact × confidence`
- *likelihood*: live or not, credentials being harvested, actively exploited CVE (KEV/EPSS), fresh stealer log
- *impact*: asset criticality (main domain > marketing site; VIP > regular employee)
- *confidence*: matcher score and number of corroborating pivots

### 3.5 Response
- **Sharing.** STIX 2.1 bundles, TAXII 2.1 (read-only), MISP JSON / optional push, IOC CSV — see [docs/sharing.md](sharing.md). TLP:RED never leaves KOOPA.
- **Alerts.** Rule-based (severity ≥ X, VIP involved, new actor cluster) to email, Slack/Teams or webhook.
- **Cases.** Group findings, assign an analyst, comments, audit trail.
- **Takedown engine.** Implemented as `draft → approved → submitted → acknowledged →
  taken_down` (plus rejected / failed / withdrawn). See [docs/takedowns.md](takedowns.md).
  Contacts from RDAP + platform directory; email or manual send after analyst/admin
  approval; SLA follow-ups and liveness checks. Evidence pack via API (JSON / text / zip).
- **Reports.** Executive and technical PDFs; SLA metrics (time to detect, time to takedown).

### 3.6 Detection Engine (Intel → Detection)
- Generates **Sigma** rules from IOCs and TTPs, then converts them to KQL (Sentinel), SPL (Splunk) and Elastic queries through pySigma backends.
- Generates **YARA** rules for phishing kits and malware samples.
- Builds an **ATT&CK coverage map**: which techniques used by actors targeting the tenant are covered by its detections, and which are gaps.
- Rules are versioned, testable and exportable (Git, SIEM API).

### 3.7 AI Analyst
- **LLM + RAG** over the graph (PostgreSQL) and the full-text index (OpenSearch). The model calls tools such as `query_graph`, `search_findings`, `get_actor` and `create_case`, and does not guess.
- **Capabilities:** questions in plain language ("who targeted us this week?"); threat report (PDF or URL) → IOCs, TTPs and STIX bundle; daily and weekly briefings; investigation copilot that suggests next pivots.
- **Every answer cites its evidence** (finding and entity IDs).
- **Privacy.** Pluggable model: a hosted API (Claude) or a local model for customers who do not allow data to leave. Tenant isolation applies to retrieval.

### 3.8 Integrations
STIX 2.1 export/import · TAXII 2.1 server · MISP sync (PyMISP) · SIEM/SOAR webhooks (Splunk HEC, Microsoft Sentinel) · ticketing (Jira) · public REST API with API keys.

### 3.9 Platform and security
- **Auth.** Keycloak (OIDC/SAML SSO, MFA). **RBAC** roles: owner, admin, analyst, viewer.
- **Tenancy.** `tenant_id` on every table plus PostgreSQL RLS; separate object-storage prefixes.
- **Audit log.** Every read of sensitive data (leaked credentials) and every action.
- **Secrets.** Leaked passwords are stored hashed or masked, never in plaintext in the UI.
- **Isolation.** Collector workers run in a separate network segment; the browser sandbox has no access to the core DB; Tor egress applies only to dark-web workers.

---

## 4. Example flow: phishing site to takedown

```mermaid
sequenceDiagram
    autonumber
    participant CT as CT Log
    participant BC as Brand Collector
    participant P as Pipeline
    participant G as Intelligence Core
    participant R as Response
    actor AN as Analyst
    participant AB as Registrar / Host

    CT->>BC: new cert "secure-bank-com-pk.xyz"
    BC->>P: RawEvent (domain + cert)
    P->>P: match: edit distance to bank.com.pk ✔
    P->>P: enrich: DNS · RDAP · IP/ASN · screenshot · HTML · favicon
    P->>P: logo pHash match ✔ · YARA kit "XYZ-PK-v2" ✔
    P->>G: Finding (score: critical)
    G->>G: same kit + same Telegram exfil bot as 14 sites → campaign C-031
    G->>R: alert
    R->>AN: notify (Slack / email)
    AN->>R: Start takedown
    R->>AB: evidence pack + abuse report
    AB-->>R: taken down
    R->>R: monitor domain for reappearance
```

---

## 5. Tech stack

| Layer | Choice | Why |
|---|---|---|
| API | Python 3.12, FastAPI | reuse from CyberNexus; security ecosystem is Python |
| Workers | Celery + Redis | simple, proven; scales horizontally |
| Event bus | Redis Streams (MVP) → Kafka (scale) | start simple |
| Primary DB | PostgreSQL 16 (+ RLS) | entities, graph edges, cases |
| Search | OpenSearch | full-text over pages, leaks, posts |
| Objects | MinIO (S3 API) | screenshots, HTML, APKs, evidence |
| Vectors | FAISS (in worker) → pgvector | logo and screenshot similarity |
| Auth | Keycloak | SSO, MFA, RBAC |
| Frontend | Next.js + TypeScript | reuse from CyberNexus |
| Deploy | Docker Compose (dev) → Kubernetes/Helm (prod) | |
| Observability | OpenTelemetry, Prometheus, Grafana | |
| LLM | Claude API, or local model (Ollama) | AI analyst; pluggable for data privacy |
| Detection | pySigma, yara-python | rule generation and conversion |

---

## 6. Repository layout

```
koopa/
├── backend/                     # Python: API, pipeline, workers (package `koopa`)
│   ├── koopa/
│   │   ├── main.py              # FastAPI app
│   │   ├── api/                 # routes, auth (API keys, RBAC), schemas
│   │   ├── core/
│   │   │   ├── models/          # STIX-aligned data model (SQLAlchemy)
│   │   │   ├── pipeline/        # events, normalise, match, process
│   │   │   ├── graph/           # in-memory graph: expand, path, clusters
│   │   │   └── risk/            # risk engine
│   │   ├── collectors/          # collector plugin interface; modules add theirs here
│   │   ├── bus/                 # Redis Streams event bus
│   │   ├── worker/              # pipeline worker
│   │   ├── scheduler/           # collector cron scheduler
│   │   ├── alerts/              # channels, rules, notifier
│   │   ├── db.py                # tenant-scoped sessions (row-level security)
│   │   └── cli.py               # migrate / worker / scheduler / notifier / seed-demo
│   ├── migrations/              # Alembic (schema + RLS policies)
│   └── tests/
├── web/                         # Next.js UI (planned)
├── deploy/                      # Postgres init, Helm (planned)
├── docker-compose.yml
└── docs/
```

Planned module packages (`koopa/modules/{exposure,fraud,analyst,detection,ai_threats}`, `koopa/response/`) plug into the same core.

---

## 7. What comes from where

| Source | Reused for |
|---|---|
| CyberNexus (own code, MIT) | DSA library (Bloom, Trie, Graph, Heap), dark_watch, email_audit, visual_similarity, browser_capture, risk_engine, Next.js UI |
| Open source (MIT/Apache/BSD/GPL-3/AGPL) | dnstwist, certstream, subfinder, httpx, nuclei, androguard, maigret, ransomwatch, stix2, mitreattack-python, misp-galaxy, yara-python |
| Written new (USP) | correlation and actor clustering, takedown engine, identity exposure module, risk engine v2, multi-tenant platform |

Do not merge code from GPL-2.0-only projects (for example ThreatIngestor); use their ideas only.

---

## 8. Roadmap

The **Core** is built first; every module depends on it. Modules are then developed **in parallel tracks**. Each track ships a working basic version first, then extends it.

```mermaid
flowchart LR
    C["0 · CTI Core<br/>data model · graph · pipeline<br/>API · auth · tenancy · Docker"]
    C --> E["Exposure<br/>CT logs · typosquats<br/>visual match"]
    C --> F["Fraud<br/>scam numbers · fake apps<br/>Urdu scam NLP"]
    C --> A["AI Analyst<br/>Q&A · report → STIX"]
    C --> D["Detection<br/>Sigma · ATT&CK coverage"]
    C --> T["AI Threats<br/>models · packages"]
    C --> R["Response<br/>alerts · cases · takedown"]
    E & F & A & D & T & R --> X["Enterprise<br/>STIX/TAXII · MISP · SIEM<br/>Kubernetes · HA"]
```

| Track | First working version | Then |
|---|---|---|
| **Core** | Monorepo, Docker Compose, Postgres/Redis/OpenSearch/MinIO, auth, tenancy, data model, asset registry, pipeline | Graph analytics, clustering |
| **Exposure** | CT stream + dnstwist + page capture + visual match | Identity, attack surface, dark web |
| **Fraud** | Scam number and fake helpline tracking, fake apps | Urdu/Roman-Urdu campaign NLP, mule indicators |
| **AI Analyst** | Q&A over findings with citations | Report → STIX, briefings, copilot |
| **Detection** | Sigma from IOCs/TTPs | KQL/SPL conversion, ATT&CK coverage map |
| **AI Threats** | Malicious model and package monitoring | Prompt-injection and agent-tooling tracking |
| **Response** | Alerts and cases | Takedown engine, SLA reports |
| **Enterprise** | — | STIX/TAXII, MISP, SIEM, Kubernetes, HA |
