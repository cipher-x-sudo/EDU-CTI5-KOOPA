# KOOPA — Architecture

> **KOOPA** is an External Threat Exposure Platform: it finds what an attacker can see and abuse about an organisation's **brand, people and infrastructure**, links each finding to the actor behind it, and drives it to remediation or takedown.

Status: draft v0.1 · License: AGPL-3.0 (planned)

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

```
                              ┌─────────────────────────────┐
                              │        Web UI (Next.js)     │
                              └──────────────┬──────────────┘
                                             │ REST + WebSocket
┌────────────────────────────────────────────▼─────────────────────────────────────────┐
│                               API GATEWAY (FastAPI)                                  │
│        AuthN (OIDC/SAML via Keycloak) · RBAC · Tenancy · Rate limit · Audit log      │
└───────┬──────────────────────┬──────────────────────┬────────────────────────┬───────┘
        │                      │                      │                        │
┌───────▼───────┐   ┌──────────▼──────────┐  ┌────────▼────────┐   ┌───────────▼────────┐
│ ASSET REGISTRY│   │  INTELLIGENCE CORE  │  │    RESPONSE     │   │   INTEGRATIONS     │
│ brands, domains│  │ entity graph        │  │ alerts · cases  │   │ STIX/TAXII · MISP  │
│ logos, apps,  │   │ correlation/cluster │  │ takedown engine │   │ SIEM webhooks      │
│ VIPs, vendors │   │ risk engine         │  │ SLA tracking    │   │ Slack/Teams/email  │
│ IP ranges     │   │ ATT&CK mapper       │  │ reports         │   │ abuse reporting    │
└───────▲───────┘   └──────────▲──────────┘  └────────▲────────┘   └───────────▲────────┘
        │                      │                      │                        │
        │           ┌──────────┴──────────────────────┴────────────────────────┘
        │           │                 EVENT BUS (Redis Streams → Kafka later)
        │           │
┌───────┴───────────┴──────────────────────────────────────────────────────────────────┐
│                               PROCESSING PIPELINE                                    │
│  normalise → dedupe (Bloom) → enrich → match assets (Trie/Aho-Corasick) → score      │
└───────▲──────────────────────▲──────────────────────▲────────────────────────▲───────┘
        │                      │                      │                        │
┌───────┴───────┐   ┌──────────┴──────────┐  ┌────────┴────────┐   ┌───────────┴────────┐
│ 1. BRAND      │   │ 2. IDENTITY         │  │ 3. ATTACK       │   │ 4. DARK WEB        │
│ CT log stream │   │ stealer-log intel   │  │    SURFACE      │   │ ransomware leaks   │
│ typosquats    │   │ breach lookups      │  │ subdomains      │   │ onion crawler (Tor)│
│ phishing pages│   │ session cookies     │  │ live hosts/tech │   │ forums/markets     │
│ fake apps     │   │ exposed employees   │  │ CVE/misconfig   │   │ Telegram channels  │
│ social imperso│   │ customer creds      │  │ email security  │   │ vendor exposure    │
└───────────────┘   └─────────────────────┘  └─────────────────┘   └────────────────────┘
          COLLECTORS — isolated worker pools (Celery), sandboxed browser, Tor egress

DATA:  PostgreSQL (entities, graph edges, cases)  ·  OpenSearch (full-text: pages, leaks, posts)
       MinIO/S3 (screenshots, HTML, APKs, evidence)  ·  Redis (cache, queues, streams)
```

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
| **Identity** | Stealer-log intel | Hudson Rock API, own log parser |
| | Breach lookups | HIBP API, h8mail |
| **Surface** | Subdomain discovery | subfinder, amass |
| | Live hosts and tech stack | httpx |
| | Vulnerabilities and misconfigurations | nuclei (+ CISA KEV, EPSS) |
| | Email security (SPF/DKIM/DMARC) | from CyberNexus `email_audit.py` |
| **Dark web** | Ransomware leak sites | ransomwatch feed |
| | Onion crawler | from CyberNexus `dark_watch.py` + Tor |
| | Telegram channels | Telethon |

Go binaries (subfinder, httpx, nuclei) run as subprocesses inside worker containers through thin adapters, so they stay unmodified.

### 3.3 Processing pipeline
Every `RawEvent` passes through the same stages:

1. **Normalise.** Convert to an `Observation`: typed observables (domain, url, ip, email, hash, cert, app) plus raw payload.
2. **Dedupe.** Bloom filter (fast path), then a unique key in PostgreSQL.
3. **Enrich.** WHOIS/RDAP, DNS, ASN/GeoIP, TLS certificate, page screenshot, HTML simhash, favicon mmh3 hash, YARA kit rules, reputation lookups.
4. **Match.** Compare against the Asset Registry: keywords (Aho-Corasick/Trie), domain similarity (edit distance, homoglyph), visual similarity (pHash + FAISS vector search).
5. **Score.** Risk engine (3.4.3).
6. **Emit.** A `Finding` is written to the graph and published on the bus.

### 3.4 Intelligence Core

#### 3.4.1 Data model (STIX-aligned)
```
Tenant ─┬─ Asset
        ├─ Finding ──(about)──► Asset
        │     └──(evidence)──► Observable[]
        ├─ Case ──► Finding[] ──► Takedown[]
        └─ Graph:
             Observable  = domain-name | url | ipv4-addr | email-addr | file | x509-cert | app
             SDO         = threat-actor | campaign | malware | attack-pattern | vulnerability | identity | indicator
             Relationship(src, dst, type, weight, first_seen, last_seen, confidence, source)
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
- **Alerts.** Rule-based (severity ≥ X, VIP involved, new actor cluster) to email, Slack/Teams or webhook.
- **Cases.** Group findings, assign an analyst, comments, audit trail.
- **Takedown engine.** A state machine:
  ```
  detected → verified → evidence_collected → reported → acknowledged → taken_down
                                               └──► rejected → escalated
  taken_down → monitoring (re-alert if it reappears)
  ```
  Evidence pack: screenshot, HTML, HAR, WHOIS and timeline (PDF and JSON). Abuse contacts are resolved automatically from RDAP and the hosting ASN. Reports go to the registrar, the host, Google Safe Browsing and the app store.
- **Reports.** Executive and technical PDFs; SLA metrics (time to detect, time to takedown).

### 3.6 Integrations
STIX 2.1 export/import · TAXII 2.1 server · MISP sync (PyMISP) · SIEM/SOAR webhooks (Splunk HEC, Microsoft Sentinel) · ticketing (Jira) · public REST API with API keys.

### 3.7 Platform and security
- **Auth.** Keycloak (OIDC/SAML SSO, MFA). **RBAC** roles: owner, admin, analyst, viewer.
- **Tenancy.** `tenant_id` on every table plus PostgreSQL RLS; separate object-storage prefixes.
- **Audit log.** Every read of sensitive data (leaked credentials) and every action.
- **Secrets.** Leaked passwords are stored hashed or masked, never in plaintext in the UI.
- **Isolation.** Collector workers run in a separate network segment; the browser sandbox has no access to the core DB; Tor egress applies only to dark-web workers.

---

## 4. Example flow: phishing site to takedown

```
CT log: new cert for "secure-bank-com-pk.xyz"
  → Brand collector emits RawEvent
  → normalise: domain + cert
  → match: edit-distance to bank.com.pk = high  ✔
  → enrich: DNS, RDAP, IP/ASN, Playwright screenshot + HTML + favicon
  → visual match: logo pHash similar to tenant logo  ✔
  → YARA: kit "XYZ-PK-v2" matched
  → correlate: same kit + same Telegram exfil bot as 14 earlier sites → campaign C-031
  → score: critical (live login form, credential harvesting)
  → alert analyst → one-click "Start takedown"
  → evidence pack + abuse emails to registrar and host + Safe Browsing report
  → status tracked; domain monitored for reappearance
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

---

## 6. Repository layout

```
koopa/
├── apps/
│   ├── api/                 # FastAPI gateway, routes, auth, tenancy
│   └── web/                 # Next.js UI
├── core/
│   ├── models/              # STIX-aligned entities, ORM, migrations
│   ├── pipeline/            # normalise, dedupe, enrich, match, score
│   ├── graph/               # graph DSA, correlation, clustering
│   ├── risk/                # risk engine
│   └── attack/              # ATT&CK mapping
├── collectors/
│   ├── brand/               # certstream, dnstwist, page capture, apps, social
│   ├── identity/            # stealer logs, breaches
│   ├── surface/             # subfinder, httpx, nuclei adapters
│   └── darkweb/             # ransomware, onion, telegram
├── response/
│   ├── alerts/
│   ├── cases/
│   └── takedown/            # state machine, evidence, abuse resolver
├── integrations/            # stix/taxii, misp, siem, slack, jira
├── deploy/
│   ├── docker-compose.yml
│   └── helm/
├── rules/                   # YARA kit rules, detection rules
└── docs/
```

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

| Phase | Scope | Outcome |
|---|---|---|
| **0. Foundation** | Monorepo, Docker Compose, Postgres/Redis/OpenSearch/MinIO, auth, tenancy, data model, asset registry | Platform skeleton |
| **1. Brand MVP** | CT stream, dnstwist, page capture, visual match, findings UI | Detect lookalikes in under 1 hour |
| **2. Takedown** | Evidence pack, abuse resolver, state machine, SLA reports | Detect → takedown loop |
| **3. Correlation** | Kit YARA, pivots, clustering, ATT&CK, graph UI | Actor and campaign view (USP) |
| **4. Identity** | Stealer-log intel, breach lookups, VIP monitoring | Credential exposure |
| **5. Surface** | subfinder, httpx, nuclei, KEV/EPSS prioritisation | Attack surface |
| **6. Dark web** | Ransomware leaks, onion, Telegram, vendor risk | Full coverage |
| **7. Enterprise** | STIX/TAXII, MISP, SIEM, Kubernetes, HA | Production ready |
