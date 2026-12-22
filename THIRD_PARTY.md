# Third-party code

Open-source components bundled into or adapted by KOOPA, with their licenses.

| Component | License | Used for |
|---|---|---|
| [dnspython](https://www.dnspython.org/) | ISC | Exposure: async DNS resolution of lookalike domains (extra `exposure`) |
| [httpx](https://www.python-httpx.org/) | BSD-3-Clause | Exposure: fetching suspected phishing pages (extra `exposure`) |
| [websockets](https://github.com/python-websockets/websockets) | BSD-3-Clause | Exposure: certstream (Certificate Transparency) client (extra `exposure`) |
| [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go) | MIT | Exposure: self-hosted Certificate Transparency websocket stream (compose service `certstream`) |
| [Pillow](https://python-pillow.org/) | HPND | Exposure: decoding favicons for dHash perceptual comparison (extra `exposure`) |
| dHash perceptual hashing (idea from [imagehash](https://github.com/JohannesBuchner/imagehash), no code copied) | BSD-2-Clause | Exposure: `similar-favicon` comparison in `page-check` |
| [dnstwist](https://github.com/elceef/dnstwist) (ideas only, no code copied) | Apache-2.0 | Exposure: choice of domain permutation types |
| MurmurHash3 by Austin Appleby (reimplemented in `backend/koopa/modules/exposure/hashing.py`) | Public domain | Exposure: Shodan-compatible favicon hash |
| [IntelOwl](https://github.com/intelowlproject/IntelOwl) v6.8.0 (git submodule `integrations/intelowl`, unmodified, run as its own containers) | AGPL-3.0 | Triage: optional analyzer playbooks behind `intelowl_lookup` |
| [Cortex](https://github.com/TheHive-Project/Cortex) 4.2.0 (official image, unmodified, run as its own container) | AGPL-3.0 | Triage: optional analyzers behind `cortex_lookup` |
| [Lacus](https://github.com/ail-project/lacus) (git submodule `integrations/lacus`, unmodified, run as its own container, compose profile `lacus`) | BSD-3-Clause | Dark web: `darkweb.capture` opens .onion pages over Tor |
| [Telethon](https://github.com/LonamiWebs/Telethon) | MIT | Fraud: reading public Telegram channels and groups for scam campaigns (extra `fraud`, optional, imported lazily) |
| [maigret](https://github.com/soxoj/maigret) | MIT | Exposure: `exposure.social-impersonation` external CLI lookup of brand-named accounts (extra `exposure`) |
| [google-play-scraper](https://github.com/JoMingyu/google-play-scraper) | MIT | Exposure: `exposure.fake-apps` Google Play app search (extra `exposure`) |
| [feedparser](https://github.com/kurtmckee/feedparser) | BSD-2-Clause | Exposure: `exposure.news` RSS/Atom parsing for brand news mentions (extra `exposure`) |
| [marketplace-phaas-tracker](https://github.com/malek-alhu/marketplace-phaas-tracker) feeds | see upstream repo license | Fraud: `fraud.phaas` + Triage PhaaS lookup (data feeds fetched at runtime; no code copied) |
| [whoisds.com](https://whoisds.com/newly-registered-domains) daily NRD lists | public feed | Exposure: `exposure.nrd` newly-registered-domains matching |
| [anthropic](https://github.com/anthropics/anthropic-sdk-python) (Anthropic Python SDK) | Apache-2.0 | AI Analyst: Claude Messages API client (extra `analyst`) |
| [trafilatura](https://github.com/adbar/trafilatura) | Apache-2.0 | AI Analyst: clean article text/title extraction for report URLs, with built-in parser fallback (extra `analyst`) |
| [litellm](https://github.com/BerriAI/litellm) | MIT (enterprise dir separate) | AI Analyst: optional multi-provider LLM client (`provider=litellm`; extra `litellm`) |
| [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | GPL-3.0 | Fraud: optional APK static analysis service (separate Docker profile `mobsf`, HTTP REST only; no code copied) |
| [OnionSearch](https://github.com/megadose/OnionSearch) | GPL-3.0 | Dark Web: optional external CLI for `.onion` search-engine hits (`darkweb.onion-search`; extra `darkweb`, separate process, no code copied) |
| [stix2](https://github.com/oasis-open/cti-python-stix2) (OASIS) | BSD-3-Clause | AI Analyst + Sharing tests: STIX 2.1 parse/validate (extra `analyst` / `dev`) |
| [taxii2-client](https://github.com/oasis-open/cti-taxii-client) (OASIS) | BSD-3-Clause | Sharing tests: TAXII 2.1 client compatibility (extra `dev`) |
| [httpx](https://www.python-httpx.org/) | BSD-3-Clause | AI Analyst: optional fetching of threat reports by URL (extra `analyst`) |
| [MITRE ATT&CK®](https://attack.mitre.org/) technique IDs and names (small table in `backend/koopa/modules/analyst/extract.py`) | ATT&CK Terms of Use (royalty-free, attribution) | AI Analyst: naming extracted techniques |
| Bech32/Bech32m checksum (BIP-173/BIP-350, reimplemented from the specification) | BIP text BSD-2-Clause; reference code MIT | AI Analyst: validating Bitcoin addresses |
| [PyYAML](https://github.com/yaml/pyyaml) | MIT | Detection: parsing generated Sigma rules for validation (extra `detection`) |
| [yara-python](https://github.com/VirusTotal/yara-python) | Apache-2.0 | Detection: compiling generated YARA rules for validation (extra `detection`, optional) |
| [MITRE ATT&CK®](https://attack.mitre.org/) Enterprise subset (`backend/koopa/modules/detection/data/attack_enterprise_subset.json`) | ATT&CK Terms of Use (royalty-free, attribution) | Detection: technique catalog for rule tags and the coverage map |
| [Sigma](https://github.com/SigmaHQ/sigma-specification) rule format (specification only, no rules copied) | DRL 1.1 (specification) | Detection: Sigma rule structure |
| [picklescan](https://github.com/mmaitre314/picklescan) and [modelscan](https://github.com/protectai/modelscan) (ideas only, no code copied) | MIT / Apache-2.0 | AI Threats: approach of static pickle-opcode scanning and dangerous-global lists |
| [httpx](https://www.python-httpx.org/) | BSD-3-Clause | AI Threats: Hugging Face Hub and PyPI/npm registry clients (extra `ai_threats`) |
| [croniter](https://github.com/kiorky/croniter) | MIT | Core: parse collector cron schedules and compute next_run_at |
| [cryptography](https://cryptography.io/) | Apache-2.0 / BSD | Core alerts: Fernet encryption for channel secrets at rest |
| [httpx](https://www.python-httpx.org/) | BSD-3-Clause | Core alerts: outbound webhook / Slack HTTP delivery |
| [httpx](https://www.python-httpx.org/) | BSD-3-Clause | Dark Web: ransomware.live API + optional Tor SOCKS fetches (extra `darkweb`) |
| [Telethon](https://github.com/LonamiWebs/Telethon) | MIT | Dark Web: optional public Telegram channel watch (shares `fraud` extra / `KOOPA_TELEGRAM_*`) |
| [ransomware.live](https://www.ransomware.live/) public API | Terms of service (attribution) | Dark Web: victim listing metadata (names, domains, groups, dates — never dumps) |
| [RansomLook](https://www.ransomlook.io/) public API | Terms of service (attribution) | Dark Web: second victim feed; deduped against ransomware.live |
| [OpenPhish](https://openphish.com/) community feed | Terms of service | Exposure: `exposure.phish-feeds` phishing URL matching |
| [phishdestroy/destroylist](https://github.com/phishdestroy/destroylist) `list.txt` | MIT | Exposure: `exposure.phish-feeds` phishing/scam domain feed |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) active lists | MIT | Exposure: `exposure.phish-feeds` active phishing links and domains |
| [cyberiskvision/dls-monitor](https://github.com/cyberiskvision/dls-monitor) `posts.json` | MIT (repo metadata; README states Unlicense) | Dark Web: `darkweb.ransomware-feed` third leak-site claims feed (fresh rows only) |
| [URLhaus](https://urlhaus.abuse.ch/) (abuse.ch) | Terms of service; free Auth-Key | Exposure: optional phish-feeds source when `KOOPA_URLHAUS_AUTH_KEY` set |
| [HackerTarget](https://hackertarget.com/) hostsearch API | Fair-use / ToS | Attack Surface: passive subdomain discovery |
| [Anubis](https://jldc.me/anubis/) subdomain API | Fair-use | Attack Surface: passive subdomain discovery |
| [Wayback Machine CDX](https://web.archive.org/) API | Internet Archive ToS | Attack Surface: historical hostnames |
| [ransomwatch](https://github.com/joshhighet/ransomwatch) posts feed (optional legacy) | MIT | Dark Web: optional archived posts.json when `ransomwatch_enabled` |
| [subfinder](https://github.com/projectdiscovery/subfinder) | MIT | Attack Surface: optional passive subdomain enumeration (external binary) |
| [httpx](https://github.com/projectdiscovery/httpx) | MIT | Attack Surface: live HTTP/TLS probing (external binary) |
| [nuclei](https://github.com/projectdiscovery/nuclei) | MIT | Attack Surface: template-based misconfiguration/CVE checks (external binary) |
| [Obscura](https://github.com/h4ckf0r0day/obscura) (`h4ckf0r0day/obscura:0.2.9` image) | Apache-2.0 | Triage: `triage.inspect` sandbox browser (separate container, driven over CDP) |
| CyberNexus `email_audit.py` (ideas only, rewritten in KOOPA) | MIT (if applicable) | Attack Surface: SPF/DMARC/DKIM audit shape; no code copied |

Optional receiving stacks under `deploy/` (run as separate Docker projects, not linked into KOOPA):

| Project | License | Used for |
|---|---|---|
| [MISP/misp-docker](https://github.com/MISP/misp-docker) | GPL-3.0 | `deploy/misp/docker-compose.yml`: trimmed compose for a local MISP that receives KOOPA pushes |
| [OpenCTI-Platform/docker](https://github.com/OpenCTI-Platform/docker) | no license file (OpenCTI platform: Apache-2.0) | `deploy/opencti/docker-compose.yml`: trimmed compose for a local OpenCTI pulling KOOPA's TAXII feed |
