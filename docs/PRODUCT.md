# KOOPA — Product Definition

> **KOOPA: AI-powered unified threat intelligence.**
> Exposure, fraud, detection and AI threats on one platform.

---

## 1. Problem statement

Most of the attacks that hurt organisations today begin **outside their perimeter, where their own security tools cannot see**. Examples:

- fake websites, apps and social accounts impersonating the brand
- employee and customer credentials stolen by infostealers
- forgotten servers and unpatched internet-facing systems
- company or vendor data sold on dark-web markets and Telegram
- fraud campaigns (scam calls, fake helplines, mule accounts) that target customers
- a new class of threats aimed at AI systems themselves

The intelligence needed to see these threats exists, but it does not reach the people who need it in a usable form:

1. **Fragmented.** It is spread across many separate tools and feeds: brand monitoring, leak checkers, scanners, dark-web crawlers, fraud teams. None of them share data.
2. **No context.** Teams get thousands of raw alerts. Nothing tells them which findings belong together, who is behind them, or what matters most.
3. **No action.** Analysts must link findings by hand, work out attribution, write detection rules and chase takedowns themselves. Every one of these steps is slow and manual.
4. **Cyber and fraud are separate.** Security teams and fraud teams look at the same attackers through different tools and never connect the dots.
5. **Expensive and not built for regional markets.** Commercial platforms are priced for large Western enterprises and are English-only. Markets such as Pakistan, where digital-fraud complaints grow every year and the regulator (SBP, *Cyber Shield* 2026) now expects banks to act, are left underserved.

**In one sentence:**
> Organisations cannot see, understand or act on the threats forming outside their perimeter, because the intelligence is fragmented, lacks context and stops at the alert.

---

## 2. Solution

**KOOPA** collects external threat data from every relevant source into one **CTI core** (a single STIX-aligned graph). It correlates findings into campaigns and actors, ranks them by risk, explains them through an **AI analyst**, and acts on them: takedowns, alerts and ready-to-deploy detection rules.

```
SEE        →     UNDERSTAND          →     ACT
collect          correlate · attribute     takedown · alert
from 5 modules   score · AI-explain        detection rules · reports
```

---

## 3. Modules

| # | Module | What it does |
|---|---|---|
| 1 | **Exposure Intelligence** | Brand abuse (phishing, fake apps, impersonation), identity exposure (stealer logs, breaches, session cookies), attack surface (subdomains, CVEs, misconfigurations) and dark web (leaks, ransomware, Telegram). |
| 2 | **Fraud Intelligence** | Scam phone numbers and spoofed helplines, fake apps, mule-account indicators, and Urdu/Roman-Urdu scam campaigns on WhatsApp, Telegram and Facebook. |
| 3 | **AI Analyst** | LLM with retrieval over the graph. Answers questions in plain language, turns threat reports into IOCs, TTPs and STIX, writes briefings and guides investigations. |
| 4 | **Intel → Detection** | Converts intelligence into Sigma, YARA, KQL and SPL rules, and maps the organisation's ATT&CK coverage gaps. |
| 5 | **AI Threat Intelligence** | Tracks threats against AI: malicious models and packages, prompt-injection campaigns, AI-agent attack tooling. |

All modules share one data model, one graph, one risk engine and one response layer.

---

## 4. Users

| User | Needs |
|---|---|
| SOC / CTI analyst (primary) | Fewer, richer alerts; one investigation view; less manual correlation |
| Fraud team | Scam infrastructure and campaigns linked to cyber indicators |
| Detection engineer | Rules generated from fresh intelligence; coverage map |
| CISO | Risk dashboard, trends, regulatory reporting, takedown SLAs |
| MSSP | Multi-tenant operation for many clients |

**Target sectors:** banking, fintech, e-commerce, telecom, then any digital-first enterprise.

---

## 5. Differentiators

1. **One graph across cyber and fraud.** Phishing sites, scam numbers, leaked credentials and dark-web posts connect to the same actor.
2. **Actor clustering.** Phishing-kit fingerprints, shared infrastructure and exfiltration channels show that 50 findings are one campaign.
3. **From detection to action.** Built-in takedown workflow plus auto-generated detection rules, not only alerts.
4. **AI analyst built in.** Ask "who is targeting us this week and how?" and get an answer backed by evidence.
5. **Regional depth.** Urdu/Roman-Urdu scam detection and local brands, banks and wallets out of the box.
6. **Open and self-hostable.** AGPL-3.0, so data stays inside the customer's environment.

---

## 6. Success metrics

| Metric | Target |
|---|---|
| Time from lookalike domain registration to alert | < 1 hour |
| Time from detection to takedown | < 48 hours (median) |
| Alert reduction through correlation (raw findings → cases) | ≥ 10× |
| False-positive rate on brand matches | < 5% |
| Report → STIX extraction accuracy (AI analyst) | ≥ 90% IOC recall |

---

## 7. Delivery plan

The **CTI Core** is built first because every module depends on it. Modules are then built **in parallel**, each shipping a working basic version before it is extended.

| Track | First working version |
|---|---|
| Core | Data model, graph, pipeline, API, auth, tenancy, Docker Compose |
| Exposure | CT-log + typosquat detection with screenshots and visual match |
| Fraud | Scam number / fake helpline and fake app tracking |
| AI Analyst | Q&A over findings; report → IOC/STIX extraction |
| Detection | Sigma rules from IOCs/TTPs; ATT&CK coverage map |
| AI Threats | Malicious model/package monitoring |
| Response | Alerts, cases, takedown workflow |

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the technical design.
