# KOOPA dashboard redesign: inspirations and audit

Working notes for the full redesign of `/app` (`backend/koopa/dashboard/static/`).
Note: every reference URL below loaded when checked on 2026-12-18. The "what to steal" ideas come from each page's text and docs, not from looking at screenshots.

## What is wrong now (audit of the current UI)

| Problem | Where | Effect |
|---|---|---|
| 27 inputs use a placeholder as their only label | `app.js` (e.g. 298, 482, 572, 744, 984, 1240, 1510, 1681) | The label disappears as soon as you type, and screen readers miss it |
| Generic "admin template" look: navy sidebar, white cards, thin grey borders, one teal accent, gradient logo tile | `app.css` | Could be any SaaS dashboard; nothing says threat intelligence |
| KPI-tile wall on Overview (5 equal stat cards, donut, bar list) | Overview | Numbers without "changed since" and no click-through to a filtered list |
| Rainbow severity pills plus a bar plus a number for the same fact | Findings, Overview | Three signals for one value, colour-only meaning |
| Uppercase tracked table heads and card labels | `app.css` | Hard to scan; reads as a template |
| Campaign Graph is a small canvas inside a card next to a long card list | Graph | The graph, which is the product's best idea, gets the least space |
| System font only, 14px body | `app.css` | Small and dense without being precise; IDs and domains are not in a mono face everywhere |
| Em dashes and template punctuation in copy | `app.js` (5 + 4 hits) | Minor |

What works and stays: the 17 pages and their routes, the drawer pattern for detail, the risk score next to each finding, the masking of identity data, and the left sidebar (17 destinations justify one).

## References

| Name | URL | What to steal | KOOPA page |
|---|---|---|---|
| MITRE ATT&CK Navigator | https://github.com/mitre-attack/attack-navigator | Each matrix cell holds a score, a colour and a comment; a cell with a comment is underlined and shows it on hover | Detection |
| OpenCTI (Filigran) | https://filigran.io/platforms/opencti/ | STIX entity pivots (actor → malware → TTP → indicator), graph and timeline views of the same data | Campaign Graph, Sharing |
| VirusTotal Graph | https://docs.virustotal.com/docs/graph-overview | Hover a node for a threat card, click for its expansions, select several nodes and find what they share | Campaign Graph |
| GreyNoise Visualizer | https://docs.greynoise.io/docs/using-the-greynoise-visualizer | Entity page in four fixed blocks (metadata, tags, timeline, summary); the verdict and the tags are shown separately | Attack Surface, Findings drawer |
| urlscan.io | https://urlscan.io/about/ | Results split into pivotable chunks (ASN, geo, tech stack), plus search by visual similarity | Exposure |
| Shodan | https://www.shodan.io/ | Monitor alerts when a new service appears on your own ranges | Attack Surface, Alerts |
| Censys | https://censys.com/ | Supplier-risk view: third parties' exposure beside your own | Attack Surface, Assets |
| Netlas | https://netlas.io/ | Saved queries and historical data next to current data | Attack Surface |
| Wiz | https://www.wiz.io/ | Combined risk: an asset ranks higher when exposure, identity and data access stack up | Findings risk factors |
| Recorded Future | https://www.recordedfuture.com/ | A detection funnel (detected → triaged → actioned) instead of separate counters | Overview, Takedowns |
| Google SecOps | https://cloud.google.com/security/products/security-operations | A case timeline that logs analyst actions automatically, with a summary on top | Cases |
| Datadog Cloud SIEM | https://docs.datadoghq.com/security/cloud_siem/ | Every chart segment opens the explorer with that filter applied | Overview → Findings |
| ransomware.live | https://www.ransomware.live/ | "Posted by group" and "collected" times kept apart, plus group link, sector and country | Dark Web |
| Stripe Radar | https://docs.stripe.com/radar/reviews/risk-insights | Top risk factors with "show all", and related records sharing an IP, card or customer | Findings drawer, Fraud |
| Stripe Dashboard | https://docs.stripe.com/dashboard/basics | Pinned and recent pages in the sidebar; `?` lists keyboard shortcuts | Sidebar |
| Linear triage | https://linear.app/docs/triage | One-key triage: accept, decline, duplicate, snooze | Findings, Alerts |
| Sentry issue details | https://docs.sentry.io/product/issues/issue-details/ | Lifetime counts in the header; the filter changes the chart and the tag summary together; first/last seen and activity on the right | Findings detail, Cases |
| Attio | https://attio.com/ | Attribute list on top, tabs with counts, days-in-stage on each card | Assets, Takedowns |
| Plain | https://www.plain.com/ | Related records beside the thread; duplicates grouped into one incident | Cases |
| Axiom | https://axiom.co/ | Query sidebar with datasets, typed fields and history | AI Analyst, Collectors |
| Raycast | https://www.raycast.com/ | One command bar with a primary action per result | Global ⌘K, AI Analyst |
| Vercel Geist colours | https://vercel.com/geist/colors | 10-step colour scales with fixed roles: fills, borders, solids, text | Design tokens |
| detection.fyi | https://detection.fyi/ | Browsable Sigma rule catalogue | Detection |
| FIRST EPSS | https://www.first.org/epss/ | EPSS shown as a 30-day probability with its percentile, not a severity word | Attack Surface |
| Mobbin | https://mobbin.com/ | Real shipped screens; search filter bars, side panels and empty states | Gallery |
| Nicelydone / SaaS Interface | https://nicelydone.club/ · https://saasinterface.com/ | Galleries of side panels, filters and bulk actions | Gallery |

## Directions

Hallmark dealt three themes (pictures in the skill's `references/themes/`), and the research suggested three more.

| # | Direction | Mood | Fit |
|---|---|---|---|
| 1 | **Console** (Hallmark) | Graphite ground in three steps, hairline panels, Host Grotesk for reading, Atkinson Hyperlegible Mono for every measured value (IDs, domains, scores, times). Amber means a person or action, cool blue means something a machine measured | Best fit: an analyst instrument, not a template |
| 2 | **Rim** (Hallmark) | Warm black, off-white ink, Switzer + Geist Mono, square hairline surfaces, orange signal | Good; more monitoring-room, less warm |
| 3 | **Dusk** (Hallmark) | Landscape photo, smoked glass | Poor fit for an app screen |
| 4 | **Ledger** (research) | Light paper, IBM Plex Sans + Mono, a 3px severity rule per row, no cards | Strong light option, printed-report feel |
| 5 | **Night Desk** (research) | Near-black, one amber accent, Geist + Geist Mono, ⌘K and single-key triage | Very close to Console |
| 6 | **Field Report** (research) | Editorial serif headings, Overview as a dated "since yesterday" briefing | Good idea for Overview, whatever the theme |

## Avoid

1. A wall of KPI tiles with no "since when" and no click-through.
2. Hacker clichés: neon on black, glowing globes, terminal green.
3. Colour as the only severity signal.
4. Detail in a modal that hides the list. Use a side drawer instead.
5. Inconsistent masking, truncated IOCs without mono or a copy button, one timestamp where "observed" and "collected" both matter.
