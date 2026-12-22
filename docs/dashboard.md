# Web dashboard

KOOPA ships a browser dashboard at `/app` (the API root `/` redirects there). It is a
static single-page app in `backend/koopa/dashboard/static/` (plain HTML, CSS and an ES
module, no build step and no third-party code) served by the API container itself.

## Sign in
Two ways, see [workspaces.md](workspaces.md):

- **Email and password** (default). One account can belong to several workspaces; the
  switcher under the KOOPA logo changes workspace, and every page then shows that
  workspace's data. A user with a temporary password must choose their own first.
- **API key** ("Use an API key instead"). Each key opens one workspace; more keys can be
  added on the Workspaces page and then show up in the switcher.

Tokens and keys are kept in that browser's `localStorage`; "Sign out" removes them. What
you can do follows your role in the open workspace (viewer, analyst, admin).

## Pages
In the left menu, **Brand & Fraud** holds Brand Protection, News & Mentions and Fraud as tabs, and
**Dark Web & Leaks** holds Dark Web and Identity (`#/brand?sub=fraud`). Old links such as `#/fraud`
redirect there.

| Page | What it shows / does |
|---|---|
| Overview | Open and critical findings, cases, scam numbers, ATT&CK coverage, severity and module charts, notable changes, top risks, top detection gaps |
| Findings | Filter by severity, status, module and text; detail drawer with match explanation, risk factors and entities; change status, attach to a case, generate detection rules, export STIX 2.1 |
| Patterns | Recurring patterns across findings: category counts, lookalike permutation types, social-impersonation sites, fraud scam labels and campaign clusters |
| Cases | List and create cases, see their findings, change status/severity/assignee, rules and STIX per case |
| Takedowns | Abuse reports: status pills, SLA countdown, overdue highlight; drawer with timeline, report, approve/submit/mark; create from a finding drawer |
| Campaign Graph | Campaign clusters and an interactive entity graph (drag nodes, click to expand), entity search |
| Brand Protection | Brand-module summary cards (lookalike domains, phishing URLs, phishing pages, social impersonation, fake apps, news mentions) with Run buttons, latest brand findings, suspicious-URL analysis |
| News & Mentions | Brand mentions in public news (Google News RSS + custom feeds), run news check |
| Brand Setup | One-form brand onboarding: brand, aliases, domains, email domains, social accounts, mobile apps, helplines, people, vendors, keywords; saves assets, queues ready collectors and optionally creates a webhook alert channel + high-severity rule |
| Identity | Masked stealer/cookie/secret exposures, people rollups, Hudson Rock domain check, stealer import, audited reveal |
| Dark Web | Ransomware / vendor leak-site mentions (metadata only), groups, preview search; Tor OFF by default |
| Attack Surface | Host inventory, exposures (KEV/EPSS pills), email-security DNS preview; asset scan authorisation on Assets |
| Fraud | Fraud findings and sources, top scam numbers, recent complaints |
| AI Analyst | Ask questions (needs an LLM key), threat report → IOCs/TTPs/STIX bundle, period briefing |
| Detection | ATT&CK coverage and ranked gaps, Navigator layer download, stored rules (view, download, set status), generate Sigma/YARA/KQL/SPL from IOC lists, declare existing detections |
| AI Threats | Scan Hugging Face repos, PyPI/npm packages and uploaded model files; typosquat candidates; prompt-injection check; AI supply-chain watchlist; scan history |
| Assets | Add and delete the domains, brands, people (VIP), vendors (with domains), numbers and apps KOOPA protects; **authorize / revoke** active surface scans for `domain` and `ip_range` (admin, attestation checkbox) |
| Collectors | Per-tenant schedules: enable/disable, cron override, config JSON, last run status, Run now |
| Alerts | Channels (webhook / Slack / email), rules, delivery history; Send test per channel |
| Workspaces | Every workspace you can open, with open / critical / high findings, collector errors and last finding; platform admins create and delete workspaces; API-key users add more keys |
| Workspace & Team | Name, daily limits and today's usage, members (add by email with a one-time temporary password, change role, remove), API keys (create, shown once with Copy; revoke), change your password |
| Sharing | TAXII URL, TLP default, STIX / MISP / IOC downloads, optional MISP push |
