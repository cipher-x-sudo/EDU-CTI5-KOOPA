# AI Analyst module

Package: `backend/koopa/modules/analyst/` · Install: `uv pip install -e ".[analyst]"`
(anthropic, stix2, httpx, trafilatura; imported lazily, so the core runs without them).
Optional multi-provider models: `uv pip install -e ".[analyst,litellm]"`.

The AI Analyst turns threat reports into IOCs, TTPs and STIX, exports KOOPA findings as STIX,
answers questions about the organisation's data with citations, and writes briefings. Every
LLM feature is optional: extraction, STIX and the briefing digest work without a model.

```
report text / URL ──► IOC + TTP extraction ──► (LLM: summary, actors, malware, ATT&CK) ──► STIX 2.1 bundle
                                           └─► submit=true: RawEvents (module=core) ──► pipeline ──► graph
question ──► LLM ⇄ read-only tools (tenant session, RLS) ──► answer + verified citations
findings / case ──► STIX 2.1 bundle (x-koopa-finding, grouping, entities, relationships)
last N days ──► deterministic digest ──► (LLM: executive summary from the digest only)
```

## Components

| File | What it does |
|---|---|
| `extract.py` | IOC/TTP extraction (pure, no LLM): refanging, patterns, checksums, noise filters, core `normalize()`. |
| `stix.py` | STIX 2.1 bundles with the OASIS `stix2` library; KOOPA extension definitions. |
| `llm.py` | `LLMProvider` interface, `AnthropicProvider` (Claude Messages API), `LiteLLMProvider` (OpenAI/Gemini/Groq/Ollama via the optional `litellm` extra), scripted `FakeProvider`. |
| `tools.py` | The read-only tools of the Ask loop and the evidence registry used to verify citations. |
| `queries.py` | Tenant-scoped read queries shared by the tools and the briefing. |
| `agent.py` | The Ask loop (bounded iterations and tokens, citation checking). |
| `reports.py` | LLM enrichment (structured output) and `RawEvent`s for pipeline submission. |
| `briefing.py` | Deterministic digest and LLM narrative. |
| `fetch.py` | Optional report fetching by URL (`ReportFetcher`, SSRF guard, HTML to text via trafilatura with the built-in parser as fallback). |
| `api.py` | REST endpoints under `/v1/analyst`. |
| `settings.py` | Module settings (`KOOPA_ANALYST_*`, `KOOPA_ANTHROPIC_API_KEY`). |

## API

| Endpoint | Role | What it does |
|---|---|---|
| `GET /v1/analyst/status` | viewer | Whether an LLM is configured (provider, model), limits. Never returns the key. |
| `POST /v1/analyst/reports` | analyst | Report → IOCs, TTPs, CVEs, optional enrichment, STIX bundle; `submit=true` sends IOCs into the pipeline. |
| `GET /v1/analyst/stix?finding_id=…&finding_id=…` / `?case_id=…` | viewer | STIX 2.1 export (`application/stix+json;version=2.1`). |
| `POST /v1/analyst/ask` | viewer | `{"question": "..."}` → answer, `citations`, `unverified_citations`, tool calls, usage. 503 without an LLM. |
| `POST /v1/analyst/briefing` | viewer | `{"days": 7, "narrative": true}` → `digest` (+ `narrative` with an LLM). |

### Report ingestion
`POST /v1/analyst/reports` takes `text` (or `source_url` with `fetch=true` when fetching is
enabled), `title`, `source_url`, `enrich` (default true), `submit` (default false) and
`mode` (`async` queues events on the bus, `sync` processes them in the request). Reports
longer than `report_max_chars` are rejected with 413, never truncated silently.

**Extraction** finds URLs, domains, IPv4/IPv6, e-mail addresses, MD5/SHA-1/SHA-256/SHA-512,
file names, CVE IDs, ATT&CK technique IDs (`T1566`, `T1566.001`), Bitcoin addresses
(base58check and bech32/bech32m checksums verified) and Ethereum addresses. It refangs
`hxxp`/`hxxps`/`fxp`, `[.]`, `(.)`, `{.}`, `[dot]`, `(dot)`, `\.`, `[@]`, `(at)`, `[:]`,
`[://]`, `[/]` and zero-width characters, and records per IOC whether it was written
defanged (position-exact). Noise filters:

- an allowlist of common domains (Microsoft, Google, Apple, AWS, Cloudflare, GitHub, MITRE,
  CISA, NIST, VirusTotal, example domains, ...), matched on the registered domain; extend it
  with `KOOPA_ANALYST_ALLOWLIST_DOMAINS` or replace it (`USE_DEFAULT_ALLOWLIST=false`). URLs
  with a path on allowlisted sites (for example a file on `drive.google.com`) are kept;
- private, loopback, link-local, documentation and other non-global IPs (unless
  `INCLUDE_PRIVATE_IPS=true`), and IPs preceded by `v`, `version`, `build`, ... or part of a
  longer dotted number (OIDs, four-part versions);
- file names whose extension is also a TLD (`invoice.zip`, `readme.md`, `run.sh`) stay file
  names unless they were written defanged or have a subdomain; `ASP.NET`, `System.IO` and
  other code identifiers with an upper-case TLD are not domains;
- degenerate hashes (`000…0`, `fff…f`); the 40 hex digits of an ETH address are not a SHA-1.

Values with a KOOPA entity type go through the core `normalize()`, so keys match the graph.

**Enrichment** (LLM configured, `enrich=true`): one Messages API call with structured output
(`output_config.format`, JSON schema) returns a summary, threat actors (with aliases), malware
families and an ATT&CK mapping with a justification per technique. The output is sanitised
(technique IDs must match `T1nnn(.nnn)`, names trimmed, duplicates removed).

**STIX bundle** (always): per IOC an `indicator` with a STIX pattern (`[domain-name:value =
'...']`, `[file:hashes.'SHA-256' = '...']`, ...) `based-on` its cyber-observable, one
`observed-data` over all observables, `attack-pattern`s (MITRE external references, origin
`text` or `llm`, justification), `vulnerability`s (CVE references), `threat-actor`s and
`malware` from the enrichment with `uses` / `exploits` / `targets` / `indicates` relationships,
and a `report` that references everything. Deterministic UUIDv5 IDs make replays idempotent.

**Submission** (`submit=true`): one `RawEvent` per IOC with `module=core`,
`category="threat-report-ioc"`, `require_match=false`, confidence 0.7. Each event carries its
IOC, the next IOC of the report (`x-koopa-co-occurs-with`, weight 0.6, so all IOCs of a
report form one cluster) and up to 30 context entities (threat actors and malware with
`indicates`, attack patterns and vulnerabilities with `related-to`). Evidence records the
report title, source URL and STIX report ID. File names and crypto wallets are not submitted
(no core entity type yet, see *Limitations*); `max_submit_iocs` bounds the batch.

### STIX export and KOOPA extensions
Findings are exported as `x-koopa-finding` objects (new SDO) with module, category,
severity, risk score, status, confidence, first/last seen, risk factors and `object_refs` to
their entities; a case becomes a `grouping` (`context: suspicious-activity`) of its findings
and entities. Entities map to STIX objects: `domain-name`, `url`, `ipv4-addr`, `ipv6-addr`,
`email-addr`, `file` (hashes), `x509-certificate`, `autonomous-system`, `user-account`,
`threat-actor`, `campaign`, `malware`, `tool`, `identity`, `attack-pattern`, `vulnerability`,
`indicator`. Relationships keep their KOOPA type (for example `x-koopa-hosted-on`), confidence
and time span. Entities that cannot be represented are skipped and counted in the
`X-KOOPA-Skipped-Entities` response header.

<a id="stix-extensions"></a>
KOOPA-specific data uses STIX 2.1 **extension definitions** (spec section 7.3), all created by
the `KOOPA` identity and included in every bundle that uses them:

| Extension | Type | Content |
|---|---|---|
| KOOPA properties | `property-extension` | `entity_id`, `sightings`, `first_seen`, `last_seen`, `sources`, `weight`, `occurrences`, `origin`, `justification`, `defanged` on standard objects |
| `x-koopa-finding` | `new-sdo` | a KOOPA finding (above) |
| `x-koopa-phone-number`, `x-koopa-mobile-app`, `x-koopa-social-profile`, `x-koopa-ai-model`, `x-koopa-package`, `x-koopa-cryptocurrency-wallet` | `new-sco` | `value` (+ `platform` / `hub` / `ecosystem` / `currency`); IDs are UUIDv5 of `value` |

Consumers that use the `stix2` library parse the bundles with `allow_custom=True` (the
library treats references to extension-defined types as custom content).

### Ask
`POST /v1/analyst/ask` runs a tool-use loop. Tools (all read-only, through the caller's
tenant session, so PostgreSQL row-level security applies):

| Tool | Returns |
|---|---|
| `search_findings` | findings by text, module, severity, status (`open` = not resolved), minimum risk, last N days |
| `get_finding` | one finding with evidence, risk factors, match, entities and the links between them |
| `search_entities` | graph entities by value and type, with the finding IDs that involve them |
| `expand_entity` | the graph neighbourhood (1–2 hops) with finding IDs per node |
| `list_clusters` | clusters of strongly linked entities (candidate campaigns) |
| `list_cases` | cases with status, severity and finding count |

The model cites inline as `[finding:<id>]`, `[entity:<id>]`, `[case:<id>]`. Every ID a tool
returns is recorded; citations of IDs that no tool returned in this request (invented, or
belonging to another tenant) are moved to `unverified_citations`. The loop is bounded by
`max_tool_iterations` and `max_total_tokens`; the last allowed turn is sent with tools
disabled and an instruction to answer from what was found. Tool inputs are validated and
clamped server-side; tool results are capped at `tool_result_max_chars`. The system prompt
tells the model to answer only from tool results and to treat them as untrusted data (page
titles, certificates and reports can contain prompt-injection text).

### Briefing
The digest is computed from the database only (same data and time → same digest): totals
(active, new, recurring, resolved, open findings; new clusters; cases opened), counts by
module and by severity, the ten highest open risks, new clusters (clusters with at least one
entity first seen in the period, with their finding IDs), notable changes (new critical and
high findings; older findings still active) and cases opened. With an LLM, the narrative is
written from the digest JSON alone and its finding citations are checked against the digest.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `KOOPA_ANTHROPIC_API_KEY` (or `ANTHROPIC_API_KEY`) | — | Enables the LLM features for provider `anthropic`. |
| `KOOPA_ANALYST_PROVIDER` | `anthropic` | `anthropic`, `openai` (OpenAI-compatible endpoint), `litellm`, or `none` (disables every LLM call). |
| `KOOPA_ANALYST_MODEL` | `claude-opus-5-5` | Model ID; for `openai` the endpoint's model id (e.g. `gemini-4-neon-low`); for litellm e.g. `openai/gpt-4o-mini`, `gemini/gemini-2.5-flash`, `ollama/llama3.1`. |
| `KOOPA_OPENAI_BASE_URL` | `https://api.openai.com/v1` | Base URL for provider `openai` (e.g. a Gemini proxy `https://host/v1`). |
| `KOOPA_OPENAI_API_KEY` (or `OPENAI_API_KEY`) | — | Enables provider `openai`; sent as `Authorization: Bearer`. |
| `KOOPA_ANALYST_LITELLM_API_KEY` (or `KOOPA_LITELLM_API_KEY`) | — | Enables provider `litellm`; not needed for `ollama/` or when `litellm_base_url` is set. |
| `KOOPA_ANALYST_LITELLM_BASE_URL` | — | Optional OpenAI-compatible base URL (e.g. `http://ollama:11434`). |
| `KOOPA_ANALYST_EFFORT` | `medium` | `low` … `max` (`output_config.effort`). |
| `KOOPA_ANALYST_FALLBACKS` | `default` | Server-side refusal fallback; empty string disables it. |
| `KOOPA_ANALYST_ANTHROPIC_BASE_URL` | — | Alternative endpoint (gateway). |
| `KOOPA_ANALYST_MAX_TOKENS` | `16000` | Per model response. |
| `KOOPA_ANALYST_TIMEOUT` / `_MAX_RETRIES` | `120` s / `2` | Per request. |
| `KOOPA_ANALYST_MAX_TOOL_ITERATIONS` | `8` | Model turns per question. |
| `KOOPA_ANALYST_MAX_TOTAL_TOKENS` | `250000` | Input + output tokens per question (all turns). |
| `KOOPA_ANALYST_TOOL_RESULT_MAX_CHARS` | `20000` | Cap per tool result. |
| `KOOPA_ANALYST_QUESTION_MAX_CHARS` | `4000` | |
| `KOOPA_ANALYST_REPORT_MAX_CHARS` | `200000` | Larger reports get 413. |
| `KOOPA_ANALYST_MAX_SUBMIT_IOCS` | `200` | IOCs sent to the pipeline per report. |
| `KOOPA_ANALYST_ALLOWLIST_DOMAINS` | `[]` | JSON list added to the built-in allowlist. |
| `KOOPA_ANALYST_USE_DEFAULT_ALLOWLIST` | `true` | |
| `KOOPA_ANALYST_INCLUDE_PRIVATE_IPS` | `false` | |
| `KOOPA_ANALYST_FETCH_ENABLED` | `false` | Allow `fetch=true` for report URLs. |
| `KOOPA_ANALYST_FETCH_TIMEOUT` / `_MAX_BYTES` / `_ALLOW_PRIVATE` | `15` s / 5 MB / `false` | Fetcher limits and SSRF guard. |

The Anthropic provider uses the Messages API with adaptive thinking, the configured effort,
strict tool definitions, prompt caching (cache breakpoints on the tool definitions and the
system prompt, which stay byte-identical across the turns of a question), and the
server-side refusal fallback. A refusal (`stop_reason: refusal`) returns 422; provider
errors return 502, or 503 when retryable (rate limit, overload, network).

With `KOOPA_ANALYST_PROVIDER=openai`, requests go directly (httpx, no extra package) to
`{KOOPA_OPENAI_BASE_URL}/chat/completions` with a Bearer key, translated to OpenAI chat
messages/tools/JSON-schema output. Works with Gemini proxies, vLLM, Groq, Ollama `/v1`, etc.

With `KOOPA_ANALYST_PROVIDER=litellm`, requests are translated to OpenAI-style chat
completions (system/user/assistant/tool messages, function tools, JSON-schema structured
output) and sent through `litellm.acompletion`. The `litellm` package is an optional extra
(`.[litellm]`); without it the provider returns 503 `LLMUnavailable`.

## Privacy: what is sent to the LLM provider

Nothing is sent unless a key is configured and an LLM feature is used.

- **Ask:** the question, the system prompt, the tool definitions and every tool result of
  that question: finding titles, descriptions, evidence, risk factors and asset matches;
  entity values (domains, URLs, IPs, e-mail addresses, hashes, phone numbers) and case titles,
  only of the caller's tenant. Evidence can contain personal data (for example leaked
  e-mail addresses); KOOPA stores leaked passwords masked or hashed, never in plaintext.
- **Reports:** the report text and title.
- **Briefing narrative:** the digest JSON (counts, top findings' titles and IDs, cluster
  entity values, case titles).

Under Anthropic's commercial terms, API inputs and outputs are not used for model training by default; retention
follows the organisation's Anthropic agreement (zero data retention is available by
agreement). Customers who do not allow data to leave can set `KOOPA_ANALYST_PROVIDER=none`
(extraction, STIX and the digest keep working) or use a local model.

### Using a local model
Implement `LLMProvider` (`name`, `model`, `async complete(request) -> LLMResponse`): translate
`LLMRequest` (system prompt, Anthropic-shaped messages, `ToolSpec` list, `allow_tools`,
`output_schema`) to the local server's API (for example Ollama or vLLM through an
OpenAI-compatible endpoint), and map the reply back to `LLMResponse` (text, tool calls with
IDs, stop reason, usage, `raw_content` to append as the assistant turn). Return it from
`build_provider()` for a new `KOOPA_ANALYST_PROVIDER` value. The Ask loop, citation checking,
briefing and enrichment do not change. Tool use and JSON-schema output quality vary widely
between local models; test with the scripted `FakeProvider` cases first.

## Tests

`backend/tests/modules/test_analyst_*.py`, all offline: the extraction corpus (defanged,
noisy and report-like text), STIX bundles parsed back with `stix2`, the Anthropic provider
against a mocked HTTP transport (request shape, caching breakpoints, round trip of thinking
and tool-use blocks, refusal and error mapping), the Ask loop with `FakeProvider` (tool
calls, tenant isolation, citation checking, iteration and token bounds), the digest and
narrative, report submission creating graph entities and clusters, STIX export and the
role rules.

## Limitations

- File names and crypto wallets are extracted and exported to STIX but not submitted to the
  graph: the core has no `EntityType` for them (a file entity is keyed by its hash).
- ATT&CK names come from a small built-in table of common techniques; others show the ID
  unless the LLM names them. Sub-technique validity is not checked against the catalogue.
- Report fetching handles HTML and text, not PDF; the SSRF guard checks DNS before each
  request but does not pin the resolved address (DNS rebinding).
- Ask has no conversation memory (one question per call) and no streaming yet.
- Extraction is pattern-based: IOCs split across lines or inside images are missed.
