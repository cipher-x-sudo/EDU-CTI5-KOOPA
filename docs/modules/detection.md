# Intel → Detection

Turns KOOPA intelligence into detection content and shows which attacker techniques the
tenant can and cannot see.

## What it does
- **Rule generation** from findings, cases or raw IOC lists, in four formats:
  **Sigma** (YAML), **YARA**, **KQL** (Microsoft Sentinel / Defender) and **SPL** (Splunk).
- **Safe IOCs only**: the tenant's own domains, big platforms (google.com, t.me, …) and
  private or documentation IP ranges are excluded and reported, never turned into rules.
- **Deterministic rule ids** (UUIDv5 of format, scope, kind, chunk): regenerating the rules
  of the same finding, case or named list updates them (`version` + 1) instead of duplicating.
- **Validation**: Sigma rules are parsed (PyYAML) and YARA rules compiled (yara-python, if
  installed) before they are stored.
- **ATT&CK coverage map**: techniques observed in the tenant's intelligence (finding tags,
  graph `attack-pattern` entities, categories) versus detections the tenant declares or
  promotes; gaps are ranked by evidence and risk. Exported as an ATT&CK Navigator layer.

## API (`/v1/detection`)
| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/rules/generate` | analyst | Generate (and by default store) rules from `finding_ids`, `case_ids`, `iocs`, `techniques` |
| GET | `/rules` | viewer | List stored rules (filters: `format`, `status`, `level`, `technique`, `finding_id`) |
| GET | `/rules/{id}` | viewer | One rule with content |
| GET | `/rules/{id}/raw` | viewer | Rule text as a downloadable file |
| PATCH | `/rules/{id}` | analyst | Change status: `experimental`, `test`, `stable`, `deprecated`, `disabled` |
| GET | `/coverage` | viewer | Coverage report: summary, ranked gaps, matrix by tactic |
| GET | `/coverage/navigator` | viewer | ATT&CK Navigator layer (JSON) |
| POST | `/coverage` | analyst | Declare existing detections `{technique_id, source, rule_name}` |
| GET | `/formats` | viewer | Supported formats, levels and statuses |

Rules in `test` or `stable` status count as coverage.

## Example
```bash
curl -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  localhost:8000/v1/detection/rules/generate -d '{"finding_ids": ["<finding id>"]}'
curl -H "X-API-Key: $KEY" localhost:8000/v1/detection/coverage/navigator > layer.json
```

## Settings (`KOOPA_DETECTION_*`)
`CHUNK_SIZE` (IOCs per rule, 100), `MAX_INDICATORS` (20 000), `DEFAULT_FORMATS`,
`ALLOWLIST_DOMAINS`, `DROP_PRIVATE_IPS`, `REFERENCE_URL`, `ATTACK_BUNDLE` (path or URL of a
full `enterprise-attack.json`; empty = bundled subset), `INFER_TECHNIQUES`.

Install: `pip install 'koopa[detection]'`.
