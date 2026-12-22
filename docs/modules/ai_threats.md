# AI Threat Intelligence

Watches the organisation's **AI supply chain**: model files and repositories, Python and
JavaScript packages, and the text that AI assistants and agents read.

## What it does
- **Malicious model detection** (`modelscan.py`, stdlib only, nothing is ever loaded):
  walks pickle opcodes (PyTorch `.bin/.pt/.pth/.ckpt`, joblib, `.pkl`, NumPy object
  arrays) and classifies every imported global as *dangerous* (`os.system`, `builtins.exec`,
  `subprocess`, `socket`, …), *unknown* or *known-safe*. Understands PyTorch/TorchScript zip,
  `.npz`, gzip/bz2/xz/zlib-compressed joblib, Keras v3 / HDF5 `Lambda` layers, and Jinja
  template injection in GGUF chat templates. safetensors/ONNX are reported as safe formats.
- **Hugging Face repository scan**: every risky file in a repo (large files read with
  HTTP range requests, so a multi-GB checkpoint costs a few hundred KB), custom
  `trust_remote_code` Python, the model card (prompt injection aimed at agents), and owners
  imitating well-known labs (`meta-11ama`, `mistralai-official`, …).
- **Malicious package detection** (PyPI, npm): typosquatting against popular AI packages
  and the tenant's watchlist (edit distance, homoglyphs, separators, npm scope confusion,
  affixes), publisher metadata (new, no repository), install hooks, and static analysis of
  the sdist/wheel/tarball: decoded `exec`, download-and-run, reverse shells, credential
  and **AI API key** theft, exfiltration to webhooks/paste sites/tunnels, miners,
  obfuscation. Tests, examples, docs and CI folders are skipped; behaviour common in
  legitimate SDKs (reading their own API key, build tools copying the environment) only
  counts in install-time code.
- **Typosquat generator** with optional registry look-ups.
- **Prompt-injection detector** for documents, pages, emails and model cards: instruction
  overrides (also Urdu / Roman Urdu), system-prompt and data exfiltration, Markdown image
  exfiltration, agent tool abuse, jailbreak framing, chat-template tokens, and hidden text
  (Unicode tag "ASCII smuggling", zero-width/bidi characters, HTML comments, CSS-hidden text).

Malicious and suspicious results become findings (`malicious-model`, `malicious-package`,
module `ai_threats`) with the package/model, file hashes and contacted URLs/IPs as graph
entities, so they join campaigns and feed the Detection module.

## API (`/v1/ai_threats`)
| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/scan/model` | analyst | `{repo, revision, files?, submit}` scan a Hugging Face repo |
| POST | `/scan/package` | analyst | `{ecosystem: pypi\|npm, name, version?, deep, submit}` |
| POST | `/scan/file?filename=…&submit=` | analyst | Raw model file as the request body (`submit` defaults to true) |
| POST | `/typosquats` | analyst | `{ecosystem, name, check, limit}` candidate names, optionally registry-checked |
| POST | `/prompt-injection` | viewer | `{text}` → verdict, hits, decoded hidden text; kept in scan history (type `text`, `injection` stored as `malicious`, first 80 chars as target) |
| GET/POST | `/watchlist` | viewer/analyst | Packages and models the tenant depends on |
| DELETE | `/watchlist/{id}` | analyst | Remove an item |
| GET | `/scans`, `/scans/{id}` | viewer | Scan history with full reports |
| GET | `/status`, `/popular` | viewer | Settings summary, built-in popular names |

`submit: true` turns a malicious/suspicious result into a finding even when it matches no
asset (an analyst asked for it).

## Collectors
| Name | Schedule | Does |
|---|---|---|
| `ai_threats.model-watch` | every 6 h | Rescans watched Hugging Face repos; searches the Hub for the tenant's brand names |
| `ai_threats.package-watch` | every 6 h | Rescans the watched packages themselves (a hijacked release), probes typosquats of watched packages (and, with `include_popular`, the built-in list); checks packages named after the tenant's brands |

```bash
koopa run-collector ai_threats.package-watch --tenant demo --config '{"include_popular": false}'
```

Each run stops starting new scans after `run_budget_sec` (default 240 s, under the
scheduler's 300 s run timeout); typosquat and brand scans run in shuffled order so the rest
are covered by later runs. A network error or bad target is logged and skipped. The
dashboard's Watchlist tab has **Scan watchlist now**, and adding an item queues its scan.

## Settings (`KOOPA_AI_*`)
`HF_ENDPOINT`, `HF_TOKEN` (optional, gated repos), `MAX_FILES_PER_REPO` (40),
`MAX_FETCH_MB` (64, per file), `MAX_ARCHIVE_MB` (25, package deep scans), `MAX_UPLOAD_MB`
(512), `NEW_PACKAGE_DAYS` (30), `TYPOSQUAT_CANDIDATES` (150), `INCLUDE_POPULAR` (false),
`BRAND_SEARCH` (true), `CONCURRENCY` (8), `PYPI_ENDPOINT`, `NPM_ENDPOINT`.

## Example
```bash
curl -s -X POST localhost:8000/v1/ai_threats/scan/model -H "X-API-Key: $KEY" \
  -H 'content-type: application/json' -d '{"repo": "mcpotato/42-eicar-street"}'
# → verdict "malicious": danger.dat loads builtins.eval, model_broken_X.pkl loads builtins.exec
```

## Limits
Static heuristics: a determined attacker can hide behaviour (e.g. in skipped test folders
or compiled extensions). Verdicts explain every reason; treat *suspicious* as "review".
