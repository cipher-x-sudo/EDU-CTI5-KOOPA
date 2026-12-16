# KOOPA offline evaluation harness

Quantitative checks against **real** `koopa.*` detection logic (permutations, `modelscan`, `codescan`, `names`). No network calls; fixtures live under `datasets/`.

Run everything from `backend/` with the project venv:

```powershell
cd backend
.\.venv\Scripts\python eval\typosquat_recall.py
.\.venv\Scripts\python eval\pickle_detect.py
.\.venv\Scripts\python eval\codescan_fp.py
.\.venv\Scripts\python eval\suite_stats.py
```

Results are written to `eval/results/*.json` (regenerated on each run; includes UTC timestamp and full command line).

## A) `typosquat_recall.py`

**What it measures:** For each fictional seed domain in `datasets/typosquat_labelled.json`, calls `koopa.modules.exposure.permutations.generate` with `permutation_config(get_exposure_settings().model_dump())` — the same configuration path as the `exposure.typosquat` collector.

**Classifier view:** Generated domain ⇒ predicted positive; not generated ⇒ predicted negative.

| Metric | Meaning |
|--------|---------|
| **Recall** | Share of **positive** labels that appear in the generator output (`TP / (TP+FN)`). |
| **Precision** | Share of **generated** labelled candidates that are positive (`TP / (TP+FP)`). |
| **F1** | Harmonic mean of precision and recall. |
| **TN / FP / FN / TP** | Standard counts over all labelled rows. |

**Limitations:** Demo brands only; subdomain “weak lookalike” negatives are subjective; `max_candidates` caps can cause FN; DNS/CT/page signals are out of scope.

## B) `pickle_detect.py`

**What it measures:** Builds byte samples described in `datasets/pickle_samples/manifest.json` (patterns aligned with `tests/modules/ai_threat_fakes.py` and `test_ai_threats_scan.py`) and scans them with `koopa.modules.ai_threats.modelscan.scan_bytes`.

| Metric | Meaning |
|--------|---------|
| **TP / TN / FP / FN** | Harmful (`malicious` or `suspicious` label) vs `clean`; predicted harmful = `verdict in {malicious, suspicious}`. |
| **Accuracy** | `(TP+TN) / samples`. |

**Limitations:** Nine handcrafted artefacts; not a production malware corpus; does not exercise full `analysis.scan_model_repo` download paths.

## C) `codescan_fp.py`

**What it measures:** Offline `codescan.scan_files` on synthetic snippets in `datasets/codescan_packages.json`, plus `names.squat_targets` for typosquat-name rows. Packages marked `expect: clean` stand in for popular PyPI/npm layouts.

| Metric | Meaning |
|--------|---------|
| **false_positive_rate.at_suspicious_threshold** | Fraction of benign packages with `codescan.score >= 30` (same line used in `analysis.py`). |
| **false_positive_rate.at_malicious_threshold** | Fraction of benign packages with `score >= 75`. |
| **controls_flagged** | Malicious / typosquat fixtures that scored suspicious or matched a popular target name. |

**Limitations:** No PyPI/npm download, no `analysis.scan_package` risk aggregation, no tenant watchlist; snippets are truncated.

## D) `suite_stats.py`

**What it measures:** Runs `python -m pytest --collect-only -q` from `backend/` and records the collected test count.

**Limitations:** Does **not** run the full suite by default. The Phase-2 report cited **`pytest -q` → 417 passed, 1 skipped**; reproduce with:

```powershell
$env:KOOPA_DATABASE_URL = "postgresql+asyncpg://koopa_app:koopa_app@localhost:5433/koopa_test"
# set KOOPA admin DB URL on 5433 similarly; Redis 6379/15
.\.venv\Scripts\python -m pytest -q
```

## Ruff

```powershell
.\.venv\Scripts\ruff check eval
```