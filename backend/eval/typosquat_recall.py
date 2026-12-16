"""Measure exposure typosquat permutation recall against a labelled fixture."""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

EVAL_ROOT = Path(__file__).resolve().parent
if str(EVAL_ROOT.parent) not in sys.path:
    sys.path.insert(0, str(EVAL_ROOT.parent))

from eval._common import RESULTS_DIR, write_results  # noqa: E402
from koopa.modules.exposure.collectors import permutation_config  # noqa: E402
from koopa.modules.exposure.permutations import generate  # noqa: E402
from koopa.modules.exposure.settings import get_exposure_settings  # noqa: E402

DATASET = EVAL_ROOT / "datasets" / "typosquat_labelled.json"
OUT = RESULTS_DIR / "typosquat_recall.json"


def _norm(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def _metrics(rows: list[dict[str, str]], generated: dict[str, set[str]]) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    per_seed: dict[str, dict[str, int]] = defaultdict(
        lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "generated": 0}
    )
    details: list[dict[str, Any]] = []

    for row in rows:
        seed = _norm(row["seed_domain"])
        cand = _norm(row["candidate"])
        label = row["label"]
        gens = generated.get(seed, set())
        predicted = cand in gens
        per_seed[seed]["generated"] = len(gens)

        if label == "positive":
            if predicted:
                tp += 1
                outcome = "tp"
            else:
                fn += 1
                outcome = "fn"
        else:
            if predicted:
                fp += 1
                outcome = "fp"
            else:
                tn += 1
                outcome = "tn"

        per_seed[seed][outcome] += 1
        details.append(
            {
                "seed_domain": seed,
                "candidate": cand,
                "label": label,
                "generated": predicted,
                "outcome": outcome,
            }
        )

    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and (precision + recall)
        else None
    )

    in_scope = [d for d in details if d["generated"] or d["label"] == "positive"]
    in_scope_pos = sum(1 for d in in_scope if d["label"] == "positive")
    in_scope_neg = sum(1 for d in in_scope if d["label"] == "negative" and d["generated"])

    return {
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "labelled_rows": len(rows)},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "per_seed": dict(per_seed),
        "output_space": {
            "labelled_in_generator_output": sum(1 for d in details if d["generated"]),
            "labelled_positive_in_output": sum(
                1 for d in details if d["label"] == "positive" and d["generated"]
            ),
            "labelled_negative_in_output": in_scope_neg,
            "positives_labelled": in_scope_pos,
        },
        "details": details,
    }


def main() -> int:
    data = json.loads(DATASET.read_text(encoding="utf-8"))
    rows = data["rows"]
    perm_cfg = permutation_config(get_exposure_settings().model_dump())

    seeds = sorted({_norm(r["seed_domain"]) for r in rows})
    generated = {seed: {_norm(p.domain) for p in generate(seed, perm_cfg)} for seed in seeds}

    limitations = [
        "Labels are fictional demo brands only; not a production ground truth.",
        "Subdomain splits labelled negative are subjective weak-lookalike judgements.",
        "Uses ExposureSettings via permutation_config (same as exposure.typosquat collector).",
        "Does not measure DNS registration or page content — permutation generation only.",
        "max_candidates and fuzzer ordering cap output; positives beyond the cap count as FN.",
    ]

    payload = {
        "eval": "typosquat_recall",
        "dataset": str(DATASET.relative_to(EVAL_ROOT.parent)),
        "permutation_config": {
            "max_candidates": perm_cfg.max_candidates,
            "fuzzers": list(perm_cfg.fuzzers),
            "tld_count": len(perm_cfg.tlds),
            "dictionary_count": len(perm_cfg.dictionary),
        },
        **_metrics(rows, generated),
        "limitations": limitations,
    }
    write_results(OUT, payload)
    print(f"Wrote {OUT}")
    print(
        f"precision={payload['precision']!s} recall={payload['recall']!s} "
        f"f1={payload['f1']!s} tp={payload['counts']['tp']} fn={payload['counts']['fn']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
