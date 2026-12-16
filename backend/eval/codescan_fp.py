"""Offline false-positive rate for ai_threats codescan and package-name heuristics."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

EVAL_ROOT = Path(__file__).resolve().parent
if str(EVAL_ROOT.parent) not in sys.path:
    sys.path.insert(0, str(EVAL_ROOT.parent))

from eval._common import RESULTS_DIR, write_results  # noqa: E402
from koopa.modules.ai_threats import codescan, names  # noqa: E402

DATASET = EVAL_ROOT / "datasets" / "codescan_packages.json"
OUT = RESULTS_DIR / "codescan_fp.json"


def main() -> int:
    cfg = json.loads(DATASET.read_text(encoding="utf-8"))
    suspicious_thr = int(cfg.get("suspicious_score_threshold", 30))
    malicious_thr = int(cfg.get("malicious_score_threshold", 75))
    benign_rows: list[dict[str, Any]] = []
    control_rows: list[dict[str, Any]] = []
    name_rows: list[dict[str, Any]] = []

    for pkg in cfg["packages"]:
        expect = pkg["expect"]
        eco = pkg["ecosystem"]
        scanned = codescan.scan_files(pkg["files"])
        flagged_suspicious = scanned.score >= suspicious_thr
        flagged_malicious = scanned.score >= malicious_thr
        squat = names.squat_targets(eco, pkg["name"], names.POPULAR.get(eco, []))

        row = {
            "name": pkg["name"],
            "ecosystem": eco,
            "expect": expect,
            "codescan_score": scanned.score,
            "codescan_rules": sorted(scanned.rules),
            "flagged_suspicious": flagged_suspicious,
            "flagged_malicious": flagged_malicious,
            "typosquat_matches": [s.target for s in squat],
        }

        if expect == "clean":
            benign_rows.append(row)
        else:
            control_rows.append(row)

        if expect == "suspicious_name":
            name_rows.append(row)

    benign_fp_suspicious = sum(1 for r in benign_rows if r["flagged_suspicious"])
    benign_fp_malicious = sum(1 for r in benign_rows if r["flagged_malicious"])
    benign_n = len(benign_rows)
    fp_rate_suspicious = benign_fp_suspicious / benign_n if benign_n else None
    fp_rate_malicious = benign_fp_malicious / benign_n if benign_n else None

    controls_hit = sum(
        1
        for r in control_rows
        if r["flagged_suspicious"] or r["typosquat_matches"]
    )

    limitations = [
        "Source snippets are synthetic stand-ins, not full package tarballs from PyPI/npm.",
        "No registry metadata, install-hook archive walk, or analysis.scan_package risk fusion.",
        "Typosquat name checks use names.POPULAR only (not tenant watchlists).",
        "suspicious_name rows are evaluated via names.squat_targets, not codescan score alone.",
        "Thresholds match analysis.py (score >= 30 suspicious) and high-score malicious setups.",
    ]

    payload = {
        "eval": "codescan_fp",
        "dataset": str(DATASET.relative_to(EVAL_ROOT.parent)),
        "thresholds": {
            "suspicious_score": suspicious_thr,
            "malicious_score": malicious_thr,
        },
        "benign_packages": benign_rows,
        "false_positive_rate": {
            "at_suspicious_threshold": fp_rate_suspicious,
            "at_malicious_threshold": fp_rate_malicious,
            "benign_count": benign_n,
            "false_positives_suspicious": benign_fp_suspicious,
            "false_positives_malicious": benign_fp_malicious,
        },
        "controls": control_rows,
        "controls_flagged": controls_hit,
        "controls_total": len(control_rows),
        "limitations": limitations,
    }
    write_results(OUT, payload)
    print(f"Wrote {OUT}")
    print(
        f"benign_fp_rate(suspicious>={suspicious_thr})="
        f"{fp_rate_suspicious} ({benign_fp_suspicious}/{benign_n})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())