"""Collect pytest collection stats for the backend test suite (offline)."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

EVAL_ROOT = Path(__file__).resolve().parent
BACKEND_ROOT = EVAL_ROOT.parent
OUT = EVAL_ROOT / "results" / "suite_stats.json"

if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from eval._common import write_results  # noqa: E402

COLLECT_RE = re.compile(r"(\d+)\s+tests? collected(?:\s+in\s+[\d.]+s)?")


def main() -> int:
    python = sys.executable
    cmd = [python, "-m", "pytest", "--collect-only", "-q"]
    proc = subprocess.run(
        cmd,
        cwd=BACKEND_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    combined = (proc.stdout or "") + (proc.stderr or "")
    collected = None
    for line in combined.splitlines():
        m = COLLECT_RE.search(line.strip())
        if m:
            collected = int(m.group(1))

    limitations = [
        "Only pytest --collect-only was run; no tests executed in this script.",
        "Phase-2 report referenced full run: pytest -q → 417 passed, 1 skipped (not re-run here).",
        "Full pass/skip counts need KOOPA_DATABASE_URL on localhost:5433/koopa_test, "
        "matching admin DB URL, and Redis 6379/15.",
    ]

    payload = {
        "eval": "suite_stats",
        "pytest_collect_only": {
            "exit_code": proc.returncode,
            "command": " ".join(cmd),
            "tests_collected": collected,
            "output_tail": combined.splitlines()[-8:],
        },
        "documented_full_run": {
            "pytest_q": "417 passed, 1 skipped (Phase-2 report; not verified here)",
        },
        "limitations": limitations,
    }
    write_results(OUT, payload)
    print(f"Wrote {OUT}")
    print(f"collected={collected} exit_code={proc.returncode}")
    return 0 if proc.returncode == 0 else proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
