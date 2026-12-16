"""Shared helpers for offline evaluation scripts (no network)."""

from __future__ import annotations

import json
import platform
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

EVAL_ROOT = Path(__file__).resolve().parent
BACKEND_ROOT = EVAL_ROOT.parent
RESULTS_DIR = EVAL_ROOT / "results"


def command_line() -> str:
    return " ".join([sys.executable, *sys.argv])


def write_results(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    envelope = {
        "generated_at": datetime.now(UTC).isoformat(),
        "command": command_line(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        **payload,
    }
    path.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_from_backend_main(script: str, *args: str) -> int:
    """Run an eval script with backend on sys.path (cwd = backend)."""
    proc = subprocess.run(
        [sys.executable, str(EVAL_ROOT / script), *args],
        cwd=BACKEND_ROOT,
        check=False,
    )
    return proc.returncode
