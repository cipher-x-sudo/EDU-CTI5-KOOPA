#!/usr/bin/env bash
# Local quality gate: ruff check + format --check + pytest.
# Run from repo root:  bash scripts/check.sh
# Or:  make check
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/backend"

if [[ -x .venv/Scripts/python.exe ]]; then
  PY=".venv/Scripts/python.exe"
elif [[ -x .venv/bin/python ]]; then
  PY=".venv/bin/python"
else
  PY="${PYTHON:-python}"
fi

echo "==> ruff check"
"$PY" -m ruff check .
echo "==> ruff format --check"
"$PY" -m ruff format --check .
echo "==> pytest -q"
"$PY" -m pytest -q
echo "OK: check passed"
