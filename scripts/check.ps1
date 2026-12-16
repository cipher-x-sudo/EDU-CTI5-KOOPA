# Local quality gate (Windows): ruff check + format --check + pytest.
# Run from repo root:  powershell -File scripts/check.ps1
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location (Join-Path $Root "backend")

$Py = if (Test-Path ".\.venv\Scripts\python.exe") {
    ".\.venv\Scripts\python.exe"
} else {
    "python"
}

Write-Host "==> ruff check"
& $Py -m ruff check .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "==> ruff format --check"
& $Py -m ruff format --check .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "==> pytest -q"
& $Py -m pytest -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "OK: check passed"
