"""Every production process_event caller must publish finding changes (or be exempt)."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "koopa"

# Call sites that must not publish (documented).
EXEMPT = {
    ROOT / "demo" / "seed.py",  # offline seed — never alerts
    ROOT / "core" / "pipeline" / "processor.py",  # definition, not a caller
}

# Files that call process_event and must also reference publish_changes
# (or publish_finding_change for legacy single-call sites — prefer publish_changes).
REQUIRED_PUBLISH = "publish_changes"


def _py_files() -> list[Path]:
    return [p for p in ROOT.rglob("*.py") if p.is_file()]


def _calls_process_event(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "process_event":
                return True
            if isinstance(func, ast.Attribute) and func.attr == "process_event":
                return True
    return False


def test_process_event_callers_publish_changes():
    offenders: list[str] = []
    for path in _py_files():
        if path in EXEMPT or not _calls_process_event(path):
            continue
        text = path.read_text(encoding="utf-8")
        if REQUIRED_PUBLISH not in text:
            offenders.append(str(path.relative_to(ROOT.parent)))
    assert not offenders, (
        "process_event callers must call publish_changes after commit "
        f"(or be listed in EXEMPT): {offenders}"
    )


def test_seed_is_exempt_and_documents_no_alerts():
    seed = (ROOT / "demo" / "seed.py").read_text(encoding="utf-8")
    assert "process_event" in seed
    assert "publish_changes" not in seed
    assert "does **not** publish" in seed or "intentionally does **not** publish" in seed
