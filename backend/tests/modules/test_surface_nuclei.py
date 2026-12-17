"""Nuclei JSONL parsing and safe tag filter."""

from pathlib import Path

from koopa.modules.surface.nuclei_parse import excluded_tags, is_safe_template, parse_nuclei_line
from koopa.modules.surface.settings import default_nuclei_allowlist

FIXTURE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "live" / "surface.vuln-scan" / "nuclei.jsonl"
)


def test_excluded_tags_filter():
    banned = excluded_tags("intrusive,dos,fuzzing,brute")
    assert not is_safe_template(["cves", "intrusive"], banned)
    assert is_safe_template(["cves", "demo"], banned)

    for tag in ("dos", "fuzzing", "brute"):
        assert not is_safe_template([tag], banned)


def test_parse_fixture_skips_intrusive():
    banned = excluded_tags("intrusive,dos,fuzzing,brute")
    lines = FIXTURE.read_text(encoding="utf-8").splitlines()
    findings = [parse_nuclei_line(ln, banned_tags=banned) for ln in lines]
    assert findings[0] is not None
    assert findings[0].cve_ids == ["CVE-2024-34001"]
    assert findings[1] is None


def test_allowlist_file_readable():
    path = default_nuclei_allowlist()
    lines = [
        ln.strip()
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    assert "cves/" in lines or "exposures/" in lines
