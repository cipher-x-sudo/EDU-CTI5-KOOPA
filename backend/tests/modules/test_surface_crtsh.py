"""crt.sh JSON row parsing."""

import json
from pathlib import Path

from koopa.modules.surface.crtsh import parse_crtsh_row

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "live" / "surface.crtsh" / "crtsh.json"


def test_parse_fixture_hostnames():
    rows = json.loads(FIXTURE.read_text(encoding="utf-8"))
    entries = [parse_crtsh_row(r) for r in rows]
    assert all(e is not None for e in entries)
    names = {d for e in entries for d in e.domains}
    assert "portal.demobank.com.pk" in names
    assert "vpn.demobank.com.pk" in names
