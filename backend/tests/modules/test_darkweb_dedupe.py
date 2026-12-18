"""Cross-source victim dedupe for ransomware feeds."""

from datetime import UTC, datetime

from koopa.modules.darkweb.feed import VictimRecord, dedupe_victims
from koopa.modules.darkweb.service import fingerprint


def test_dedupe_prefers_ransomware_live():
    day = datetime(2026, 1, 2, tzinfo=UTC)
    a = VictimRecord(victim="Acme", group="lockbit", discovered=day, source="ransomlook")
    b = VictimRecord(victim="Acme", group="lockbit", discovered=day, source="ransomware.live")
    out = dedupe_victims([a, b])
    assert len(out) == 1
    assert out[0].source == "ransomware.live"


def test_fingerprint_ignores_source():
    day = datetime(2026, 1, 2, tzinfo=UTC)
    a = VictimRecord(victim="Acme", group="lockbit", discovered=day, source="ransomlook")
    b = VictimRecord(victim="Acme", group="lockbit", discovered=day, source="ransomware.live")
    assert fingerprint(a) == fingerprint(b)
