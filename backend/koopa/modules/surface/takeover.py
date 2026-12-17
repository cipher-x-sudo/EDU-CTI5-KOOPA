"""Subdomain takeover candidate fingerprints (passive)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from koopa.modules.surface.settings import default_takeover_fingerprints


@dataclass
class TakeoverMatch:
    provider: str
    cname_target: str
    fingerprint: str


def load_fingerprints(path: Path | None = None) -> list[dict[str, Any]]:
    p = path or default_takeover_fingerprints()
    return json.loads(p.read_text(encoding="utf-8"))


def match_dangling_cname(
    cname: str,
    body_snippet: str,
    *,
    fingerprints: list[dict[str, Any]] | None = None,
) -> TakeoverMatch | None:
    """Return a candidate match when ``cname`` suffix and HTTP body match a known pattern."""
    fps = fingerprints or load_fingerprints()
    low_body = (body_snippet or "")[:4000].lower()
    cname_low = cname.lower().strip().rstrip(".")
    for fp in fps:
        suffix = str(fp.get("cname_suffix", "")).lower()
        if suffix and not cname_low.endswith(suffix):
            continue
        needles = [str(n).lower() for n in fp.get("body_contains") or []]
        if needles and not any(n in low_body for n in needles):
            continue
        return TakeoverMatch(
            provider=str(fp.get("provider") or "unknown"),
            cname_target=cname_low,
            fingerprint=str(fp.get("id") or suffix),
        )
    return None
