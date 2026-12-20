"""Google Play app search for brand-named apps (google-play-scraper, MIT)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol

from koopa.core.pipeline.textmatch import skeleton


@dataclass(frozen=True)
class AppHit:
    app_id: str
    title: str
    developer: str
    score: float | None = None
    installs: str | None = None


class AppStore(Protocol):
    def search(self, term: str, *, limit: int) -> list[AppHit]: ...


def parse_play_results(items: list[dict[str, Any]]) -> list[AppHit]:
    out: list[AppHit] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        app_id = str(item.get("appId") or "").strip()
        title = str(item.get("title") or "").strip()
        if not app_id or not title:
            continue
        out.append(
            AppHit(
                app_id=app_id,
                title=title,
                developer=str(item.get("developer") or "").strip(),
                score=item.get("score"),
                installs=item.get("installs"),
            )
        )
    return out


class GooglePlayStore:
    def __init__(self, *, lang: str = "en", country: str = "pk"):
        self.lang = lang
        self.country = country

    def search(self, term: str, *, limit: int = 20) -> list[AppHit]:
        from google_play_scraper import search

        items = search(term, lang=self.lang, country=self.country, n_hits=limit)
        return parse_play_results(list(items))


def match_app_text(text: str, term: str) -> bool:
    """Brand-term match on app title/developer (skeleton compact; short terms word-boundary)."""
    t_cf = term.casefold().strip()
    if len(t_cf) < 3:
        return False
    t_compact = re.sub(r"[\s\-_.]+", "", skeleton(t_cf).replace("-", ""))
    text_cf = text.casefold()
    if len(t_compact) < 4:
        return any(
            w == t_compact or w.startswith(t_compact) or w.endswith(t_compact)
            for w in re.findall(r"[a-z0-9]+", text_cf)
        )
    compact_text = re.sub(r"[\s\-_.]+", "", skeleton(text_cf).replace("-", ""))
    return t_cf in text_cf or t_compact in compact_text
