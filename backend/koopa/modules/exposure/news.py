"""Brand news mentions via RSS (Google News RSS by default; feedparser, BSD-2)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote_plus

import httpx

DEFAULT_UA = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"
GOOGLE_NEWS_RSS = "https://news.google.com/rss/search"
RISK_KEYWORDS = (
    "scam",
    "fraud",
    "phishing",
    "fake",
    "hack",
    "hacked",
    "leak",
    "leaked",
    "breach",
    "stolen",
    "duped",
    "cheated",
    "cheat",
    "clone",
    "impersonat",
    "malware",
    "ransomware",
    "cyber attack",
    "cyberattack",
    "defaced",
    "warning",
    "complaint",
    "arrest",
)


@dataclass
class NewsItem:
    title: str
    link: str
    published: datetime | None = None
    source: str = ""
    summary: str = ""
    risk_keywords: list[str] = field(default_factory=list)


def google_news_url(term: str, *, hl: str = "en-PK", gl: str = "PK", ceid: str = "PK:en") -> str:
    q = quote_plus(f'"{term}"')
    return f"{GOOGLE_NEWS_RSS}?q={q}&hl={hl}&gl={gl}&ceid={ceid}"


def _published(entry: Any) -> datetime | None:
    parsed = entry.get("published_parsed") or entry.get("updated_parsed")
    if parsed:
        try:
            return datetime(*parsed[:6], tzinfo=UTC)
        except (TypeError, ValueError):
            pass
    raw = entry.get("published") or entry.get("updated")
    if raw:
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    return None


def parse_news_feed(text: str, *, limit: int = 20) -> list[NewsItem]:
    import feedparser

    parsed = feedparser.parse(text)
    out: list[NewsItem] = []
    for entry in parsed.entries[:limit]:
        title = str(entry.get("title") or "").strip()
        link = str(entry.get("link") or "").strip()
        if not title or not link:
            continue
        summary = str(entry.get("summary") or entry.get("description") or "")
        src = entry.get("source")
        source = str(src.get("title") or "") if isinstance(src, dict) else str(src or "")
        blob = f"{title} {summary}".casefold()
        risk = [k for k in RISK_KEYWORDS if k in blob]
        out.append(
            NewsItem(
                title=title,
                link=link,
                published=_published(entry),
                source=source,
                summary=summary[:500],
                risk_keywords=risk,
            )
        )
    return out


class NewsFetcher:
    def __init__(self, *, timeout: float = 20.0, user_agent: str = DEFAULT_UA, limit: int = 20):
        self.timeout = timeout
        self.user_agent = user_agent
        self.limit = limit
        self.error: str | None = None

    async def fetch(self, url: str) -> list[NewsItem]:
        self.error = None
        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                resp = await client.get(
                    url,
                    headers={
                        "User-Agent": self.user_agent,
                        "Accept": "application/rss+xml, application/xml, text/xml",
                    },
                )
            if resp.status_code >= 400:
                self.error = f"HTTP {resp.status_code}"
                return []
            return parse_news_feed(resp.text, limit=self.limit)
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            return []
