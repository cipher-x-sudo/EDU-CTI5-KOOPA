"""Query several dark web search engines at once (over Tor) and keep relevant onion links.

Engine onion addresses were checked live on 2026-12-22; dead ones just fail and are
reported per engine. A result link counts only when the query appears as a phrase
("jazz cash" or "jazzcash") in that result's own title/description (drops ads, sidebars,
neighbouring results and pages that merely contain "jazz" and "cash" somewhere).
"""

from __future__ import annotations

import asyncio
import html
import re
from dataclasses import dataclass, field
from urllib.parse import quote_plus

import httpx

from koopa.modules.darkweb.onionsearch import OnionHit

# shortcut: fixed engine list; onion search engines move, so edit ENGINES when one dies.
ENGINES: dict[str, str] = {
    "torch": "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/cgi-bin/omega/omega?P={q}",
    "tor66": "http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiuh34iid.onion/search?q={q}",
    "excavator": "http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion/search?query={q}",
    "tordex": "http://tordexu73joywapk2txdr54jed4imqledpcvcuf75qsas2gwdgksvnyd.onion/search?query={q}",
    "onionland": "http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q={q}",
    "torland": "http://torlbmqwtudkorme6prgfpmsnile7ug2zm4u3ejpcncxuhpu4k2j4kyd.onion/index.php?a=search&q={q}",
    "deepsearch": "http://search7tdrcvri22rieiwgi5g46qnwsesvnubqav2xakhezv4hjzkkad.onion/result.php?search={q}",
}
AHMIA = "https://ahmia.fi"  # clearnet index of onion sites; needs a per-session form token
UA = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
CONTEXT = 400  # description chars after a result link
TITLE_CHARS = 150  # title chars before it
_LINK = re.compile(r"https?://(?:[a-z0-9-]+\.)*[a-z2-7]{56}\.onion[^\s\"'<>]*")
_AHMIA_LINK = re.compile(r"redirect_url=(http[^\"&\s]+)")
_HREF = re.compile(r"""<a\b[^>]*?\bhref\s*=\s*["']([^"']+)["'][^>]*>""", re.I)
# Results that point at child sexual abuse material are dropped outright.
_CSAM = re.compile(
    r"\b(?:lolitas?|loli|pedo\w*|preteens?|jailbait|child\s*porn\w*|underage|hurtcore"
    r"|cp\s*(?:links?|videos?|archive)|(?:kids?|boys?|girls?)\s*(?:porn|sex|nude))\b"
    r"|\.onion/(?:new-)?boys/",
    re.I,
)
_AHMIA_TOKEN = re.compile(r'name="([a-z0-9]{6,})" value="([a-z0-9]{6,})"')


@dataclass(frozen=True)
class EngineHit(OnionHit):
    snippet: str = ""


@dataclass
class SearchReport:
    hits: list[EngineHit] = field(default_factory=list)
    per_engine: dict[str, str] = field(default_factory=dict)  # "12 hits" or "error: ..."


def _phrase(query: str) -> re.Pattern[str]:
    """Words in order, joined by nothing/space/-/_/. ; whole words only (not inside an onion id)."""
    words = [re.escape(w) for w in query.casefold().split() if w]
    return re.compile(r"(?<![a-z0-9])" + r"[\s\-_.]*".join(words) + r"(?![a-z0-9])", re.I)


def _href_target(href: str) -> str:
    """Onion result a link points to (Ahmia wraps it in redirect_url=); else nothing.

    Engine navigation links (``/search?q=<query>``) are dropped, so the query in them
    can't count as a match.
    """
    m = _AHMIA_LINK.search(href)
    target = m.group(1) if m else href
    if not _LINK.match(target):
        return " "
    return f" {target.split('?')[0]} "


def _plain(page: str) -> str:
    """Page text with result link targets kept inline (``<a href=X>`` becomes `` X ``)."""
    text = html.unescape(page)
    text = re.sub(r"(?is)<(script|style|title)\b.*?</\1>", " ", text)
    text = _HREF.sub(lambda m: _href_target(m.group(1)), text)
    return " ".join(re.sub(r"<[^>]+>", " ", text).split())


def relevant_links(page: str, query: str, *, exclude_host: str = "") -> list[tuple[str, str]]:
    """(link, snippet) for onion links with the query phrase in the text around them."""
    phrase = _phrase(query)
    # Engines repeat the query ("results for 'x'"): blank that so it can't vouch for a link.
    echo = re.compile(
        r"(?:(?:results?|index|search(?:ing)?|looking)\s+for|related\s+to|matching:)\s*[\"'“]?(?:"
        + phrase.pattern
        + r")[\"'”]?",
        re.I,
    )
    text = echo.sub(" ", _plain(page))
    out: dict[str, str] = {}
    matches = list(_LINK.finditer(text))
    for i, m in enumerate(matches):
        link = m.group(0).split("?")[0].rstrip("/.,);") or m.group(0)
        if (exclude_host and exclude_host in link) or link in out:
            continue
        # This result's own text: a title just before the link, the description after it,
        # never past the neighbouring links.
        prev_end = matches[i - 1].end() if i else 0
        next_start = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        start = max(prev_end, m.start() - TITLE_CHARS)
        ctx = text[start : min(next_start, m.end() + CONTEXT)]
        if _CSAM.search(ctx):
            continue  # never store or show links to child sexual abuse material
        if phrase.search(_LINK.sub(" ", ctx)):
            out[link] = ctx[:300]
    return list(out.items())


def _host(url: str) -> str:
    return url.split("/")[2]


class MultiEngineSearch:
    def __init__(
        self,
        *,
        proxy: str,
        timeout: float = 90.0,
        engines: dict[str, str] | None = None,
        ahmia: bool = True,
        client: httpx.AsyncClient | None = None,
        clearnet: httpx.AsyncClient | None = None,
    ):
        self.proxy = proxy
        self.timeout = timeout
        self.engines = ENGINES if engines is None else engines
        self.ahmia = ahmia
        self._client = client
        self._clearnet = clearnet
        self.last = SearchReport()

    async def _engine(self, client: httpx.AsyncClient, name: str, url: str, query: str):
        r = await client.get(url.format(q=quote_plus(query)))
        r.raise_for_status()
        return [
            EngineHit(engine=name, link=link, domain=_host(link), snippet=snip)
            for link, snip in relevant_links(r.text, query, exclude_host=_host(url))
        ]

    async def _ahmia(self, client: httpx.AsyncClient, query: str):
        home = await client.get(f"{AHMIA}/")
        token = _AHMIA_TOKEN.search(home.text)
        params = {"q": query, **({token.group(1): token.group(2)} if token else {})}
        r = await client.get(f"{AHMIA}/search/", params=params)
        r.raise_for_status()
        return [
            EngineHit(engine="ahmia", link=link, domain=_host(link), snippet=snip)
            for link, snip in relevant_links(r.text, query)
        ]

    async def search(self, query: str) -> list[EngineHit]:
        headers = {"User-Agent": UA}
        tor = self._client or httpx.AsyncClient(
            proxy=self.proxy, timeout=self.timeout, follow_redirects=True, headers=headers
        )
        web = self._clearnet or httpx.AsyncClient(
            timeout=self.timeout, follow_redirects=True, headers=headers
        )
        jobs = {n: self._engine(tor, n, u, query) for n, u in self.engines.items()}
        if self.ahmia:
            jobs["ahmia"] = self._ahmia(web, query)
        try:
            results = await asyncio.gather(*jobs.values(), return_exceptions=True)
        finally:
            if self._client is None:
                await tor.aclose()
            if self._clearnet is None:
                await web.aclose()
        report = SearchReport()
        seen: set[str] = set()
        for name, res in zip(jobs, results, strict=True):
            if isinstance(res, BaseException):
                report.per_engine[name] = f"error: {type(res).__name__}"
                continue
            report.per_engine[name] = f"{len(res)} hits"
            for hit in res:
                if hit.link not in seen:
                    seen.add(hit.link)
                    report.hits.append(hit)
        self.last = report
        if not any(not v.startswith("error") for v in report.per_engine.values()):
            raise RuntimeError(f"all search engines failed: {report.per_engine}")
        return report.hits
