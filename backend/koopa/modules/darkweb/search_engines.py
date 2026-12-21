"""Query several dark web search engines at once (over Tor) and keep relevant onion links.

Engine onion addresses were checked live on 2026-12-22; dead ones just fail and are
reported per engine. A result link counts only when the query appears as a phrase
("jazz cash" or "jazzcash") within ``CONTEXT`` characters of it (drops ads, sidebars and
pages that merely contain "jazz" and "cash" somewhere).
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
CONTEXT = 400
_LINK = re.compile(r"https?://(?:[a-z0-9-]+\.)*[a-z2-7]{56}\.onion[^\s\"'<>]*")
_AHMIA_LINK = re.compile(r"redirect_url=(http[^\"&]+)")
_AHMIA_TOKEN = re.compile(r'name="([a-z0-9]{6,})" value="([a-z0-9]{6,})"')


@dataclass(frozen=True)
class EngineHit(OnionHit):
    snippet: str = ""


@dataclass
class SearchReport:
    hits: list[EngineHit] = field(default_factory=list)
    per_engine: dict[str, str] = field(default_factory=dict)  # "12 hits" or "error: ..."


def _phrase(query: str) -> re.Pattern[str]:
    words = [re.escape(w) for w in query.casefold().split() if w]
    return re.compile(r"[\s\-_.]*".join(words), re.I)


def relevant_links(
    page: str, query: str, *, exclude_host: str = "", link_re: re.Pattern[str] = _LINK
) -> list[tuple[str, str]]:
    """(link, snippet) for onion links with the query phrase in the text around them."""
    phrase = _phrase(query)
    text = html.unescape(page)
    out: dict[str, str] = {}
    for m in link_re.finditer(text):
        raw = m.group(1) if link_re.groups else m.group(0)
        link = raw.split("?")[0].rstrip("/.,);") or raw
        if exclude_host and exclude_host in link:
            continue
        ctx = re.sub(r"<[^>]+>", " ", text[max(0, m.start() - CONTEXT) : m.end() + CONTEXT])
        ctx = " ".join(ctx.split())
        if phrase.search(ctx) and link not in out:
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
            for link, snip in relevant_links(r.text, query, link_re=_AHMIA_LINK)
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
