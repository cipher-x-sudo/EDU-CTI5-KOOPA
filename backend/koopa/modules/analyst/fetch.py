"""Optional fetching of threat reports by URL (disabled unless ``KOOPA_ANALYST_FETCH_ENABLED``).

``ReportFetcher`` is the interface; ``HttpxReportFetcher`` fetches HTML or plain text with an
SSRF guard (every hop of a redirect must resolve to public addresses), a size cap and a
timeout; ``FakeReportFetcher`` serves fixed documents in tests. PDFs are not parsed yet.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Protocol
from urllib.parse import urljoin, urlsplit

from koopa.modules.analyst.settings import AnalystSettings


class FetchError(Exception):
    pass


@dataclass
class FetchedReport:
    url: str
    text: str
    title: str | None = None
    content_type: str = "text/plain"


class ReportFetcher(Protocol):
    async def fetch(self, url: str) -> FetchedReport: ...


class _TextExtractor(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "head", "template"}
    BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "table"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title: str | None = None
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag == "title":
            self._in_title = True
        elif tag in self.SKIP:
            self._skip += 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag in self.SKIP and self._skip:
            self._skip -= 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title = (self.title or "") + data.strip()
        elif not self._skip:
            self.parts.append(data)


def html_to_text(html: str) -> tuple[str, str | None]:
    parser = _TextExtractor()
    parser.feed(html)
    lines = [" ".join(line.split()) for line in "".join(parser.parts).splitlines()]
    fallback = "\n".join(line for line in lines if line)
    title = parser.title
    try:
        import trafilatura
    except ImportError:
        return fallback, title
    try:
        extracted = trafilatura.extract(
            html,
            output_format="txt",
            include_comments=False,
            include_tables=True,
            favor_recall=True,
        )
    except Exception:
        extracted = None
    if not extracted or not extracted.strip():
        return fallback, title
    if not title:
        try:
            meta = trafilatura.extract_metadata(html)
            title = getattr(meta, "title", None) if meta else None
        except Exception:
            title = None
    return extracted.strip(), title


async def _public_only(host: str) -> None:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise FetchError(f"cannot resolve {host}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise FetchError(f"refusing to fetch non-public address {ip} ({host})")


class HttpxReportFetcher:
    def __init__(self, settings: AnalystSettings) -> None:
        self.settings = settings

    async def fetch(self, url: str) -> FetchedReport:
        import httpx

        s = self.settings
        async with httpx.AsyncClient(timeout=s.fetch_timeout, follow_redirects=False) as client:
            for _ in range(6):
                parts = urlsplit(url)
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    raise FetchError("only http(s) URLs can be fetched")
                if not s.fetch_allow_private:
                    await _public_only(parts.hostname)
                async with client.stream("GET", url) as resp:
                    if resp.is_redirect and "location" in resp.headers:
                        url = urljoin(url, resp.headers["location"])
                        continue
                    if resp.status_code >= 400:
                        raise FetchError(f"HTTP {resp.status_code} from {url}")
                    body = bytearray()
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) > s.fetch_max_bytes:
                            raise FetchError("document too large")
                    ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
                    text = bytes(body).decode(resp.encoding or "utf-8", errors="replace")
                    return _to_report(url, text, ctype)
        raise FetchError("too many redirects")


def _to_report(url: str, body: str, content_type: str) -> FetchedReport:
    if content_type in ("text/html", "application/xhtml+xml") or "<html" in body[:2000].lower():
        text, title = html_to_text(body)
        return FetchedReport(url, text, title, "text/html")
    if content_type.startswith("text/") or content_type in ("", "application/json"):
        return FetchedReport(url, body, None, content_type or "text/plain")
    raise FetchError(f"unsupported content type {content_type!r} (HTML and text only)")


class FakeReportFetcher:
    def __init__(self, documents: dict[str, tuple[str, str]]) -> None:
        """``documents``: url -> (content type, body)."""
        self.documents = documents
        self.requests: list[str] = []

    async def fetch(self, url: str) -> FetchedReport:
        self.requests.append(url)
        if url not in self.documents:
            raise FetchError(f"HTTP 404 from {url}")
        ctype, body = self.documents[url]
        return _to_report(url, body, ctype)
