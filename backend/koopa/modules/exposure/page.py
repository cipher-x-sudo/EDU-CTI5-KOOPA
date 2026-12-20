"""Page analysis: fetch a suspected phishing page and decide whether it harvests credentials.

``PageFetcher`` hides the transport. ``HttpxFetcher`` downloads with httpx (bounded size,
redirects followed, SSRF guard against non-public addresses); ``FakeFetcher`` serves canned
pages for tests. Pages are only downloaded and parsed (no JavaScript runs), so analysing
hostile content is safe for the worker; rendering/screenshots belong in a sandboxed worker.
"""

import asyncio
import contextlib
import ipaddress
import re
import socket
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urljoin, urlsplit

from koopa.core.pipeline.normalize import domain_parts
from koopa.core.pipeline.textmatch import skeleton
from koopa.modules.exposure.hashing import favicon_dhash, favicon_hash, hamming, html_simhash

# ---------------------------------------------------------------- fetching


class FetchError(Exception):
    pass


@dataclass
class FetchedPage:
    url: str  # requested
    final_url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""
    redirects: list[str] = field(default_factory=list)  # intermediate URLs, in order
    tls_verified: bool | None = None  # None for plain http

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").lower()

    @property
    def text(self) -> str:
        m = re.search(r"charset=([\w-]+)", self.content_type)
        enc = m.group(1) if m else "utf-8"
        try:
            return self.content.decode(enc, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")


@runtime_checkable
class PageFetcher(Protocol):
    async def fetch(self, url: str) -> FetchedPage: ...


class FakeFetcher:
    """Serves ``{url: FetchedPage | str | bytes}``; unknown URLs raise ``FetchError``.

    A ``str`` is served as HTML, ``bytes`` as an image. ``redirects`` maps a URL to the URL
    it redirects to.
    """

    def __init__(
        self,
        pages: Mapping[str, FetchedPage | str | bytes] | None = None,
        redirects: Mapping[str, str] | None = None,
    ):
        self.pages = dict(pages or {})
        self.redirect_map = dict(redirects or {})
        self.requests: list[str] = []

    async def fetch(self, url: str) -> FetchedPage:
        self.requests.append(url)
        chain: list[str] = []
        current = url
        while current in self.redirect_map and len(chain) < 10:
            chain.append(current)
            current = self.redirect_map[current]
        page = self.pages.get(current)
        if page is None:
            raise FetchError(f"connection failed: {current}")
        if isinstance(page, FetchedPage):
            return FetchedPage(
                url, page.final_url or current, page.status, page.headers, page.content,
                chain or page.redirects, page.tls_verified,
            )  # fmt: skip
        is_html = isinstance(page, str)
        body = page.encode() if isinstance(page, str) else page
        ctype = "text/html; charset=utf-8" if is_html else "image/x-icon"
        tls = True if current.startswith("https://") else None
        return FetchedPage(url, current, 200, {"content-type": ctype}, body, chain, tls)


def _is_public(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


async def assert_public_host(host: str) -> None:
    """Refuse hosts that resolve to loopback, private, link-local or reserved addresses."""
    try:
        ipaddress.ip_address(host)
        addrs = [host]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, None, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise FetchError(f"cannot resolve {host}: {exc}") from exc
        addrs = [str(i[4][0]) for i in infos]
    bad = [a for a in addrs if not _is_public(a)]
    if bad or not addrs:
        raise FetchError(f"refusing non-public address for {host}: {bad or 'none'}")


class HttpxFetcher:
    """httpx implementation: follows redirects, caps the body size, records the chain.

    An HTTPS page with an invalid certificate is fetched again without verification
    (phishing kits often use broken TLS) and marked ``tls_verified=False``.
    """

    def __init__(
        self,
        timeout: float = 10.0,
        max_bytes: int = 2_000_000,
        user_agent: str = "Mozilla/5.0",
        allow_private: bool = False,
        max_redirects: int = 10,
    ):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.user_agent = user_agent
        self.allow_private = allow_private
        self.max_redirects = max_redirects

    async def _guard(self, request: Any) -> None:
        if not self.allow_private:
            await assert_public_host(request.url.host)

    async def _get(self, url: str, verify: bool) -> FetchedPage:
        import httpx  # optional dependency

        async with (
            httpx.AsyncClient(
                follow_redirects=True,
                max_redirects=self.max_redirects,
                timeout=self.timeout,
                verify=verify,
                headers={"user-agent": self.user_agent, "accept": "*/*"},
                event_hooks={"request": [self._guard]},
                trust_env=False,
            ) as client,
            client.stream("GET", url) as resp,
        ):
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) >= self.max_bytes:
                    break
            final = str(resp.url)
            tls = verify if final.startswith("https://") else None
            return FetchedPage(
                url=url,
                final_url=final,
                status=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                content=bytes(body[: self.max_bytes]),
                redirects=[str(r.url) for r in resp.history],
                tls_verified=tls,
            )

    async def fetch(self, url: str) -> FetchedPage:
        import httpx

        try:
            return await self._get(url, verify=True)
        except FetchError:
            raise
        except httpx.ConnectError as exc:
            if "CERTIFICATE" not in str(exc).upper() and "SSL" not in str(exc).upper():
                raise FetchError(f"connection failed: {exc}") from exc
        except httpx.HTTPError as exc:
            raise FetchError(f"{type(exc).__name__}: {exc}") from exc
        try:
            return await self._get(url, verify=False)
        except FetchError:
            raise
        except httpx.HTTPError as exc:
            raise FetchError(f"{type(exc).__name__}: {exc}") from exc


def build_fetcher(config: Mapping[str, Any]) -> PageFetcher:
    return HttpxFetcher(
        timeout=float(config.get("http_timeout", 10.0)),
        max_bytes=int(config.get("http_max_bytes", 2_000_000)),
        user_agent=str(config.get("http_user_agent", "Mozilla/5.0")),
        allow_private=bool(config.get("http_allow_private", False)),
    )


# ---------------------------------------------------------------- HTML parsing


@dataclass
class Form:
    action: str
    method: str
    inputs: list[dict[str, str]] = field(default_factory=list)

    @property
    def has_password(self) -> bool:
        return any(i.get("type") == "password" for i in self.inputs)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.forms: list[Form] = []
        self.orphan_inputs: list[dict[str, str]] = []
        self.icons: list[str] = []
        self.meta_refresh: str | None = None
        self.scripts: list[str] = []
        self.iframes: list[str] = []
        self._in_title = False
        self._form: Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            self._form = Form(a.get("action", "").strip(), (a.get("method") or "get").lower())
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea"):
            field_ = {
                "type": (a.get("type") or ("text" if tag == "input" else tag)).lower(),
                "name": a.get("name", ""),
                "id": a.get("id", ""),
                "placeholder": a.get("placeholder", ""),
                "autocomplete": a.get("autocomplete", ""),
            }
            (self._form.inputs if self._form else self.orphan_inputs).append(field_)
        elif tag == "link":
            rel = a.get("rel", "").lower()
            if "icon" in rel.split() and a.get("href"):
                self.icons.append(a["href"].strip())
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", a.get("content", ""), re.I)
            if m:
                self.meta_refresh = m.group(1).strip()
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "iframe" and a.get("src"):
            self.iframes.append(a["src"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._in_title and len(self.title) < 500:
            self.title += data


def parse_html(html: str) -> _PageParser:
    parser = _PageParser()
    with contextlib.suppress(Exception):  # malformed markup: keep whatever was parsed
        parser.feed(html)
        parser.close()
    return parser


# ---------------------------------------------------------------- analysis

_USER_FIELD = re.compile(r"user|login|e-?mail|account|acct|customer|cnic|mobile|phone|msisdn", re.I)
_SENSITIVE_FIELD = re.compile(
    r"pass|pin|otp|tpin|mpin|cvv|cvc|card|expir|iban|cnic|security.?code|token|secret", re.I
)
# Endpoints phishing kits post stolen data to.
_EXFIL_HOSTS = (
    "api.telegram.org",
    "discord.com",
    "discordapp.com",
    "formspree.io",
    "formsubmit.co",
    "getform.io",
    "script.google.com",
    "docs.google.com",
    "submit-form.com",
    "webhook.site",
    "000webhostapp.com",
)
_PARKED = re.compile(
    r"domain (?:is|may be) for sale|buy this domain|this domain is parked|parked free|"
    r"domain parking|parkingcrew|sedoparking|godaddy\.com/domainfind|"
    r"afternic\.com|dan\.com/buy|hugedomains\.com|sedo\.com|"
    r"this webpage is parked|related searches|buy domains|"
    r"the domain has expired|renew now|parked-content|parking-lander",
    re.I,
)


@dataclass
class PageAnalysis:
    url: str
    final_url: str | None = None
    status: int | None = None
    live: bool = False
    error: str | None = None
    title: str = ""
    redirects: list[str] = field(default_factory=list)
    cross_domain_redirect: bool = False
    tls_verified: bool | None = None
    has_password_field: bool = False
    has_login_form: bool = False
    sensitive_fields: list[str] = field(default_factory=list)
    form_actions: list[str] = field(default_factory=list)
    external_form_action: bool = False
    suspicious_form_action: list[str] = field(default_factory=list)
    brand_in_title: list[str] = field(default_factory=list)
    brand_in_html: list[str] = field(default_factory=list)
    favicon_url: str | None = None
    favicon_mmh3: int | None = None
    favicon_dhash: str | None = None
    html_simhash: str | None = None
    official_similarity: dict[str, int] = field(default_factory=dict)  # official url -> hamming
    official_favicon_distance: int | None = None
    brand_visual_match: bool = False
    parked: bool = False
    credential_harvesting: bool = False
    indicators: list[str] = field(default_factory=list)

    @property
    def is_phishing(self) -> bool:
        return self.live and (
            self.credential_harvesting or (self.has_login_form and self.brand_visual_match)
        )

    @property
    def confidence(self) -> float:
        return round(min(0.95, 0.5 + 0.08 * len(self.indicators)), 2)

    def signals(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "live": self.live,
            "has_login_form": self.has_login_form,
            "credential_harvesting": self.credential_harvesting,
            "brand_visual_match": self.brand_visual_match,
        }
        if self.tls_verified:
            out["valid_tls"] = True
        if self.parked:
            out["parked"] = True
        return {k: v for k, v in out.items() if v}

    def evidence(self) -> dict[str, Any]:
        d = asdict(self)
        d["is_phishing"] = self.is_phishing
        return {k: v for k, v in d.items() if v not in (None, [], {}, "", False)}


def _registered(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return domain_parts(host)["registered_domain"] or host


def _find_terms(text: str, terms: Iterable[str]) -> list[str]:
    folded = text.casefold()
    sk = skeleton(folded)
    compact = re.sub(r"[\s\-_.]+", "", sk)
    found = []
    for t in terms:
        t_sk = skeleton(t)
        t_compact = re.sub(r"[\s\-_.]+", "", t_sk)
        if t in folded or t_sk in sk or (len(t_compact) >= 5 and t_compact in compact):
            found.append(t)
    return found


@dataclass
class OfficialProfile:
    """Fingerprints of the tenant's real site(s), to recognise clones."""

    favicon_hashes: set[int] = field(default_factory=set)
    favicon_dhashes: set[str] = field(default_factory=set)
    favicon_max_distance: int = 8  # dHash hamming distance for a perceptual favicon match
    simhashes: dict[str, str] = field(default_factory=dict)  # url -> simhash
    simhash_max_distance: int = 6


class PageAnalyzer:
    def __init__(
        self,
        fetcher: PageFetcher,
        brand_terms: Iterable[str] = (),
        official: OfficialProfile | None = None,
        official_domains: Iterable[str] = (),
    ):
        self.fetcher = fetcher
        self.brand_terms = [t.casefold() for t in brand_terms if t]
        self.official = official or OfficialProfile()
        self.official_domains = {d.lower() for d in official_domains}

    async def favicon_of(
        self, page_url: str, icons: list[str]
    ) -> tuple[str, int, str | None] | None:
        for href in [*icons[:3], "/favicon.ico"]:
            if href.startswith("data:"):
                continue
            url = urljoin(page_url, href)
            try:
                icon = await self.fetcher.fetch(url)
            except FetchError:
                continue
            if icon.status < 400 and icon.content and "text/html" not in icon.content_type:
                return url, favicon_hash(icon.content), favicon_dhash(icon.content)
        return None

    async def profile_official(self, urls: Iterable[str]) -> OfficialProfile:
        """Fetch the official site(s) and record their favicon hash and simhash."""
        prof = self.official
        for url in urls:
            try:
                page = await self.fetcher.fetch(url)
            except FetchError:
                continue
            if page.status >= 400:
                continue
            html = page.text
            parser = parse_html(html)
            prof.simhashes[page.final_url] = html_simhash(html)
            fav = await self.favicon_of(page.final_url, parser.icons)
            if fav:
                prof.favicon_hashes.add(fav[1])
                if fav[2]:
                    prof.favicon_dhashes.add(fav[2])
        return prof

    async def analyze(self, url: str) -> PageAnalysis:
        res = PageAnalysis(url=url)
        try:
            page = await self.fetcher.fetch(url)
        except FetchError as exc:
            res.error = str(exc)
            return res
        res.final_url, res.status = page.final_url, page.status
        res.redirects, res.tls_verified = list(page.redirects), page.tls_verified
        res.live = page.status < 400
        start_reg, final_reg = _registered(url), _registered(page.final_url)
        res.cross_domain_redirect = start_reg != final_reg
        if res.cross_domain_redirect:
            res.indicators.append("cross-domain-redirect")
            if final_reg in self.official_domains:
                res.indicators.append("redirects-to-official")
        if not page.content or (page.content_type and "html" not in page.content_type):
            return res

        html = page.text
        parser = parse_html(html)
        res.title = re.sub(r"\s+", " ", parser.title).strip()
        if parser.meta_refresh:
            res.redirects.append(urljoin(page.final_url, parser.meta_refresh))
            res.indicators.append("meta-refresh")

        # forms
        page_reg = final_reg
        forms = list(parser.forms)
        if parser.orphan_inputs:
            forms.append(Form("", "post", parser.orphan_inputs))  # JS-submitted inputs
        for form in forms:
            fields = " ".join(
                f"{i['type']} {i['name']} {i['id']} {i['placeholder']} {i['autocomplete']}"
                for i in form.inputs
            )
            sensitive = sorted({m.group(0).lower() for m in _SENSITIVE_FIELD.finditer(fields)})
            has_user = bool(_USER_FIELD.search(fields))
            if form.has_password:
                res.has_password_field = True
            if form.has_password or (has_user and sensitive):
                res.has_login_form = True
            res.sensitive_fields = sorted(set(res.sensitive_fields) | set(sensitive))
            if form.action:
                action = urljoin(page.final_url, form.action)
                res.form_actions.append(action)
                scheme = urlsplit(action).scheme.lower()
                host = (urlsplit(action).hostname or "").lower()
                if scheme in ("mailto", "data", "javascript"):
                    res.suspicious_form_action.append(action)
                elif host:
                    if _registered(action) != page_reg:
                        res.external_form_action = True
                    if any(host == h or host.endswith("." + h) for h in _EXFIL_HOSTS):
                        res.suspicious_form_action.append(action)
                    else:
                        try:
                            ipaddress.ip_address(host)
                            res.suspicious_form_action.append(action)
                        except ValueError:
                            pass
        if res.has_login_form:
            res.indicators.append("login-form")
        if res.external_form_action:
            res.indicators.append("external-form-action")
        if res.suspicious_form_action:
            res.indicators.append("suspicious-form-action")
        if {"otp", "cvv", "cvc", "pin", "mpin", "tpin", "card"} & set(res.sensitive_fields):
            res.indicators.append("payment-or-otp-fields")

        # brand
        res.brand_in_title = _find_terms(res.title, self.brand_terms)
        res.brand_in_html = _find_terms(html, self.brand_terms)
        if res.brand_in_title or res.brand_in_html:
            res.indicators.append("brand-keyword")

        # fingerprints
        res.html_simhash = html_simhash(html)
        fav = await self.favicon_of(page.final_url, parser.icons)
        if fav:
            res.favicon_url, res.favicon_mmh3, res.favicon_dhash = fav
        if res.favicon_mmh3 is not None and res.favicon_mmh3 in self.official.favicon_hashes:
            res.brand_visual_match = True
            res.indicators.append("official-favicon")
        if res.favicon_dhash and self.official.favicon_dhashes:
            dist = min(hamming(res.favicon_dhash, h) for h in self.official.favicon_dhashes)
            res.official_favicon_distance = dist
            if dist <= self.official.favicon_max_distance:
                res.brand_visual_match = True
                if "official-favicon" not in res.indicators:
                    res.indicators.append("similar-favicon")
        for off_url, off_hash in self.official.simhashes.items():
            dist = hamming(res.html_simhash, off_hash)
            res.official_similarity[off_url] = dist
            if dist <= self.official.simhash_max_distance:
                res.brand_visual_match = True
                if "cloned-html" not in res.indicators:
                    res.indicators.append("cloned-html")

        res.parked = bool(_PARKED.search(res.title + " " + html[:20000]))
        if res.parked:
            res.indicators.append("parked")

        on_official = final_reg in self.official_domains
        branded = bool(res.brand_in_title or res.brand_in_html or res.brand_visual_match)
        res.credential_harvesting = (
            res.live
            and not on_official
            and res.has_login_form
            and (
                branded
                or bool(res.suspicious_form_action)
                or "payment-or-otp-fields" in res.indicators
            )
        )
        if on_official:
            res.brand_visual_match = False
        return res
