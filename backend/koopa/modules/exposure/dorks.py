"""Search-engine dorks (Google CSE or Apify) for brand mentions on paste/telegram/scribd sites."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from koopa.modules.triage.settings import TriageSettings

APIFY_URL = "https://api.apify.com/v2/acts/apify~google-search-scraper/run-sync-get-dataset-items"


@dataclass
class DorkResult:
    title: str
    link: str
    snippet: str = ""


def default_queries(term: str) -> list[str]:
    return [
        f'site:t.me "{term}"',
        f'site:scribd.com "{term}"',
        f'site:pastebin.com "{term}"',
        f'"{term}" (scam OR fraud OR fake OR phishing)',
    ]


class DorkClient:
    def __init__(self, settings: TriageSettings, *, limit: int = 10, timeout: float = 15.0):
        self.settings = settings
        self.limit = limit
        self.timeout = timeout
        self.error: str | None = None
        self.engine: str | None = None
        self._cse_down = False
        self._apify_cache: dict[str, list[DorkResult]] = {}

    def available(self) -> bool:
        return bool(self._cse_configured() or self.settings.key("apify_token"))

    def _cse_configured(self) -> bool:
        return bool(self.settings.key("google_cse_key") and self.settings.google_cse_cx)

    async def _cse(self, client: httpx.AsyncClient, query: str) -> list[DorkResult] | None:
        """CSE results, or None after marking CSE down (Google closed it to new projects: 403)."""
        self.engine = "google_cse"
        r = await client.get(
            "https://www.googleapis.com/customsearch/v1",
            params={
                "key": self.settings.key("google_cse_key"),
                "cx": self.settings.google_cse_cx,
                "q": query,
                "num": self.limit,
            },
        )
        if r.status_code >= 400:
            self.error = f"google_cse HTTP {r.status_code}"
            self._cse_down = True
            return None
        return [
            DorkResult(
                str(i.get("title") or ""), str(i.get("link") or ""), str(i.get("snippet") or "")
            )
            for i in r.json().get("items") or []
            if i.get("link")
        ]

    async def _apify(
        self, client: httpx.AsyncClient, queries: list[str]
    ) -> dict[str, list[DorkResult]] | None:
        """One actor run for all queries; each run takes ~1 min, so batching keeps 4 queries
        inside the scheduler's 300 s run limit."""
        self.engine = "apify"
        r = await client.post(
            APIFY_URL,
            headers={"Authorization": f"Bearer {self.settings.key('apify_token')}"},
            json={"queries": "\n".join(queries), "maxPagesPerQuery": 1},
            timeout=max(self.timeout, 240.0),
        )
        if r.status_code >= 400:
            self.error = f"apify HTTP {r.status_code}"
            return None
        out: dict[str, list[DorkResult]] = {q: [] for q in queries}
        for page in r.json():
            term = str((page.get("searchQuery") or {}).get("term") or "")
            if len(queries) == 1:
                term = queries[0]
            if term not in out:
                continue
            out[term] += [
                DorkResult(
                    str(i.get("title") or ""),
                    str(i.get("url") or ""),
                    str(i.get("description") or ""),
                )
                for i in page.get("organicResults") or []
                if i.get("url")
            ]
        return {q: v[: self.limit] for q, v in out.items()}

    async def prefetch(self, queries: list[str]) -> None:
        """Batch queries into one Apify run when Apify is the engine that will answer them."""
        if not queries or not self.settings.key("apify_token"):
            return
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                if (
                    self._cse_configured()
                    and not self._cse_down
                    and await self._cse(client, queries[0]) is not None
                ):
                    return
                self._apify_cache.update(await self._apify(client, queries) or {})
        except Exception:
            return  # search() retries each query on its own and records the error

    async def search(self, query: str) -> list[DorkResult]:
        self.error = None
        self.engine = None
        if query in self._apify_cache:
            self.engine = "apify"
            return self._apify_cache[query]
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                if self._cse_configured() and not self._cse_down:
                    results = await self._cse(client, query)
                    if results is not None:
                        return results
                    if not self.settings.key("apify_token"):
                        return []
                if self.settings.key("apify_token"):
                    found = await self._apify(client, [query])
                    if found is None:
                        return []
                    self.error = None
                    return found[query]
            self.error = "no search API configured"
            return []
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            return []
