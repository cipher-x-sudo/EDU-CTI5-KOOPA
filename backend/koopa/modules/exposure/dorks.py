"""Search-engine dorks (Google CSE or SerpAPI) for brand mentions on paste/telegram/scribd sites."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from koopa.modules.triage.settings import TriageSettings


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

    def available(self) -> bool:
        return bool(
            (self.settings.key("google_cse_key") and self.settings.google_cse_cx)
            or self.settings.key("serpapi_key")
        )

    async def search(self, query: str) -> list[DorkResult]:
        self.error = None
        self.engine = None
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                cse_key = self.settings.key("google_cse_key")
                if cse_key and self.settings.google_cse_cx:
                    self.engine = "google_cse"
                    r = await client.get(
                        "https://www.googleapis.com/customsearch/v1",
                        params={
                            "key": cse_key,
                            "cx": self.settings.google_cse_cx,
                            "q": query,
                            "num": self.limit,
                        },
                    )
                    if r.status_code < 400:
                        items = r.json().get("items") or []
                        return [
                            DorkResult(
                                str(i.get("title") or ""),
                                str(i.get("link") or ""),
                                str(i.get("snippet") or ""),
                            )
                            for i in items
                            if i.get("link")
                        ]
                    # Google closed Custom Search JSON API to new projects (HTTP 403);
                    # fall through to SerpAPI when it is configured.
                    self.error = f"google_cse HTTP {r.status_code}"
                    if not self.settings.key("serpapi_key"):
                        return []
                key = self.settings.key("serpapi_key")
                if key:
                    self.engine = "serpapi"
                    r = await client.get(
                        "https://serpapi.com/search.json",
                        params={"q": query, "api_key": key, "num": self.limit},
                    )
                    if r.status_code >= 400:
                        self.error = f"serpapi HTTP {r.status_code}"
                        return []
                    self.error = None
                    items = r.json().get("organic_results") or []
                    return [
                        DorkResult(
                            str(i.get("title") or ""),
                            str(i.get("link") or ""),
                            str(i.get("snippet") or ""),
                        )
                        for i in items
                        if i.get("link")
                    ]
            self.error = "no search API configured"
            return []
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            return []
