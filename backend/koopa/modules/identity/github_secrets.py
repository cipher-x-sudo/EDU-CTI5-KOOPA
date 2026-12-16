"""GitHub code search for tenant domains and common secret patterns."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote

import httpx

from koopa.collectors import NotConfigured
from koopa.modules.identity.settings import IdentitySettings, effective_config

log = logging.getLogger("koopa.identity.github")

SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("aws_key", r"AKIA[0-9A-Z]{16}"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("github_pat", r"ghp_[A-Za-z0-9]{36}"),
    ("slack_token", r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    ("generic_api_key", r"(?i)(api[_-]?key|secret[_-]?key)\s*[=:]\s*['\"][^'\"]{8,}['\"]"),
)


@dataclass
class SecretHit:
    repository: str
    path: str
    pattern: str
    html_url: str
    snippet_masked: str


@runtime_checkable
class GitHubSecretSearch(Protocol):
    async def search_domain(self, domain: str, limit: int = 20) -> list[SecretHit]: ...


class HTTPGitHubSecretSearch:
    def __init__(self, settings: IdentitySettings):
        if not settings.github_token:
            raise NotConfigured("identity.secret-leaks needs KOOPA_GITHUB_TOKEN")
        self._token = settings.github_token.get_secret_value()
        self._timeout = settings.http_timeout

    async def _search(self, q: str, limit: int) -> list[dict[str, Any]]:
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "User-Agent": "KOOPA/0.1",
        }
        params = {"q": q, "per_page": min(limit, 100)}
        url = "https://api.github.com/search/code"
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.get(url, headers=headers, params=params)
            if resp.status_code in (401, 403):
                raise NotConfigured("GitHub token rejected or lacks code search scope")
            resp.raise_for_status()
            return resp.json().get("items") or []

    async def search_domain(self, domain: str, limit: int = 20) -> list[SecretHit]:
        domain = domain.lower().strip()
        hits: list[SecretHit] = []
        for label, pattern in SECRET_PATTERNS:
            q = f"{domain} {pattern}"
            try:
                items = await self._search(q, limit)
            except httpx.HTTPError:
                log.warning("GitHub search failed for pattern %s", label)
                continue
            for item in items[:limit]:
                repo = item.get("repository") or {}
                full_name = repo.get("full_name") or ""
                path = item.get("path") or ""
                html = (
                    item.get("html_url")
                    or f"https://github.com/{full_name}/blob/master/{quote(path)}"
                )
                hits.append(
                    SecretHit(
                        repository=full_name,
                        path=path,
                        pattern=label,
                        html_url=html,
                        snippet_masked=f"{path} ({label})",
                    )
                )
        # Also search for domain string alone (no secret execution)
        for item in (await self._search(domain, limit))[:limit]:
            repo = item.get("repository") or {}
            hits.append(
                SecretHit(
                    repository=repo.get("full_name") or "",
                    path=item.get("path") or "",
                    pattern="domain-mention",
                    html_url=item.get("html_url") or "",
                    snippet_masked=item.get("path") or "",
                )
            )
        return hits[:limit]


class FakeGitHubSecretSearch:
    async def search_domain(self, domain: str, limit: int = 20) -> list[SecretHit]:
        return [
            SecretHit(
                repository="example/corp-config",
                path=f"config/{domain}.yaml",
                pattern="generic_api_key",
                html_url="https://github.com/example/corp-config/blob/main/config.yaml",
                snippet_masked="config.yaml (generic_api_key)",
            )
        ]


def make_search(config: dict[str, Any] | None = None) -> GitHubSecretSearch:
    cfg = effective_config(config)
    if config and config.get("fake"):
        return FakeGitHubSecretSearch()
    return HTTPGitHubSecretSearch(cfg)


def redact_snippet(text: str) -> str:
    out = text
    for _, pat in SECRET_PATTERNS:
        out = re.sub(pat, "[REDACTED]", out)
    return out[:200]
