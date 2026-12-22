"""External sources: the Hugging Face Hub and the PyPI / npm registries.

Every source is a small synchronous interface (scans run in a worker thread) with an
httpx implementation here and in-memory fakes in the tests. Large model files are read
with HTTP range requests, so scanning a multi-gigabyte PyTorch checkpoint only downloads
its zip directory and the small pickle inside.
"""

from __future__ import annotations

import io
from typing import IO, Any, Protocol
from urllib.parse import quote

import httpx

from koopa.modules.ai_threats.modelscan import ScanLimitExceeded
from koopa.modules.ai_threats.settings import AIThreatSettings

USER_AGENT = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"


class TooLarge(Exception):
    pass


class SourceError(Exception):
    pass


def _get(client: httpx.Client, url: str, **kw: Any) -> httpx.Response:
    """GET that turns network failures (timeouts, resets, DNS) into ``SourceError``."""
    try:
        return client.get(url, **kw)
    except httpx.HTTPError as exc:
        raise SourceError(f"{type(exc).__name__}: {exc}"[:300]) from exc


# --------------------------------------------------------------------------- range reader


class HTTPRangeFile(io.RawIOBase):
    """A seekable read-only file over HTTP range requests, with a total byte budget."""

    BLOCK = 256 * 1024

    def __init__(self, client: httpx.Client, url: str, size: int, budget: int):
        self.client, self.url, self.size, self.budget = client, url, size, budget
        self.pos = 0
        self.fetched = 0
        self._blocks: dict[int, bytes] = {}

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = 0) -> int:
        base = {0: 0, 1: self.pos, 2: self.size}[whence]
        self.pos = max(0, base + offset)
        return self.pos

    def _block(self, idx: int) -> bytes:
        if idx in self._blocks:
            return self._blocks[idx]
        start = idx * self.BLOCK
        end = min(self.size, start + self.BLOCK) - 1
        if self.fetched + (end - start + 1) > self.budget:
            raise ScanLimitExceeded()
        r = _get(self.client, self.url, headers={"Range": f"bytes={start}-{end}"})
        if r.status_code == 200:  # server ignored Range: keep only what we asked for
            data = r.content[start : end + 1]
        elif r.status_code == 206:
            data = r.content
        else:
            raise SourceError(f"range read failed: HTTP {r.status_code}")
        self.fetched += len(data)
        if len(self._blocks) > 64:
            self._blocks.pop(next(iter(self._blocks)))
        self._blocks[idx] = data
        return data

    def readinto(self, b) -> int:  # type: ignore[override]
        if self.pos >= self.size:
            return 0
        want = min(len(b), self.size - self.pos)
        out = bytearray()
        while len(out) < want:
            idx, off = divmod(self.pos + len(out), self.BLOCK)
            chunk = self._block(idx)[off:]
            if not chunk:
                break
            out += chunk[: want - len(out)]
        b[: len(out)] = out
        self.pos += len(out)
        return len(out)


# --------------------------------------------------------------------------- interfaces


class ModelHub(Protocol):
    def model_info(self, repo: str, revision: str = "main") -> dict[str, Any] | None: ...

    def open_file(self, repo: str, filename: str, revision: str, size: int) -> IO[bytes]: ...

    def read_text(self, repo: str, filename: str, revision: str, max_bytes: int) -> str | None: ...

    def search(self, query: str, limit: int = 20) -> list[dict[str, Any]]: ...


class PackageRegistry(Protocol):
    def info(self, ecosystem: str, name: str, version: str | None = None) -> dict | None: ...

    def download(self, url: str, max_bytes: int) -> bytes: ...

    def search(self, ecosystem: str, text: str, limit: int = 20) -> list[str]: ...


# --------------------------------------------------------------------------- Hugging Face


class HuggingFaceHub:
    def __init__(self, settings: AIThreatSettings, client: httpx.Client | None = None):
        headers = {"User-Agent": USER_AGENT}
        if settings.hf_token:
            headers["Authorization"] = f"Bearer {settings.hf_token.get_secret_value()}"
        self.base = settings.hf_endpoint.rstrip("/")
        self.budget = settings.max_fetch_mb * 1024 * 1024
        self.client = client or httpx.Client(
            headers=headers, timeout=settings.http_timeout, follow_redirects=True
        )

    def model_info(self, repo: str, revision: str = "main") -> dict[str, Any] | None:
        path = f"/api/models/{repo}"
        if revision and revision != "main":
            path += f"/revision/{quote(revision, safe='')}"
        r = _get(self.client, self.base + path, params={"blobs": "true"})
        if r.status_code in (401, 404):
            return None
        if r.status_code >= 400:
            raise SourceError(f"Hugging Face API: HTTP {r.status_code}")
        return r.json()

    def _url(self, repo: str, filename: str, revision: str) -> str:
        return f"{self.base}/{repo}/resolve/{quote(revision, safe='')}/{quote(filename)}"

    def open_file(self, repo: str, filename: str, revision: str, size: int) -> IO[bytes]:
        url = self._url(repo, filename, revision)
        if not size:
            try:
                head = self.client.head(url)
            except httpx.HTTPError as exc:
                raise SourceError(f"{type(exc).__name__}: {exc}"[:300]) from exc
            size = int(head.headers.get("content-length") or 0)
        return HTTPRangeFile(self.client, url, size, self.budget)  # type: ignore[return-value]

    def read_text(self, repo: str, filename: str, revision: str, max_bytes: int) -> str | None:
        r = _get(
            self.client,
            self._url(repo, filename, revision),
            headers={"Range": f"bytes=0-{max_bytes - 1}"},
        )
        if r.status_code >= 400:
            return None
        return r.content[:max_bytes].decode("utf-8", "replace")

    def search(self, query: str, limit: int = 20) -> list[dict[str, Any]]:
        r = _get(
            self.client,
            f"{self.base}/api/models",
            params={"search": query, "limit": limit, "full": "false"},
        )
        if r.status_code >= 400:
            raise SourceError(f"Hugging Face search: HTTP {r.status_code}")
        return r.json()


# --------------------------------------------------------------------------- registries


class HTTPRegistry:
    def __init__(self, settings: AIThreatSettings, client: httpx.Client | None = None):
        self.pypi = settings.pypi_endpoint.rstrip("/")
        self.npm = settings.npm_endpoint.rstrip("/")
        self.client = client or httpx.Client(
            headers={"User-Agent": USER_AGENT},
            timeout=settings.http_timeout,
            follow_redirects=True,
        )

    def info(self, ecosystem: str, name: str, version: str | None = None) -> dict | None:
        if ecosystem == "pypi":
            url = f"{self.pypi}/pypi/{quote(name)}" + (f"/{quote(version)}" if version else "")
            url += "/json"
        elif ecosystem == "npm":
            url = f"{self.npm}/{quote(name, safe='@')}"
        else:
            raise ValueError(f"unknown ecosystem: {ecosystem}")
        r = _get(self.client, url)
        if r.status_code == 404:
            return None
        if r.status_code >= 400:
            raise SourceError(f"{ecosystem} registry: HTTP {r.status_code}")
        return r.json()

    def download(self, url: str, max_bytes: int) -> bytes:
        buf = bytearray()
        try:
            with self.client.stream("GET", url) as r:
                if r.status_code >= 400:
                    raise SourceError(f"download failed: HTTP {r.status_code}")
                declared = int(r.headers.get("content-length") or 0)
                if declared > max_bytes:
                    raise TooLarge(f"{declared} bytes")
                for chunk in r.iter_bytes():
                    buf += chunk
                    if len(buf) > max_bytes:
                        raise TooLarge(f"more than {max_bytes} bytes")
        except httpx.HTTPError as exc:
            raise SourceError(f"download failed: {type(exc).__name__}: {exc}"[:300]) from exc
        return bytes(buf)

    def search(self, ecosystem: str, text: str, limit: int = 20) -> list[str]:
        if ecosystem != "npm":
            return []  # PyPI has no search API; callers probe candidate names instead
        r = _get(self.client, f"{self.npm}/-/v1/search", params={"text": text, "size": limit})
        if r.status_code >= 400:
            return []
        return [o["package"]["name"] for o in r.json().get("objects", [])]
