"""Brand social-account checks via the external maigret CLI (MIT, https://github.com/soxoj/maigret)."""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class SocialProfile:
    username: str
    site: str
    url: str
    tags: tuple[str, ...] = ()


class SocialRunner(Protocol):
    async def lookup(self, username: str) -> list[SocialProfile]: ...


def _is_profile_url(url: str, handle: str) -> bool:
    """Reject search/filter pages and bare site roots that merely echo the username in a query."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")).casefold()
    return handle.casefold() in clean


def parse_maigret_report(data: Any, *, username: str) -> list[SocialProfile]:
    """Keep only Claimed profiles whose URL actually points at the handle."""
    if not isinstance(data, dict):
        return []
    out: list[SocialProfile] = []
    seen: set[tuple[str, str]] = set()
    for site, entry in data.items():
        if not isinstance(entry, dict):
            continue
        status = entry.get("status") if isinstance(entry.get("status"), dict) else {}
        if str(status.get("status") or "").lower() != "claimed":
            continue
        url = str(status.get("url") or entry.get("url_user") or "").strip()
        handle = str(status.get("username") or entry.get("username") or username).strip()
        if not url.startswith(("http://", "https://")) or not handle:
            continue
        if not _is_profile_url(url, handle):
            continue
        host = (urlsplit(url).hostname or "").lower()
        key = (host.removeprefix("www."), handle.casefold())
        if key in seen:
            continue
        seen.add(key)
        raw_tags = status.get("tags") or (entry.get("site") or {}).get("tags") or []
        tags = tuple(str(t) for t in raw_tags) if isinstance(raw_tags, list) else ()
        out.append(SocialProfile(username=handle, site=str(site), url=url, tags=tags))
    return out


class MaigretRunner:
    """Run ``maigret <username> --json simple`` in a temp dir and parse the report."""

    def __init__(
        self,
        binary: str = "maigret",
        *,
        top_sites: int = 100,
        timeout: float = 8.0,
        run_timeout: float = 180.0,
    ):
        self.binary = binary
        self.top_sites = top_sites
        self.timeout = timeout
        self.run_timeout = run_timeout

    def available(self) -> bool:
        return bool(shutil.which(self.binary) or Path(self.binary).is_file())

    async def lookup(self, username: str) -> list[SocialProfile]:
        if not self.available():
            raise FileNotFoundError(f"maigret not found: {self.binary}")
        with tempfile.TemporaryDirectory(prefix="koopa-maigret-") as tmp:
            cmd = [
                self.binary,
                username,
                "--top-sites",
                str(self.top_sites),
                "--timeout",
                str(self.timeout),
                "--no-recursion",
                "--no-extracting",
                "--no-progressbar",
                "--no-color",
                "--no-autoupdate",
                "--json",
                "simple",
            ]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=tmp,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                _, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.run_timeout)
            except TimeoutError:
                proc.kill()
                await proc.communicate()
                raise TimeoutError(f"maigret timed out after {self.run_timeout}s") from None
            if proc.returncode != 0:
                tail = (stderr or b"").decode("utf-8", errors="ignore").strip()[-300:]
                raise RuntimeError(f"maigret exited {proc.returncode}: {tail}")
            reports = Path(tmp) / "reports"
            report = reports / f"report_{username}_simple.json"
            if not report.is_file():
                found = sorted(reports.glob("report_*_simple.json")) if reports.is_dir() else []
                if not found:
                    raise RuntimeError("maigret wrote no JSON report")
                report = found[0]
            data = json.loads(report.read_text(encoding="utf-8"))
        return parse_maigret_report(data, username=username)
