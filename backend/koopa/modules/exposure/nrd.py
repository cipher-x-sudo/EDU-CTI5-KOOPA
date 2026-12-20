"""Newly Registered Domains (NRD) feed from whoisds.com (free daily zip)."""

from __future__ import annotations

import base64
import io
import re
import zipfile
from datetime import UTC, datetime

import httpx

NRD_PAGE = "https://whoisds.com/newly-registered-domains"
_LINK = re.compile(
    r"https://whoisds\.com//whois-database/newly-registered-domains/([A-Za-z0-9+/=]+)/nrd"
)
UA = "Mozilla/5.0 (compatible; KOOPA/0.1)"


async def fetch_nrd_domains(
    *, timeout: float = 60.0, max_domains: int = 300_000
) -> tuple[list[str], str | None]:
    headers = {"User-Agent": UA}
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            page = await client.get(NRD_PAGE, headers=headers)
            if page.status_code >= 400:
                return [], f"whoisds page HTTP {page.status_code}"
            links = _LINK.findall(page.text)
            if not links:
                today = datetime.now(UTC).date().isoformat() + ".zip"
                links = [base64.b64encode(today.encode()).decode()]
            url = f"https://whoisds.com//whois-database/newly-registered-domains/{links[0]}/nrd"
            resp = await client.get(url, headers=headers)
            if resp.status_code >= 400:
                return [], f"whoisds zip HTTP {resp.status_code}"
            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                names = zf.namelist()
                name = next((n for n in names if n.endswith(".txt")), names[0])
                text = zf.read(name).decode("utf-8", errors="ignore")
            domains = [ln.strip().lower() for ln in text.splitlines() if ln.strip()][:max_domains]
            return domains, None
    except Exception as exc:
        return [], f"{type(exc).__name__}: {exc}"
