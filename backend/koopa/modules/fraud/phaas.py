"""Marketplace PhaaS tracker feed (Classiscam/Telekopye kit domains + brand indicators)."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field

import httpx

DOMAINS_URL = (
    "https://raw.githubusercontent.com/malek-alhu/marketplace-phaas-tracker/main/feeds/domains.txt"
)
INDICATORS_URL = "https://raw.githubusercontent.com/malek-alhu/marketplace-phaas-tracker/main/docs/indicators.csv"
UA = "KOOPA/0.1 (+https://github.com/cipher-x-sudo/EDU-CTI5-KOOPA)"


@dataclass
class PhaaSFeed:
    domains: list[str] = field(default_factory=list)
    indicators: list[dict[str, str]] = field(default_factory=list)
    error: str | None = None


async def fetch_phaas_feed(*, timeout: float = 20.0) -> PhaaSFeed:
    headers = {"User-Agent": UA}
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            r1 = await client.get(DOMAINS_URL, headers=headers)
            r2 = await client.get(INDICATORS_URL, headers=headers)
        err: str | None = None
        domains: list[str] = []
        indicators: list[dict[str, str]] = []
        if r1.status_code == 200:
            domains = [
                ln.strip().lower()
                for ln in r1.text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
        else:
            err = f"domains HTTP {r1.status_code}"
        if r2.status_code == 200:
            indicators = [dict(row) for row in csv.DictReader(io.StringIO(r2.text))]
        else:
            err = (err + "; " if err else "") + f"indicators HTTP {r2.status_code}"
        return PhaaSFeed(domains, indicators, err)
    except Exception as exc:
        return PhaaSFeed([], [], f"{type(exc).__name__}: {exc}")
