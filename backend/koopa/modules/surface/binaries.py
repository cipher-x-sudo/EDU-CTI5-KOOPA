"""Locate ProjectDiscovery Go binaries and read versions."""

from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass
from typing import Any

from koopa.modules.surface.settings import SurfaceSettings, get_surface_settings


@dataclass
class BinaryInfo:
    name: str
    path: str | None
    version: str | None


async def _version(path: str) -> str | None:
    try:
        proc = await asyncio.create_subprocess_exec(
            path,
            "-version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        text = (out or b"").decode("utf-8", errors="replace").strip().splitlines()
        return text[0][:120] if text else None
    except Exception:
        return None


def _resolve(name: str, configured: str) -> str | None:
    if configured and shutil.which(configured):
        return configured
    return shutil.which(name)


async def probe_binaries(settings: SurfaceSettings | None = None) -> dict[str, Any]:
    settings = settings or get_surface_settings()
    items: list[BinaryInfo] = []
    for key, env_name in (
        ("subfinder", settings.subfinder_path),
        ("httpx", settings.httpx_path),
        ("nuclei", settings.nuclei_path),
    ):
        path = _resolve(key, env_name)
        ver = await _version(path) if path else None
        items.append(BinaryInfo(key, path, ver))
    return {
        b.name: {"found": b.path is not None, "path": b.path, "version": b.version} for b in items
    }


def httpx_argv(
    bin_path: str,
    *,
    rate_limit: int | None = None,
    settings: SurfaceSettings | None = None,
) -> list[str]:
    """Build httpx CLI args (no URLs; those go on stdin)."""
    settings = settings or get_surface_settings()
    rl = settings.httpx_rate_limit if rate_limit is None else rate_limit
    return [
        bin_path,
        "-json",
        "-silent",
        "-title",
        "-tech-detect",
        "-status-code",
        "-follow-redirects",
        "-rl",
        str(rl),
    ]


def nuclei_argv(
    bin_path: str,
    templates: list[str],
    *,
    excluded_tags: list[str] | None = None,
    exclude_severity: str | None = None,
    rate_limit: int | None = None,
    concurrency: int | None = None,
    bulk_size: int | None = None,
    settings: SurfaceSettings | None = None,
) -> list[str]:
    """Build nuclei CLI args. Requires a non-empty ``templates`` list (``-t``)."""
    if not templates:
        raise ValueError("nuclei refuses to run without explicit -t templates")
    settings = settings or get_surface_settings()
    tags = excluded_tags
    if tags is None:
        tags = [t.strip() for t in settings.nuclei_excluded_tags.split(",") if t.strip()]
    sev = settings.nuclei_exclude_severity if exclude_severity is None else exclude_severity
    rl = settings.nuclei_rate_limit if rate_limit is None else rate_limit
    conc = settings.nuclei_concurrency if concurrency is None else concurrency
    bs = settings.nuclei_bulk_size if bulk_size is None else bulk_size
    args = [
        bin_path,
        "-jsonl",
        "-silent",
        "-no-color",
        "-rl",
        str(rl),
        "-c",
        str(conc),
        "-bs",
        str(bs),
    ]
    if tags:
        args.extend(["-etags", ",".join(tags)])
    if sev:
        args.extend(["-exclude-severity", sev])
    for t in templates:
        args.extend(["-t", t])
    return args


async def run_subfinder(
    domain: str,
    *,
    path: str | None = None,
    passive: bool = True,
    timeout: float = 120.0,
) -> list[str]:
    settings = get_surface_settings()
    bin_path = path or _resolve("subfinder", settings.subfinder_path)
    if not bin_path:
        raise FileNotFoundError("subfinder binary not found")
    args = [bin_path, "-d", domain, "-silent", "-json"]
    if passive:
        args.append("-passive")
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        raise
    hosts: list[str] = []
    for line in (out or b"").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            import json

            row = json.loads(line)
            h = str(row.get("host") or row.get("domain") or "").lower()
        except json.JSONDecodeError:
            h = line.decode("utf-8", errors="replace").lower()
        if h and h not in hosts:
            hosts.append(h)
    return hosts


async def run_httpx(
    urls: list[str],
    *,
    path: str | None = None,
    timeout: float = 180.0,
    rate_limit: int | None = None,
) -> list[str]:
    settings = get_surface_settings()
    bin_path = path or _resolve("httpx", settings.httpx_path)
    if not bin_path:
        raise FileNotFoundError("httpx binary not found")
    if not urls:
        return []
    args = httpx_argv(bin_path, rate_limit=rate_limit, settings=settings)
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    payload = "\n".join(urls).encode()
    try:
        out, _ = await asyncio.wait_for(proc.communicate(payload), timeout=timeout)
    except TimeoutError:
        proc.kill()
        raise
    return [ln.decode("utf-8", errors="replace") for ln in (out or b"").splitlines() if ln.strip()]


async def run_nuclei(
    urls: list[str],
    *,
    path: str | None = None,
    templates: list[str],
    excluded_tags: list[str] | None = None,
    timeout: float = 300.0,
) -> list[str]:
    settings = get_surface_settings()
    bin_path = path or _resolve("nuclei", settings.nuclei_path)
    if not bin_path:
        raise FileNotFoundError("nuclei binary not found")
    if not urls:
        return []
    args = nuclei_argv(
        bin_path,
        templates,
        excluded_tags=excluded_tags,
        settings=settings,
    )
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    payload = "\n".join(urls).encode()
    try:
        out, _ = await asyncio.wait_for(proc.communicate(payload), timeout=timeout)
    except TimeoutError:
        proc.kill()
        raise
    return [ln.decode("utf-8", errors="replace") for ln in (out or b"").splitlines() if ln.strip()]
