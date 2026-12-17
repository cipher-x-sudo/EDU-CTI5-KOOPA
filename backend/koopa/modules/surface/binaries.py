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
) -> list[str]:
    settings = get_surface_settings()
    bin_path = path or _resolve("httpx", settings.httpx_path)
    if not bin_path:
        raise FileNotFoundError("httpx binary not found")
    if not urls:
        return []
    args = [
        bin_path,
        "-json",
        "-silent",
        "-title",
        "-tech-detect",
        "-status-code",
        "-follow-redirects",
    ]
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
    templates: list[str] | None = None,
    timeout: float = 300.0,
) -> list[str]:
    settings = get_surface_settings()
    bin_path = path or _resolve("nuclei", settings.nuclei_path)
    if not bin_path:
        raise FileNotFoundError("nuclei binary not found")
    if not urls:
        return []
    args = [bin_path, "-jsonl", "-silent", "-no-color"]
    for t in templates or []:
        args.extend(["-t", t])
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
