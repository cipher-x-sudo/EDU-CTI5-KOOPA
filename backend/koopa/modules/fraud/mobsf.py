"""Optional MobSF REST client for APK static analysis.

MobSF (https://github.com/MobSF/Mobile-Security-Framework-MobSF, GPL-3.0) runs as a
separate service; KOOPA only talks to its REST API over HTTP. Configure with
``KOOPA_MOBSF_URL`` and ``KOOPA_MOBSF_API_KEY``.
"""

from __future__ import annotations

import ast
import json
import os
from dataclasses import dataclass, field
from typing import Any

import httpx


class MobSFError(RuntimeError):
    pass


class MobSFNotConfigured(MobSFError):
    pass


def mobsf_settings() -> tuple[str, str]:
    url = os.environ.get("KOOPA_MOBSF_URL", "").strip().rstrip("/")
    key = os.environ.get("KOOPA_MOBSF_API_KEY", "").strip()
    if not url or not key:
        raise MobSFNotConfigured(
            "MobSF is not configured: set KOOPA_MOBSF_URL and KOOPA_MOBSF_API_KEY"
        )
    return url, key


@dataclass
class ApkScan:
    file_name: str
    hash: str
    app_name: str | None = None
    package_name: str | None = None
    sha256: str | None = None
    size: str | None = None
    permissions: list[str] = field(default_factory=list)
    trackers: list[str] = field(default_factory=list)
    exported_components: list[str] = field(default_factory=list)
    security_score: Any = None
    report: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "file_name": self.file_name,
            "hash": self.hash,
            "app_name": self.app_name,
            "package_name": self.package_name,
            "sha256": self.sha256,
            "size": self.size,
            "permissions": self.permissions,
            "trackers": self.trackers,
            "exported_components": self.exported_components,
            "security_score": self.security_score,
        }


def _as_str_list(value: Any) -> list[str]:
    """MobSF returns some list fields either as lists or as stringified lists."""
    if isinstance(value, list):
        return [str(x) for x in value[:50]]
    if isinstance(value, str) and value.strip().startswith("["):
        for parse in (json.loads, ast.literal_eval):
            try:
                parsed = parse(value)
            except (ValueError, SyntaxError, TypeError):
                continue
            if isinstance(parsed, list):
                return [str(x) for x in parsed[:50]]
    return []


def parse_mobsf_report(report: dict[str, Any], *, file_name: str, file_hash: str) -> ApkScan:
    """Extract the summary fields we need from MobSF's (large) scan JSON."""
    permissions = report.get("permissions")
    perm_names = sorted(str(k) for k in permissions) if isinstance(permissions, dict) else []
    trackers_raw = report.get("trackers")
    tracker_names: list[str] = []
    if isinstance(trackers_raw, dict):
        for item in trackers_raw.get("trackers") or []:
            if isinstance(item, dict) and item.get("name"):
                tracker_names.append(str(item["name"]))
            elif isinstance(item, str):
                tracker_names.append(item)
    exported: list[str] = []
    for key in (
        "exported_activities",
        "exported_services",
        "exported_receivers",
        "exported_providers",
    ):
        exported.extend(_as_str_list(report.get(key)))
    appsec = report.get("appsec")
    score = appsec.get("security_score") if isinstance(appsec, dict) else None
    size = report.get("size")
    return ApkScan(
        file_name=file_name,
        hash=file_hash,
        app_name=str(report["app_name"]) if report.get("app_name") else None,
        package_name=str(report["package_name"]) if report.get("package_name") else None,
        sha256=str(report.get("sha256") or file_hash),
        size=str(size) if size is not None else None,
        permissions=perm_names,
        trackers=sorted(set(tracker_names)),
        exported_components=exported,
        security_score=score,
    )


class MobSFClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 300.0,
        client: httpx.AsyncClient | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._client = client

    async def scan_apk(self, content: bytes, filename: str) -> ApkScan:
        headers = {"Authorization": self.api_key}
        own = self._client is None
        client = self._client or httpx.AsyncClient(timeout=self.timeout)
        try:
            up = await client.post(
                f"{self.base_url}/api/v1/upload",
                headers=headers,
                files={"file": (filename, content, "application/vnd.android.package-archive")},
            )
            if up.status_code >= 400:
                raise MobSFError(f"MobSF upload failed: HTTP {up.status_code} {up.text[:200]}")
            upload = up.json()
            file_name = str(upload.get("file_name") or "")
            file_hash = str(upload.get("hash") or "")
            scan_type = str(upload.get("scan_type") or "apk")
            if not file_name or not file_hash:
                raise MobSFError(f"MobSF upload returned no file/hash: {upload}")
            sc = await client.post(
                f"{self.base_url}/api/v1/scan",
                headers=headers,
                data={"hash": file_hash, "file_name": file_name, "scan_type": scan_type},
            )
            if sc.status_code >= 400:
                raise MobSFError(f"MobSF scan failed: HTTP {sc.status_code} {sc.text[:200]}")
            report = sc.json()
        except httpx.HTTPError as exc:
            raise MobSFError(f"MobSF request failed: {type(exc).__name__}: {exc}") from exc
        finally:
            if own:
                await client.aclose()
        if not isinstance(report, dict):
            raise MobSFError("MobSF scan returned unexpected JSON")
        return parse_mobsf_report(report, file_name=file_name, file_hash=file_hash)
