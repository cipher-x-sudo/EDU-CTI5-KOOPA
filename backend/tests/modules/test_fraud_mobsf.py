"""MobSF APK scan client + fraud API endpoint (mocked HTTP, no MobSF needed)."""

import httpx
import pytest

from koopa.modules.fraud.mobsf import (
    MobSFClient,
    MobSFError,
    MobSFNotConfigured,
    mobsf_settings,
    parse_mobsf_report,
)

REPORT = {
    "app_name": "JazzCash Clone",
    "package_name": "com.evil.jazzcash",
    "size": "6.72MB",
    "sha256": "abc123",
    "permissions": {"android.permission.INTERNET": {}, "android.permission.SMS": {}},
    "trackers": {"trackers": [{"name": "Google Analytics"}, {"name": "Facebook"}]},
    "exported_activities": ["com.evil.MainActivity"],
    "appsec": {"security_score": 31},
}


def test_parse_mobsf_report():
    scan = parse_mobsf_report(REPORT, file_name="app.apk", file_hash="deadbeef")
    assert scan.app_name == "JazzCash Clone"
    assert scan.package_name == "com.evil.jazzcash"
    assert scan.size == "6.72MB"
    assert scan.sha256 == "abc123"
    assert scan.permissions == ["android.permission.INTERNET", "android.permission.SMS"]
    assert scan.trackers == ["Facebook", "Google Analytics"]
    assert scan.exported_components == ["com.evil.MainActivity"]
    assert scan.security_score == 31


def test_parse_mobsf_report_stringified_exported_list():
    scan = parse_mobsf_report(
        {"app_name": "X", "exported_activities": "['com.x.MainActivity']"},
        file_name="a.apk",
        file_hash="h",
    )
    assert scan.exported_components == ["com.x.MainActivity"]


def test_mobsf_settings(monkeypatch):
    monkeypatch.delenv("KOOPA_MOBSF_URL", raising=False)
    monkeypatch.delenv("KOOPA_MOBSF_API_KEY", raising=False)
    with pytest.raises(MobSFNotConfigured):
        mobsf_settings()
    monkeypatch.setenv("KOOPA_MOBSF_URL", "http://mobsf:8000/")
    monkeypatch.setenv("KOOPA_MOBSF_API_KEY", "k")
    assert mobsf_settings() == ("http://mobsf:8000", "k")


async def test_mobsf_client_upload_scan():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path, request.headers.get("authorization")))
        if request.url.path == "/api/v1/upload":
            assert b"apk-bytes" in request.read()
            return httpx.Response(
                200, json={"file_name": "stored.apk", "hash": "h1", "scan_type": "apk"}
            )
        if request.url.path == "/api/v1/scan":
            body = request.read().decode()
            assert "hash=h1" in body and "file_name=stored.apk" in body
            return httpx.Response(200, json=REPORT)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        scan = await MobSFClient("http://mobsf:8000", "secret", client=client).scan_apk(
            b"apk-bytes", "x.apk"
        )
    assert scan.package_name == "com.evil.jazzcash"
    assert calls == [
        ("POST", "/api/v1/upload", "secret"),
        ("POST", "/api/v1/scan", "secret"),
    ]


async def test_mobsf_client_reports_error():
    transport = httpx.MockTransport(lambda r: httpx.Response(401, text="bad key"))
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(MobSFError, match="upload failed"):
            await MobSFClient("http://mobsf:8000", "bad", client=client).scan_apk(b"x", "x.apk")


async def test_apk_scan_endpoint_not_configured(client, monkeypatch):
    monkeypatch.delenv("KOOPA_MOBSF_URL", raising=False)
    monkeypatch.delenv("KOOPA_MOBSF_API_KEY", raising=False)
    r = await client.post("/v1/fraud/apk/scan", content=b"apk", params={"filename": "x.apk"})
    assert r.status_code == 503
    assert "MobSF is not configured" in r.json()["detail"]
