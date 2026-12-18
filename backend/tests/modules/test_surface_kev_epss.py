"""KEV / EPSS client doubles and disk cache."""

import json
import time
from pathlib import Path

import pytest

from koopa.modules.surface.epss import FakeEpssClient
from koopa.modules.surface.kev import FakeKevClient, KevCatalog, KevClient, _cache_path
from koopa.modules.surface.settings import SurfaceSettings


async def test_fake_kev_and_epss():
    kev = await FakeKevClient(["CVE-2024-9999"]).fetch()
    assert isinstance(kev, KevCatalog)
    assert kev.in_kev("CVE-2024-9999")
    assert not kev.in_kev("CVE-1900-0001")

    epss = await FakeEpssClient({"CVE-2024-9999": 0.81}).lookup(["CVE-2024-9999", "CVE-0000-0000"])
    assert epss.get("CVE-2024-9999") == pytest.approx(0.81)
    assert epss.get("CVE-0000-0000") == 0.0


async def test_kev_disk_cache_roundtrip(tmp_path: Path):
    settings = SurfaceSettings(cache_dir=str(tmp_path), kev_cache_hours=48)
    path = _cache_path(settings)
    body = {
        "vulnerabilities": [
            {"cveID": "CVE-2025-1234", "vendorProject": "Test"},
        ]
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body), encoding="utf-8")
    client = KevClient(settings)
    assert client._stale(path) is False
    cat = client._load_disk(path)
    assert cat is not None and cat.in_kev("CVE-2025-1234")


async def test_kev_stale_when_old(tmp_path: Path):
    settings = SurfaceSettings(cache_dir=str(tmp_path), kev_cache_hours=1)
    path = _cache_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    old = time.time() - 7200
    Path(path).touch()
    import os

    os.utime(path, (old, old))
    client = KevClient(settings)
    assert client._stale(path) is True


def test_default_cache_dir_is_absolute_user_cache(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("KOOPA_SURFACE_CACHE_DIR", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert SurfaceSettings().cache_dir == str(tmp_path / "koopa" / "surface")
    monkeypatch.delenv("XDG_CACHE_HOME")
    assert Path(SurfaceSettings().cache_dir).is_absolute()
