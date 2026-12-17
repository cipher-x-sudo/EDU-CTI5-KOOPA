"""CLI argument builders for httpx / nuclei (rate limits, etags, templates)."""

import pytest

from koopa.modules.surface.binaries import httpx_argv, nuclei_argv
from koopa.modules.surface.settings import SurfaceSettings


def test_httpx_argv_includes_rate_limit():
    args = httpx_argv("/opt/koopa/bin/httpx", settings=SurfaceSettings(httpx_rate_limit=10))
    assert args[0].endswith("httpx")
    assert "-rl" in args
    assert args[args.index("-rl") + 1] == "10"


def test_nuclei_argv_requires_templates():
    with pytest.raises(ValueError, match="explicit -t"):
        nuclei_argv("/opt/koopa/bin/nuclei", [])


def test_nuclei_argv_rate_tags_severity_and_templates():
    settings = SurfaceSettings(
        nuclei_rate_limit=10,
        nuclei_concurrency=5,
        nuclei_bulk_size=25,
        nuclei_excluded_tags="intrusive,dos,fuzzing,brute",
        nuclei_exclude_severity="unknown",
    )
    args = nuclei_argv(
        "/opt/koopa/bin/nuclei",
        ["cves/", "ssl/"],
        settings=settings,
    )
    assert args[args.index("-rl") + 1] == "10"
    assert args[args.index("-c") + 1] == "5"
    assert args[args.index("-bs") + 1] == "25"
    assert "-etags" in args
    assert "intrusive,dos,fuzzing,brute" in args[args.index("-etags") + 1]
    assert args[args.index("-exclude-severity") + 1] == "unknown"
    # every template gets its own -t
    t_indexes = [i for i, a in enumerate(args) if a == "-t"]
    assert len(t_indexes) == 2
    assert args[t_indexes[0] + 1] == "cves/"
    assert args[t_indexes[1] + 1] == "ssl/"
