"""Subdomain takeover fingerprint matching."""

from koopa.modules.surface.takeover import load_fingerprints, match_dangling_cname


def test_github_pages_candidate():
    fps = load_fingerprints()
    m = match_dangling_cname(
        "pages.github.io",
        "There isn't a GitHub Pages site here.",
        fingerprints=fps,
    )
    assert m is not None
    assert m.provider == "GitHub Pages"
    assert m.cname_target.endswith("github.io")


def test_no_match_wrong_body():
    fps = load_fingerprints()
    assert match_dangling_cname("pages.github.io", "welcome to our site", fingerprints=fps) is None
