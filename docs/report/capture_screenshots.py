"""Capture dashboard screenshots for the Phase-2 report (offline Demo Bank seed).

Usage (from repo root, API on :8000):
  backend\\.venv\\Scripts\\python docs\\report\\capture_screenshots.py --key <api-key>
"""

from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

PAGES = [
    ("findings", "01-findings.png"),
    ("alerts", "02-alerts.png"),
    ("takedowns", "03-takedowns.png"),
    ("sharing", "04-sharing.png"),
    ("collectors", "05-collectors.png"),
    ("graph", "06-graph.png"),
    ("identity", "07-identity.png"),
    ("darkweb", "08-darkweb.png"),
    ("surface", "09-surface.png"),
]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8000/app/")
    parser.add_argument("--key", required=True)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "img",
    )
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.goto(args.base, wait_until="networkidle")
        # Sign in through the login form (localStorage alone does not call start()).
        page.fill("#key", args.key)
        page.click("button[type=submit]")
        page.wait_for_selector(".shell", timeout=20000)
        page.wait_for_timeout(800)
        for route, filename in PAGES:
            page.goto(f"{args.base}#/{route}", wait_until="networkidle")
            page.wait_for_selector("#page", timeout=15000)
            page.wait_for_timeout(1500)
            dest = args.out / filename
            page.screenshot(path=str(dest), full_page=False)
            print(f"wrote {dest} ({dest.stat().st_size} bytes)")
        browser.close()


if __name__ == "__main__":
    main()
