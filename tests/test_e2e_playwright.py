"""End-to-end Playwright smoke suite (skipped automatically if Playwright browsers are not installed)."""
from __future__ import annotations

import pytest

playwright = pytest.importorskip("playwright.sync_api")


def test_e2e_placeholder_note():
    """Run full browser E2E checks against a live server with:

    1. python seed_demo.py
    2. python app.py (in another terminal)
    3. set TV_E2E_URL=http://127.0.0.1:5000
    4. pytest tests/test_e2e_playwright.py
    """
    import os

    base_url = os.getenv("TV_E2E_URL")
    if not base_url:
        pytest.skip("Set TV_E2E_URL to run live Playwright browser E2E tests.")

    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()
        page.goto(f"{base_url}/auth/login")
        page.fill('input[name="email"]', "admin@threatvision.local")
        page.fill('input[name="password"]', "ThreatVision!2026")
        page.click('button[type="submit"]')
        page.wait_for_url("**/overview")

        for nav_href in ["/map", "/news", "/malware", "/breaches", "/cves", "/actors", "/phishing", "/analytics", "/ai", "/notifications", "/reports", "/settings", "/profile"]:
            page.click(f'a.tv-nav-link[href="{nav_href}"]')
            page.wait_for_url(f"**{nav_href}")
            assert page.locator(".tv-page-title").is_visible()

        # Language switch + RTL check
        page.select_option("#tv-lang-select", "ar")
        page.wait_for_load_state("networkidle")
        assert page.locator("html").get_attribute("dir") == "rtl"
        page.select_option("#tv-lang-select", "en")
        browser.close()
