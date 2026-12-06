# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright==1.65.3"]
# ///
"""Exercise a generated Pages site through Chromium and a local HTTP server."""

import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright

root = Path(sys.argv[1]).resolve()
with ThreadingHTTPServer(
    ("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=root)
) as server:
    Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{server.server_port}"
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.emulate_media(reduced_motion="reduce", color_scheme="dark")
        page.goto(origin)
        expect(page.locator(".redaction .mask")).to_be_visible()
        expect(page.locator(".sample-token")).to_be_hidden()
        expect(page.locator(".readings dt")).to_have_count(3)
        for width in (390, 768, 1280):
            page.set_viewport_size({"width": width, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        for route in ("hushbench", "hushbench/http", "hushbench/precision"):
            page.goto(f"{origin}/{route}/")
            assert (
                page.locator("body").evaluate("body => getComputedStyle(body).backgroundColor")
                == "rgb(25, 23, 21)"
            )
            expect(
                page.get_by_role("navigation", name="Report sections").get_by_text("Raw JSON")
            ).to_have_count(0)
            expect(page.locator("#run-details").get_by_text("Raw JSON")).to_have_attribute(
                "href", "results.json"
            )
            page.get_by_role("link", name="Hushfang home").click()
            expect(page).to_have_url(origin + "/")
        page.goto(origin + "/hushbench/#cases")
        page.locator("#category-trigger").focus()
        page.keyboard.press("ArrowDown")
        page.keyboard.press("End")
        page.keyboard.press("Enter")
        expect(page.locator("#category-trigger")).to_contain_text("wallet")
        page.locator("#exposed-trigger").click()
        page.keyboard.press("Escape")
        expect(page.locator("#exposed-trigger")).to_be_focused()
        page.locator("#category-trigger").click()
        page.get_by_role("menuitemradio", name="All categories").click()
        page.locator("#query").fill("password-field-json-unregistered")
        expect(page.locator("#count")).to_have_text("1 case")
        for width in (390, 768):
            page.set_viewport_size({"width": width, "height": 844})
            page.locator("#exposed-trigger").click()
            expect(page.get_by_role("menu", name="Visible canaries")).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.get_by_role("menuitemradio", name="stdlib", exact=True).click()
        page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=origin)
        page.goto(origin + "/docs/")
        for method, command in (
            ("pip", "python -m pip install hushfang"),
            ("uv", "uv add hushfang"),
            ("PyPI", "https://pypi.org/simple"),
        ):
            page.get_by_role("tab", name=method, exact=True).click()
            panel = page.get_by_role("tabpanel", name=method, exact=True)
            expect(panel.locator("pre")).to_contain_text(command)
            panel.get_by_role("button", name="Copy snippet").click()
            expect(panel.get_by_role("status")).to_have_text("Copied to clipboard.")
            assert (
                page.evaluate("navigator.clipboard.readText()")
                == panel.locator("pre").text_content()
            )
        assert page.locator(".codehilite .kn").count() > 0
        page.get_by_role("link", name="field-only logging", exact=True).last.click()
        expect(page.get_by_role("heading", level=1)).to_have_text(
            "Logging without a runtime registry"
        )
        assert not errors, errors
        browser.close()
    server.shutdown()
