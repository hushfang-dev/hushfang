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
        main_nav = page.get_by_role("navigation", name="Main")

        def nav_links():
            families = page.evaluate("""async () => {
                const fonts = await document.fonts.ready;
                return [...fonts].filter(font => font.status === 'loaded').map(font => font.family);
            }""")
            assert {name.strip('"') for name in families} == {"IBM Plex Sans", "IBM Plex Mono"}
            return main_nav.locator("a").evaluate_all(
                "links => links.map(a => [a.textContent, a.href, a.offsetWidth, a.offsetHeight, getComputedStyle(a).color, a.ariaCurrent === 'page'])"
            )

        current_colors = set()

        def same_menu(seen, expected):
            # The current section is tinted, so only its colour may differ; sizes never do.
            assert [link[:4] for link in seen] == [link[:4] for link in expected]
            for link, base in zip(seen, expected, strict=True):
                if link[5]:
                    current_colors.add(link[4])
                elif not base[5]:
                    assert link[4] == base[4]
            assert len(current_colors) <= 1

        for width in (390, 768, 1280):
            page.set_viewport_size({"width": width, "height": 844})
            page.goto(origin)
            links = nav_links()
            height = page.locator(".site-head").bounding_box()["height"]
            for route in (
                "docs/",
                "examples/",
                "examples/requests/",
                "hushbench/",
                "hushbench/http/",
                "hushbench/precision/",
            ):
                page.goto(f"{origin}/{route}")
                same_menu(nav_links(), links)
                assert page.locator(".site-head").bounding_box()["height"] == height
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            expect(main_nav.get_by_role("link", name="Hushbench")).to_have_attribute(
                "aria-current", "page"
            )
            page.get_by_role("link", name="Hushbench reports").click()
            expect(page).to_have_url(origin + "/hushbench/")
            page.get_by_role("navigation", name="Report sections").get_by_text("Cases").click()
            expect(page).to_have_url(origin + "/hushbench/#cases")
        page.goto(origin + "/docs/reference/library-compatibility/")
        tables = page.locator(".table-wrap").filter(has=page.get_by_role("table"))
        expect(tables).to_have_count(8)
        for width in (320, 390, 430, 820, 1280):
            page.set_viewport_size({"width": width, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            for table in tables.all():
                expect(table.get_by_role("columnheader")).to_have_count(3)
                assert table.evaluate("el => el.scrollWidth <= el.clientWidth")
                row = table.get_by_role("row").nth(1)
                label = row.get_by_role("rowheader").bounding_box()
                result = row.get_by_role("cell").last.bounding_box()
                if width <= 430 or width == 820:
                    assert result["y"] >= label["y"] + label["height"]
                else:
                    assert result["x"] >= label["x"] + label["width"]
        page.set_viewport_size({"width": 390, "height": 844})
        page.get_by_text("Jump to a section", exact=True).click()
        section_link = page.get_by_role("navigation", name="On this page").get_by_role(
            "link", name="Databases", exact=True
        )
        assert section_link.bounding_box()["height"] >= 44
        section_link.click()
        expect(page).to_have_url(origin + "/docs/reference/library-compatibility/#databases")
        expect(page.locator("#databases")).to_be_in_viewport()
        source_link = page.get_by_role("link", name="Test source · test_databases.py")
        assert source_link.bounding_box()["height"] >= 44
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
        expect(page.locator("#category-trigger")).to_contain_text("unregistered")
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
        page.goto(origin + "/docs/")
        page.set_viewport_size({"width": 390, "height": 844})
        menu = page.locator(".guide-menu")
        expect(menu.locator("nav")).to_be_hidden()
        menu.get_by_text("Browse documentation").click()
        guide_nav = page.get_by_role("navigation", name="Documentation guides")
        for width in (320, 390):
            page.set_viewport_size({"width": width, "height": 844})
            expect(guide_nav).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        expect(guide_nav.locator(".guide-section")).to_have_text(
            ["Get started", "How-to guides", "Concepts", "Reference", "Examples"]
        )
        how_to = guide_nav.locator(".guide-group").filter(has_text="How-to guides")
        expect(how_to.locator(".guide-subgroup")).to_have_text(
            ["Logging", "Client libraries", "Secrets and errors", "Verify"]
        )
        how_to.get_by_role("link", name="Databases").click()
        expect(page.get_by_role("heading", level=1)).to_have_text("Databases")
        expect(page.locator(".example")).to_have_count(6)
        expect(page.locator(".example .output").first).to_contain_text("***")
        page.set_viewport_size({"width": 1280, "height": 844})
        expect(guide_nav.locator('[aria-current="page"]')).to_have_text("Databases")
        expect(page.get_by_role("navigation", name="On this page")).to_be_visible()
        pager = page.get_by_role("navigation", name="Previous and next page")
        pager.get_by_role("link", name="Next Cloud SDKs").click()
        expect(page).to_have_url(origin + "/docs/how-to/cloud-sdks/")
        page.locator(".example-links").first.get_by_role(
            "link", name="Full output and download"
        ).click()
        expect(page).to_have_url(origin + "/examples/boto3/")
        expect(page.locator("pre.output")).to_contain_text("x-amz-security-token:***")
        page.goto(origin + "/docs/design/")
        expect(page).to_have_url(origin + "/docs/concepts/logging-design/")
        page.goto(origin + "/httpx/")
        expect(page).to_have_url(origin + "/examples/httpx-failure/")
        guide_nav.get_by_role("link", name="Reveal boundaries").click()
        expect(page).to_have_url(origin + "/docs/how-to/reveal-boundaries/")
        page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=origin)
        page.goto(origin + "/docs/get-started/installation/")
        for method, command in (
            ("pip", "python -m pip install hushfang"),
            ("uv", "uv add hushfang"),
            ("PyPI", "https://pypi.org/simple"),
        ):
            page.get_by_role("tab", name=method, exact=True).click()
            panel = page.get_by_role("tabpanel", name=method, exact=True)
            expect(panel.locator("pre")).to_contain_text(command)
            copy = panel.get_by_role("button", name="Copy snippet")
            expect(copy).to_have_text("")
            copy.focus()
            page.keyboard.press("Enter")
            expect(copy).to_have_attribute("data-state", "copied")
            expect(panel.get_by_role("status")).to_have_text("Copied to clipboard.")
            assert (
                page.evaluate("navigator.clipboard.readText()")
                == panel.locator("pre").text_content()
            )
        page.evaluate("""Object.defineProperty(navigator.clipboard, 'writeText', {
            configurable: true, value: async () => { throw new Error('Clipboard unavailable'); }
        })""")
        copy.press("Enter")
        expect(copy).to_have_attribute("data-state", "selected")
        expect(panel.get_by_role("status")).to_have_text("Text selected. Use your copy shortcut.")
        assert page.evaluate("getSelection().toString()") == panel.locator("pre").text_content()
        assert page.locator(".codehilite .kn").count() > 0
        page.goto(origin + "/docs/get-started/quickstart/")
        expect(page.locator(".output-label").first).to_have_text("Output")
        trail = page.get_by_role("navigation", name="Breadcrumb")
        trail.get_by_role("link", name="Get started").click()
        expect(page.get_by_role("heading", level=1)).to_have_text("Get started")
        trail.get_by_role("link", name="Documentation").click()
        expect(page).to_have_url(origin + "/docs/")
        trail.get_by_role("link", name="Hushfang").click()
        expect(page).to_have_url(origin + "/")

        toggle = page.get_by_role("button", name="Dark theme")
        expect(toggle).to_have_attribute("aria-pressed", "true")
        toggle.press("Enter")
        expect(toggle).to_have_attribute("aria-pressed", "false")
        page.goto(origin + "/hushbench/http/")
        expect(page.locator("body")).to_have_css("background-color", "rgb(250, 248, 242)")
        trail.get_by_role("link", name="Hushbench").click()
        expect(page).to_have_url(origin + "/hushbench/")
        page.emulate_media(color_scheme="light")
        toggle.click()
        page.reload()
        expect(page.locator("body")).to_have_css("background-color", "rgb(25, 23, 21)")
        for width in (320, 390, 1440):
            page.set_viewport_size({"width": width, "height": 844})
            title = page.locator(".mast h1").bounding_box()
            snake = page.get_by_role("link", name="Hushbench reports").bounding_box()
            assert title["x"] + title["width"] <= snake["x"]
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        split_names = """() => [...document.querySelectorAll(
            ".article table :is(td, th) code:not(.compatibility-table code)")]
            .filter(code => !/\\s/.test(code.textContent))
            .filter(code => [...code.getClientRects()].filter(r => r.width).length > 1)
            .map(code => code.textContent)"""
        table_pages = sorted(
            "/" + path.parent.relative_to(root).as_posix() + "/"
            for path in root.glob("docs/**/index.html")
            if "<table" in path.read_text(encoding="utf-8")
        )
        assert "/docs/reference/registry/" in table_pages
        for width in (320, 390, 820, 1280, 1728):
            page.set_viewport_size({"width": width, "height": 844})
            for path in table_pages:
                page.goto(origin + path)
                assert not page.evaluate(split_names), (width, path)
                fits = page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert fits, (width, path)
        assert not errors, errors
        browser.close()
    server.shutdown()
