# /// script
# requires-python = ">=3.11"
# dependencies = ["Markdown==3.8.2", "Pygments==2.21.0"]
# ///
"""Build relocatable static pages from the repository and measured Hushbench output."""

import argparse
import json
import posixpath
import re
import shutil
import sys
from html import escape, unescape
from pathlib import Path
from urllib.parse import urlsplit

import markdown
from markdown.treeprocessors import Treeprocessor
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import PythonLexer

# Use the report renderer from this checkout, including when running as a standalone uv script.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmark"))
from hushbench.report import breadcrumbs, html_report, site_header  # noqa: E402

REPO = "https://github.com/yupasik/hushfang"
GUIDE_GROUPS = {
    "Getting started": (
        ("README.md", "docs/", "Install and run"),
        ("docs/field-masking.md", "docs/fields/", "Field-only logging"),
        ("docs/integrations.md", "docs/logging-libraries/", "Logging libraries"),
        ("examples/httpx_failure.py", "httpx/", "An HTTPX failure"),
    ),
    "Advanced usage": (
        ("docs/secret-handling.md", "docs/secrets/", "Secret types"),
        ("docs/library-compatibility.md", "docs/libraries/", "Library compatibility"),
        ("docs/runtime-registry.md", "docs/registry/", "Runtime registry"),
        ("benchmark/LATENCY.md", "docs/latency/", "Registry latency"),
    ),
    "In your project": (
        (
            "integrations/ast-grep/README.md",
            "docs/reveal-policy/",
            "Reveal boundaries with ast-grep",
        ),
        ("docs/project-quality-gate.md", "docs/quality-gate/", "Pull request quality gate"),
    ),
    "About Hushfang": (
        ("docs/design-principles.md", "docs/design/", "Design principles"),
        ("benchmark/SOURCES.md", "docs/data/", "Test data"),
        ("docs/roadmap.md", "docs/roadmap/", "Roadmap"),
    ),
}
DOCS = {
    source: (route, label)
    for guides in GUIDE_GROUPS.values()
    for source, route, label in guides
    if source.endswith(".md")
}
URLS = {name: page for name, (page, _) in DOCS.items()} | {
    "examples/httpx_failure.py": "httpx/",
    "benchmark/RUNTIMES.md": "hushbench/",
    "docs/secret-lifecycle.svg": "assets/secret-lifecycle.svg",
    "docs/registry-flow.svg": "assets/registry-flow.svg",
}


def site_link(page, destination):
    path = posixpath.relpath(destination or ".", page or ".")
    return path.rstrip("/") + "/" if destination.endswith("/") or not destination else path


def anchor(href, label, active=False):
    current = ' aria-current="page"' if active else ""
    return f'<a href="{escape(href, quote=True)}"{current}>{escape(label)}</a>'


def page_html(page, title, content):
    def local(dest):
        return site_link(page, dest)

    brand = f'<a class="brand" href="{local("")}"><img src="{local("assets/snake.png")}" alt="">Hushfang</a>'
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark">
<title>{escape(title)} · Hushfang</title><link rel="icon" href="{local("assets/snake.png")}">
<script src="{local("assets/theme.js")}"></script><link rel="stylesheet" href="{local("assets/fonts/plex.css")}"><link rel="stylesheet" href="{local("assets/theme.css")}"><link rel="stylesheet" href="{local("assets/style.css")}"><link rel="stylesheet" href="{local("assets/snippets.css")}">
<link rel="stylesheet" href="{local("assets/navigation.css")}">
<script defer src="{local("assets/tabs.js")}"></script><script defer src="{local("assets/snippets.js")}"></script></head><body>
{site_header(local(""), local("assets/snake.png"), page.partition("/")[0])}
<main id="main" class="wrap">{content}</main><footer><div class="wrap">{brand}
<nav aria-label="Project">{anchor("https://pypi.org/project/hushfang/", "PyPI")}{anchor(REPO, "Source on GitHub")}</nav></div></footer></body></html>'''


def group_page(group):
    return "docs/" + group.lower().replace(" ", "-") + "/"


def doc_html(page, heading, article):
    sections = []
    current_group = ""
    for group, guides in GUIDE_GROUPS.items():
        links = "".join(
            f"<li>{anchor(site_link(page, route), label, page == route)}</li>"
            for _, route, label in guides
        )
        if any(route == page for _, route, _ in guides):
            current_group = group
        group_link = anchor(site_link(page, group_page(group)), group, page == group_page(group))
        sections.append(f'<div class="guide-group"><p>{group_link}</p><ul>{links}</ul></div>')
    parents = [("Hushfang", site_link(page, ""))]
    if page != "docs/":
        parents.append(("Documentation", site_link(page, "docs/")))
        if current_group:
            parents.append((current_group, site_link(page, group_page(current_group))))
    trail = breadcrumbs(parents, "Documentation" if page == "docs/" else heading)
    return page_html(
        page,
        heading,
        f"""<div class="layout"><aside class="side"><details class="guide-menu" open>
<summary>Browse documentation</summary><nav aria-label="Documentation guides">{"".join(sections)}</nav>
</details></aside><article class="article">{trail}{article}</article></div>""",
    )


class CompatibilityTables(Treeprocessor):
    """Keep header associations when the matrix rows stack on narrow screens."""

    def run(self, root):
        for table in root.iter("table"):
            headers = table.findall("thead/tr/th")
            if not headers:
                continue
            classes = "compatibility-table"
            if headers[0].text == "Library":
                classes += " library-matrix"
            table.set("class", classes)
            table.set("role", "table")
            for group in table:
                group.set("role", "rowgroup")
                for row in group:
                    row.set("role", "row")
                    for index, cell in enumerate(row):
                        if group.tag == "thead":
                            cell.attrib.update(scope="col", role="columnheader")
                        elif index == 0:
                            cell.tag = "th"
                            cell.attrib.update(scope="row", role="rowheader")
                        else:
                            cell.set("role", "cell")
                            cell.set("data-label", headers[index].text)


def render_md(source, page, text, revision):
    compatibility = source == "docs/library-compatibility.md"
    renderer = markdown.Markdown(
        extensions=["fenced_code", "tables", "toc", "sane_lists", "codehilite"],
        extension_configs={
            "codehilite": {"guess_lang": False},
            "toc": {"toc_depth": "2-3" if compatibility else "1-6"},
        },
    )

    if compatibility:
        renderer.treeprocessors.register(CompatibilityTables(renderer), "compatibility-tables", 5)
    body = renderer.convert(text)
    if compatibility:
        contents = (
            '<details class="guide-contents"><summary>Jump to a section</summary>'
            f'<nav aria-label="On this page">{renderer.toc}</nav></details>'
        )
        body = body.replace("<h2 ", contents + "<h2 ", 1)

    def rewrite(match):
        attr, target = match.groups()
        url = urlsplit(unescape(target))
        if url.scheme or url.netloc or not url.path or url.path.startswith("/"):
            return match.group()
        name = posixpath.normpath(posixpath.join(posixpath.dirname(source), url.path))
        if name in URLS:
            destination = site_link(page, URLS[name])
        else:
            dest = ROOT / name
            if not dest.exists():
                raise ValueError(f"Missing target in {source}: {name}")
            kind = "tree" if dest.is_dir() else "blob"
            destination = f"{REPO}/{kind}/{revision}/{name}"
        if url.fragment:
            destination += "#" + url.fragment
        return f'{attr}="{escape(destination, quote=True)}"'

    body = re.sub(r'\b(href|src)="([^"]*)"', rewrite, body)
    return re.sub(r"<table\b", '<div class="table-wrap"><table', body).replace(
        "</table>", "</table></div>"
    )


def installation(version):
    methods = (
        ("pip", "Install into the active Python environment.", "python -m pip install hushfang"),
        ("uv", "Add Hushfang to your project and update its lockfile.", "uv add hushfang"),
        (
            "PyPI",
            anchor("https://pypi.org/project/hushfang/", "View Hushfang on PyPI")
            + " or install this version from the official index.",
            f"python -m pip install --index-url https://pypi.org/simple hushfang=={version}",
        ),
    )
    panels = "".join(
        f'<div id="install-{name.lower()}" data-method="{name}"><h3>{name}</h3><p>{description}</p>'
        f"<pre><code>{escape(command)}</code></pre></div>"
        for name, description, command in methods
    )
    return (
        '<p>Hushfang supports Python 3.11 and later. Both pip and uv use PyPI by default.</p><div class="install-tabs">'
        + panels
        + "</div>"
    )


def home(report, http):
    totals = report["results"]["hushfang"]["totals"]
    measures = (
        ("Exact log lines", totals["exact"], totals["records"]),
        ("Records with a visible secret", totals["observed_leaks"], totals["sensitive_records"]),
        ("Public controls intact", totals["public_controls_intact"], totals["public_controls"]),
    )
    readings = "".join(
        f"<div><dt>{label}</dt><dd>{count}<small> / {total}</small></dd></div>"
        for label, count, total in measures
    )
    return page_html(
        "",
        "Secret redaction for Python logs",
        f"""
<section class="hero" aria-labelledby="home-title">
<div><p class="eyebrow">Python logging</p>
<h1 id="home-title">Keep the traceback.<br>Mask the credential.</h1>
<p class="lead">When a client repeats an API key in a failed request, keep the status, request ID and traceback in the log. Hushfang masks the credential at the handler.</p>
<div class="actions"><a class="button" href="docs/">Get started →</a><a class="arrow" href="httpx/">Follow an HTTPX failure</a></div></div>
<figure class="plate"><img src="assets/paper.jpg" width="680" height="453" alt="">
<figcaption><span class="caption-label">Example handler output</span>
<samp>request=r-17 &nbsp;status=403<br>Authorization: Bearer <span class="redaction"><span aria-hidden="true" class="sample-token">demo-token</span><span class="mask">***</span></span></samp>
</figcaption></figure></section>
<section class="feature" aria-labelledby="results-title"><div class="section-heading"><div>
<p class="eyebrow"><a href="hushbench/">Hushbench runtime comparison</a></p><h2 id="results-title">What survives the log?</h2></div>
<a class="arrow" href="hushbench/">Explore the report →</a></div>
<dl class="readings">{readings}</dl>
<p class="measure-note">Default Hushfang settings · Shared text corpus · {len(report["results"])} configurations tested. Inspect the inputs, expected lines and actual output in the report.</p></section>
<section class="reading-list" aria-labelledby="guides-title"><h2 id="guides-title">Field guides</h2>
<a href="docs/fields/"><h3>Mask by field name</h3><p>Redact selected fields when the event still carries its structure.</p></a>
<a href="docs/registry/"><h3>Follow a registered secret</h3><p>Trace a credential from settings to an SDK diagnostic.</p></a>
<a href="docs/reveal-policy/"><h3>Set reveal boundaries with ast-grep</h3><p>Choose which Python modules can unwrap a credential.</p></a>
<a href="hushbench/http/"><h3>Inspect URL and header cases</h3><p>Compare userinfo, tokens and headers across {len(http["corpus"])} HTTP events.</p></a></section>""",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--httpx-log", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        parser.error("revision must be a full Git commit SHA")
    dest = args.output

    def write(page, document):
        folder = dest / page
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "index.html").write_text(document, encoding="utf-8")

    assets = dest / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    for source, name in [
        ("website/tabs.js", "tabs.js"),
        ("benchmark/hushbench/theme.js", "theme.js"),
        ("benchmark/hushbench/snippets.js", "snippets.js"),
        ("benchmark/hushbench/snippets.css", "snippets.css"),
        ("website/style.css", "style.css"),
        ("benchmark/hushbench/theme.css", "theme.css"),
        ("benchmark/hushbench/navigation.css", "navigation.css"),
        ("benchmark/hushbench/hushfang-icon.png", "snake.png"),
        ("benchmark/hushbench/report-paper.jpg", "paper.jpg"),
        ("docs/registry-flow.svg", "registry-flow.svg"),
        ("docs/secret-lifecycle.svg", "secret-lifecycle.svg"),
    ]:
        shutil.copyfile(ROOT / source, assets / name)

    shutil.copytree(ROOT / "benchmark/hushbench/fonts", assets / "fonts", dirs_exist_ok=True)

    measured = {}
    for subdir, page, title in [
        ("", "hushbench/", "Runtime comparison"),
        ("http", "hushbench/http/", "URL and header cases"),
        ("precision", "hushbench/precision/", "Masking precision"),
    ]:
        folder = args.reports / subdir
        measured[subdir] = json.loads((folder / "results.json").read_text())
        report = html_report(
            measured[subdir],
            title=title,
            site_root=site_link(page, ""),
            font_stylesheet=site_link(page, "assets/fonts/plex.css"),
            is_report_index=not subdir,
        )
        metadata = (
            '<div class="run-links">'
            + anchor("results.json", "Raw JSON")
            + anchor(
                site_link(page, "hushbench/precision/" if subdir != "precision" else "hushbench/"),
                "Precision cases" if subdir != "precision" else "Full comparison",
            )
            + anchor(f"{REPO}/tree/{args.revision}", "Source at " + args.revision[:7])
            + f"<span>Hushfang {escape(measured[subdir]['versions']['hushfang'])}</span></div>"
        )
        write(page, report.replace("<!--run-metadata-->", metadata, 1))
        shutil.copyfile(folder / "results.json", dest / page / "results.json")
    write("", home(measured[""], measured["http"]))
    for group, guides in GUIDE_GROUPS.items():
        page = group_page(group)
        links = "".join(
            f"<li>{anchor(site_link(page, route), label)}</li>" for _, route, label in guides
        )
        write(page, doc_html(page, group, f"<h1>{escape(group)}</h1><ul>{links}</ul>"))
    for source, (page, title) in DOCS.items():
        text = (ROOT / source).read_text()
        if source == "README.md":
            version = measured[""]["versions"]["hushfang"]
            install = installation(version)
            example = text.split("## Run the example\n", 1)[1].split("\n```", 2)
            text = (
                "# Getting started\n\n"
                "The call failed. You need the traceback. The last thing you need is the API key "
                "that travelled with it. Hushfang helps you keep the evidence you need to fix an incident "
                "while keeping credentials out of the logs you share.\n\n"
                "Your application knows exactly what a secret is when it reads one from settings. "
                "Register it there, while it still has a name and a type. Later, an SDK may receive "
                "the plain string and repeat it in a retry. A formatter on your log handler uses that "
                "same registry to recognize the value, even in supported encodings. The request ID, "
                "HTTP status and traceback stay available to the person on call.\n\n"
                "Keep credentials wrapped as they move through your application. Reveal a value at the call "
                "that consumes it. [Enforce that boundary in your own project](integrations/ast-grep/README.md).\n\n"
                "[Follow a failed HTTP request](examples/httpx_failure.py) or "
                "[inspect the measured output](benchmark/RUNTIMES.md).\n\n"
                f"## Installation\n{install}\n\n## Run the example\n\n"
                f"```{example[1]}\n```\n\n[Explore Hushbench](benchmark/RUNTIMES.md) · "
                "[Run the HTTPX example](examples/httpx_failure.py)\n\n"
                "## Choose how to mask\n\nIf your event still carries a field name, start with "
                "[field-only logging](docs/field-masking.md). The formatter accepts "
                '`RedactingFormatter(mask_extra={"password"}, mask="[redacted]")` and keeps no registry. '
                "Use a runtime registry when an SDK can repeat a known value in free text.\n\n"
                "## How the registry works\n\n![Secret registration and redaction](docs/registry-flow.svg)\n\n"
                "[Read the runtime registry guide](docs/runtime-registry.md)\n\n"
                "## Coverage\n\nInstall the formatter on each text handler that needs masking. "
                "Register credentials before their first use. The [secret handling guide](docs/secret-handling.md) "
                "covers model fields, explicit disclosure and exception handling."
            )
        article = render_md(source, page, text, args.revision)
        write(page, doc_html(page, title, article))

    source = ROOT / "examples/httpx_failure.py"
    # Only publish the verified diagnostic lines. Full tracebacks include runner-local paths.
    output = [
        line
        for line in args.httpx_log.read_text().splitlines()
        if line.startswith(
            (
                "httpx INFO ",
                "example.http DEBUG ",
                "example.http ERROR ",
                "httpx.HTTPStatusError:",
            )
        )
    ]
    if not any("Authorization: Bearer ***" in line for line in output) or not any(
        "HTTPStatusError:" in line for line in output
    ):
        raise ValueError("The verified HTTPX run is missing its expected diagnostics")
    article = f"""<h1>When HTTPX returns 403</h1>
<p>A local HTTPX transport denies two requests. The first carries Basic credentials in URL userinfo. The second sends a Bearer token. Both URLs also contain path and query tokens. The example registers the credentials before sending either request.</p>
<p>The application and HTTPX share two text handlers. The example checks the console capture and a temporary file for exposed credentials, then verifies that both contain the same diagnostic and traceback.</p>
<h2>Run the example</h2><pre><code>uv run --script httpx_failure.py</code></pre>
<p>{anchor("httpx_failure.py", "Download the standalone Python example")} · {anchor("../hushbench/http/", "Inspect the HTTP test cases")}</p>
<h2>Captured output</h2><p>These lines come from the build's offline run. The example also checks that the full traceback survives.</p>
<pre><code>{escape(chr(10).join(output))}</code></pre>
<h2>Source</h2><details><summary>Read the complete Python example</summary>{highlight(source.read_text(), PythonLexer(), HtmlFormatter(cssclass="codehilite"))}</details>
<p>A handler or exporter that reads the exception directly needs its own redaction policy.</p>"""
    write(
        "httpx/",
        doc_html("httpx/", "An HTTPX status error", article),
    )
    shutil.copyfile(source, dest / "httpx/httpx_failure.py")


if __name__ == "__main__":
    main()
