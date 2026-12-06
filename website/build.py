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
from html import escape, unescape
from pathlib import Path
from urllib.parse import urlsplit

import markdown
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import PythonLexer

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/yupasik/hushfang"
DOCS = {
    "README.md": ("docs/", "Getting started"),
    "integrations/ast-grep/README.md": ("docs/reveal-policy/", "Enforce reveal boundaries"),
    "docs/field-masking.md": ("docs/fields/", "Field-only logging"),
    "docs/runtime-registry.md": ("docs/registry/", "Runtime registry"),
    "docs/secret-handling.md": ("docs/secrets/", "Secret types"),
    "docs/library-compatibility.md": ("docs/libraries/", "Library compatibility"),
    "docs/design-principles.md": ("docs/design/", "Design principles"),
    "benchmark/LATENCY.md": ("docs/latency/", "Registry latency"),
    "benchmark/SOURCES.md": ("docs/data/", "Test data"),
    "docs/roadmap.md": ("docs/roadmap/", "Roadmap"),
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

    nav = "".join(
        anchor(local(route), label, page.startswith(route))
        for route, label in (
            ("docs/", "Documentation"),
            ("httpx/", "HTTPX example"),
            ("hushbench/", "Hushbench"),
        )
    )
    brand = f'<a class="brand" href="{local("")}"><img src="{local("assets/snake.png")}" alt="">Hushfang</a>'
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#faf8f2">
<title>{escape(title)} · Hushfang</title><link rel="icon" href="{local("assets/snake.png")}">
<link rel="stylesheet" href="{local("assets/style.css")}"><link rel="stylesheet" href="{local("assets/snippets.css")}">
<script defer src="{local("assets/tabs.js")}"></script><script defer src="{local("assets/snippets.js")}"></script></head><body>
<a class="skip" href="#main">Skip to content</a><header class="top"><div class="wrap">{brand}
<nav aria-label="Main">{nav}{anchor(REPO, "GitHub ↗")}</nav></div></header>
<main id="main" class="wrap">{content}</main><footer><div class="wrap">{brand}
<nav aria-label="Project">{anchor("https://pypi.org/project/hushfang/", "PyPI")}{anchor(REPO, "Source on GitHub")}</nav></div></footer></body></html>'''


def doc_html(page, source, heading, article):
    side = "".join(
        anchor(site_link(page, path), label, path == page) for path, label in DOCS.values()
    )
    return page_html(
        page,
        heading,
        f"""<div class="layout"><aside class="side"><p class="eyebrow">Documentation</p>
{side}</aside><article class="article"><p class="eyebrow">{source}</p>{article}</article></div>""",
    )


def render_md(source, page, text, revision):
    body = markdown.markdown(
        text,
        extensions=["fenced_code", "tables", "toc", "sane_lists", "codehilite"],
        extension_configs={"codehilite": {"guess_lang": False}},
    )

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
    return body.replace("<table>", '<div class="table-wrap"><table>').replace(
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
    tokens = report["results"]["hushfang"]["totals"]
    configs = len(report["results"])
    return page_html(
        "",
        "Secret redaction for Python logs",
        f"""
<section class="hero"><div><p class="eyebrow">Hushfang / Python logging</p>
<h1>Secret redaction<br>for <em>Python logs.</em></h1>
<p class="lead">Register a credential when your application loads it. Mask it when an SDK repeats it in a log, while keeping the request ID, status and traceback.</p>
<div class="actions"><a class="button" href="docs/">Get started →</a><a class="arrow" href="hushbench/">Explore Hushbench ↗</a></div></div>
<figure class="plate"><img src="assets/paper.jpg" width="680" height="453" alt="Folded continuous-feed paper with a red masking strip">
<figcaption>request=r-17 &nbsp;status=403<br>Authorization: Bearer <b>***</b></figcaption></figure></section>
<section class="feature"><div><p class="eyebrow">Hushbench / Runtime comparison</p><h2>What survives the log?</h2>
<p>Inspect the original event, expected line and actual output from every configuration.</p>
<div class="actions"><a class="arrow" href="hushbench/">Open the interactive report →</a></div></div>
<div class="score"><div class="scoreline">{tokens["exact"]}<small>/ {tokens["records"]} exact lines</small></div>
<p>Hushfang with default settings on the shared text corpus. {configs} configurations ran on the same inputs. The report links to the exact source used for this run.</p></div></section>
<div class="resource-grid"><a href="docs/registry/"><h3>Runtime registry ↗</h3><p>Follow a secret from typed settings through a client to a text handler.</p></a>
<a href="httpx/"><h3>An HTTPX 403 ↗</h3><p>See what remains in console and file output when a credential-bearing request fails.</p></a>
<a href="hushbench/http/"><h3>URL and header cases ↗</h3><p>Compare userinfo, query and path tokens, Basic and Bearer headers across {len(http["corpus"])} events.</p></a></div>""",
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
        ("benchmark/hushbench/snippets.js", "snippets.js"),
        ("benchmark/hushbench/snippets.css", "snippets.css"),
        ("website/style.css", "style.css"),
        ("benchmark/hushbench/hushfang-icon.png", "snake.png"),
        ("benchmark/hushbench/report-paper.jpg", "paper.jpg"),
        ("docs/registry-flow.svg", "registry-flow.svg"),
        ("docs/secret-lifecycle.svg", "secret-lifecycle.svg"),
    ]:
        shutil.copyfile(ROOT / source, assets / name)

    measured = {}
    for subdir, page in [
        ("", "hushbench/"),
        ("http", "hushbench/http/"),
        ("precision", "hushbench/precision/"),
    ]:
        folder = args.reports / subdir
        measured[subdir] = json.loads((folder / "results.json").read_text())
        report = (folder / "results.html").read_text()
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
        if "<!--run-metadata-->" not in report:
            raise ValueError("Rebuild the benchmark report before building the site")
        report = report.replace('href="https://hushfang.dev/"', f'href="{site_link(page, "")}"')
        write(page, report.replace("<!--run-metadata-->", metadata, 1))
        shutil.copyfile(folder / "results.json", dest / page / "results.json")
    write("", home(measured[""], measured["http"]))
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
        write(page, doc_html(page, "Hushfang / Guide", title, article))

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
        doc_html("httpx/", "Hushfang / Field example", "An HTTPX status error", article),
    )
    shutil.copyfile(source, dest / "httpx/httpx_failure.py")


if __name__ == "__main__":
    main()
