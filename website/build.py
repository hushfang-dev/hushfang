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

REPO = "https://github.com/hushfang-dev/hushfang"
# Sections of the documentation. A string starts a group of pages inside a section. A page whose
# source file is missing (for example a guide on another branch) is left out.
NAV = (
    (
        "Get started",
        "docs/get-started/",
        (
            ("docs/index.md", "docs/", "Overview"),
            ("docs/get-started/installation.md", "docs/get-started/installation/", "Installation"),
            ("docs/get-started/quickstart.md", "docs/get-started/quickstart/", "Quickstart"),
            ("docs/get-started/tutorial.md", "docs/get-started/tutorial/", "Tutorial"),
        ),
    ),
    (
        "How-to guides",
        "docs/how-to/",
        (
            "Logging",
            ("docs/how-to/stdlib-logging.md", "docs/how-to/stdlib-logging/", "Standard logging"),
            ("docs/how-to/structlog.md", "docs/how-to/structlog/", "structlog"),
            ("docs/how-to/loguru.md", "docs/how-to/loguru/", "loguru"),
            ("docs/how-to/field-masking.md", "docs/how-to/field-masking/", "Mask fields by name"),
            "Client libraries",
            ("docs/how-to/http-clients.md", "docs/how-to/http-clients/", "HTTP clients"),
            ("docs/how-to/databases.md", "docs/how-to/databases/", "Databases"),
            ("docs/how-to/cloud-sdks.md", "docs/how-to/cloud-sdks/", "Cloud SDKs"),
            ("docs/how-to/message-brokers.md", "docs/how-to/message-brokers/", "Message brokers"),
            (
                "docs/how-to/signing-keys.md",
                "docs/how-to/signing-keys/",
                "Signing keys and wallets",
            ),
            "Secrets and errors",
            ("docs/how-to/settings.md", "docs/how-to/settings/", "Load and register secrets"),
            ("docs/how-to/error-reporters.md", "docs/how-to/error-reporters/", "Clean exceptions"),
            (
                "docs/how-to/destinations.md",
                "docs/how-to/destinations/",
                "Error trackers and log shippers",
            ),
            "Verify",
            ("docs/how-to/test-log-output.md", "docs/how-to/test-log-output/", "Test log output"),
            (
                "integrations/ast-grep/README.md",
                "docs/how-to/reveal-boundaries/",
                "Reveal boundaries",
            ),
            ("docs/how-to/ci.md", "docs/how-to/ci/", "Check in CI"),
        ),
    ),
    (
        "Concepts",
        "docs/concepts/",
        (
            (
                "docs/concepts/mask-at-the-source.md",
                "docs/concepts/mask-at-the-source/",
                "Mask at the source",
            ),
            (
                "docs/concepts/how-matching-works.md",
                "docs/concepts/how-matching-works/",
                "How matching works",
            ),
            ("docs/concepts/secret-kinds.md", "docs/concepts/secret-kinds/", "Secret kinds"),
            (
                "docs/concepts/logging-design.md",
                "docs/concepts/logging-design/",
                "Designing logs for incidents",
            ),
            ("docs/concepts/limits.md", "docs/concepts/limits/", "Limits"),
            (
                "docs/concepts/comparison.md",
                "docs/concepts/comparison/",
                "Comparison with other tools",
            ),
        ),
    ),
    (
        "Reference",
        "docs/reference/",
        (
            "API",
            (
                "docs/reference/registry.md",
                "docs/reference/registry/",
                "SecretRegistry, RedactingFormatter and RedactingStream",
            ),
            ("docs/reference/kinds.md", "docs/reference/kinds/", "Secret kinds"),
            (
                "docs/reference/boundaries.md",
                "docs/reference/boundaries/",
                "Validation and disclosure",
            ),
            (
                "docs/reference/integrations.md",
                "docs/reference/integrations/",
                "Integrations",
            ),
            "Project",
            (
                "docs/reference/library-compatibility.md",
                "docs/reference/library-compatibility/",
                "Library compatibility",
            ),
            ("benchmark/LATENCY.md", "docs/reference/latency/", "Registry latency"),
            ("benchmark/SOURCES.md", "docs/reference/test-data/", "Test data"),
            ("docs/reference/roadmap.md", "docs/reference/roadmap/", "Roadmap"),
        ),
    ),
)
SECTIONS = [
    (title, route, [item for item in items if isinstance(item, str) or (ROOT / item[0]).exists()])
    for title, route, items in NAV
]
PAGES = [item for _, _, items in SECTIONS for item in items if not isinstance(item, str)]
DOCS = {source: (route, label) for source, route, label in PAGES}

# Runnable examples, grouped as on the examples page. Library examples live in examples/libraries.
EXAMPLES = (
    (
        "Walkthroughs",
        None,
        (
            ("httpx_failure", "HTTPX status error in two destinations"),
            ("config_retry", "Settings from TOML and an HTTP retry"),
            ("signing_failure", "A P-256 signing failure"),
            ("logging_libraries", "python-json-logger, structlog and loguru"),
        ),
    ),
    (
        "HTTP clients",
        "docs/how-to/http-clients/",
        (
            ("requests_demo", "requests"),
            ("httpx_demo", "httpx"),
            ("aiohttp_demo", "aiohttp"),
            ("urllib3_demo", "urllib3"),
        ),
    ),
    (
        "Databases",
        "docs/how-to/databases/",
        (
            ("psycopg_demo", "psycopg"),
            ("asyncpg_demo", "asyncpg"),
            ("sqlalchemy_demo", "SQLAlchemy"),
            ("pymysql_demo", "PyMySQL"),
            ("redis_demo", "redis-py"),
            ("pymongo_demo", "PyMongo"),
        ),
    ),
    (
        "Cloud SDKs",
        "docs/how-to/cloud-sdks/",
        (
            ("boto3_demo", "boto3"),
            ("minio_demo", "MinIO"),
            ("azure_blob_demo", "Azure Storage"),
            ("google_auth_demo", "google-auth"),
        ),
    ),
    (
        "Message brokers",
        "docs/how-to/message-brokers/",
        (
            ("kafka_python_demo", "kafka-python"),
            ("confluent_kafka_demo", "confluent-kafka"),
            ("pika_demo", "pika"),
        ),
    ),
    (
        "Signing keys and wallets",
        "docs/how-to/signing-keys/",
        (
            ("cryptography_demo", "cryptography"),
            ("pynacl_demo", "PyNaCl"),
            ("coincurve_demo", "coincurve"),
            ("eth_account_demo", "eth-account"),
            ("web3_demo", "web3"),
            ("bip_utils_demo", "bip-utils"),
            ("pyjwt_demo", "PyJWT"),
        ),
    ),
)


def example_source(stem):
    folder = "examples/libraries" if stem.endswith("_demo") else "examples"
    return f"{folder}/{stem}.py"


def example_route(stem):
    return "examples/" + stem.removesuffix("_demo").replace("_", "-") + "/"


EXAMPLE_INFO = {
    stem: (label, group, guide) for group, guide, entries in EXAMPLES for stem, label in entries
}
URLS = (
    {name: page for name, (page, _) in DOCS.items()}
    | {example_source(stem): example_route(stem) for stem in EXAMPLE_INFO}
    | {
        "examples/README.md": "examples/",
        "benchmark/RUNTIMES.md": "hushbench/",
        "docs/registry-flow.svg": "assets/registry-flow.svg",
        "docs/concepts/secret-lifecycle.svg": "assets/secret-lifecycle.svg",
    }
)
# Routes of the previous documentation layout, kept as redirects.
REDIRECTS = {
    "docs/fields/": "docs/how-to/field-masking/",
    "docs/logging-libraries/": "docs/how-to/stdlib-logging/",
    "docs/secrets/": "docs/concepts/secret-kinds/",
    "docs/libraries/": "docs/reference/library-compatibility/",
    "docs/registry/": "docs/concepts/mask-at-the-source/",
    "docs/latency/": "docs/reference/latency/",
    "docs/reveal-policy/": "docs/how-to/reveal-boundaries/",
    "docs/quality-gate/": "docs/how-to/ci/",
    "docs/design/": "docs/concepts/logging-design/",
    "docs/data/": "docs/reference/test-data/",
    "docs/roadmap/": "docs/reference/roadmap/",
    "docs/getting-started/": "docs/",
    "docs/advanced-usage/": "docs/",
    "docs/in-your-project/": "docs/",
    "docs/about-hushfang/": "docs/",
    "httpx/": "examples/httpx-failure/",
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
<script defer src="{local("assets/tabs.js")}"></script><script defer src="{local("assets/on-page.js")}"></script><script defer src="{local("assets/snippets.js")}"></script></head><body>
{site_header(local(""), local("assets/snake.png"), page.partition("/")[0])}
<main id="main" class="wrap">{content}</main><footer><div class="wrap">{brand}
<nav aria-label="Project">{anchor("https://pypi.org/project/hushfang/", "PyPI")}{anchor(REPO, "Source on GitHub")}</nav></div></footer></body></html>'''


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


class TableCode(Treeprocessor):
    """Mark code in table cells that has no space, so it never wraps mid-name."""

    def run(self, root):
        for table in root.iter("table"):
            for code in table.iter("code"):
                if not any(char.isspace() for char in "".join(code.itertext())):
                    code.set("class", "unbroken")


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
<div class="actions"><a class="button" href="docs/">Get started →</a><a class="arrow" href="examples/">Examples for 24 libraries</a></div></div>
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
<a href="docs/get-started/quickstart/"><h3>Quickstart</h3><p>Register a secret and mask it in a retry warning in five minutes.</p></a>
<a href="docs/how-to/http-clients/"><h3>Protect the clients you use</h3><p>Recipes for HTTP clients, databases, cloud SDKs, brokers and signing libraries.</p></a>
<a href="docs/concepts/mask-at-the-source/"><h3>Mask at the source</h3><p>Why the code that loads a credential should teach the logger what to hide.</p></a>
<a href="hushbench/http/"><h3>Inspect URL and header cases</h3><p>Compare userinfo, tokens and headers across {len(http["corpus"])} HTTP events.</p></a></section>""",
    )


def section_of(page):
    for title, route, items in SECTIONS:
        if page == route or any(not isinstance(i, str) and i[1] == page for i in items):
            return title, route
    return None


def grouped(items):
    """Split a section's items into (group heading or None, pages) pairs."""
    groups = [(None, [])]
    for item in items:
        if isinstance(item, str):
            groups.append((item, []))
        else:
            groups[-1][1].append(item)
    return [(heading, pages) for heading, pages in groups if pages]


def side_nav(page):
    sections = []
    for title, route, items in SECTIONS:
        parts = []
        for heading, pages in grouped(items):
            if heading:
                parts.append(f'<p class="guide-subgroup">{escape(heading)}</p>')
            links = "".join(
                f"<li>{anchor(site_link(page, target), label, page == target)}</li>"
                for _, target, label in pages
            )
            parts.append(f"<ul>{links}</ul>")
        heading = anchor(site_link(page, route), title, page == route)
        sections.append(
            f'<div class="guide-group"><p class="guide-section">{heading}</p>{"".join(parts)}</div>'
        )
    examples = anchor(site_link(page, "examples/"), "Examples", page.startswith("examples/"))
    sections.append(f'<div class="guide-group"><p class="guide-section">{examples}</p></div>')
    return "".join(sections)


def pager(page):
    routes = [route for _, route, _ in PAGES]
    if page not in routes:
        return ""
    index = routes.index(page)
    links = []
    if index > 0:
        _, route, label = PAGES[index - 1]
        links.append(
            f'<a class="prev" href="{site_link(page, route)}"><small>Previous</small>{escape(label)}</a>'
        )
    if index + 1 < len(PAGES):
        _, route, label = PAGES[index + 1]
        links.append(
            f'<a class="next" href="{site_link(page, route)}"><small>Next</small>{escape(label)}</a>'
        )
    return f'<nav class="pager" aria-label="Previous and next page">{"".join(links)}</nav>'


def doc_html(page, heading, article, toc=(), source=None):
    parents = [("Hushfang", site_link(page, ""))]
    current = section_of(page)
    if page.startswith("examples/") and page != "examples/":
        parents.append(("Examples", site_link(page, "examples/")))
    elif page != "docs/":
        parents.append(("Documentation", site_link(page, "docs/")))
        if current and current[1] != page:
            parents.append((current[0], site_link(page, current[1])))
    trail = breadcrumbs(parents, heading)
    contents = ""
    if len(toc) > 1:
        items = "".join(
            f'<li><a href="#{escape(i, quote=True)}">{escape(n)}</a></li>' for i, n in toc
        )
        contents = f'<nav class="on-page" aria-label="On this page"><p>On this page</p><ul>{items}</ul></nav>'
    edit = ""
    if source:
        edit = f'<p class="edit-link">{anchor(f"{REPO}/edit/main/{source}", "Edit this page on GitHub")}</p>'
    return page_html(
        page,
        heading,
        f"""<div class="layout"><aside class="side"><details class="guide-menu" open>
<summary>Browse documentation</summary><nav aria-label="Documentation guides">{side_nav(page)}</nav>
</details></aside><article class="article">{trail}{article}{pager(page)}{edit}</article>{contents}</div>""",
    )


OUTPUT_FENCE = re.compile(r"^```output\n", re.M)
EXAMPLE_DIRECTIVE = re.compile(r"^<!-- example: (\w+) -->\n(?:\[[^\n]*\n)?", re.M)
INSTALL_TABS = re.compile(r"<!-- install-tabs -->.*?<!-- /install-tabs -->", re.S)
LOG_START = re.compile(r"^[\w.]+ (DEBUG|INFO|WARNING|ERROR|CRITICAL) ")
SCRIPT_HEADER = re.compile(r'\A# /// script\n.*?# ///\n+(?:""".*?"""\n+)?', re.S)


def excerpt(log, mask="***", limit=16, width=170):
    """The lines that show the result: log record lines, masked lines and the final error."""
    lines = log.rstrip("\n").splitlines()
    if len(lines) > limit:
        picked = [
            line
            for number, line in enumerate(lines)
            if LOG_START.match(line) or mask in line or number == len(lines) - 1
        ]
        seen = set()
        lines = [line for line in picked if not (line in seen or seen.add(line))]
        if len(lines) > limit:
            lines = [*lines[: limit - 1], "…"]
    return "\n".join(line if len(line) <= width else line[: width - 1] + "…" for line in lines)


def highlighted(code):
    return highlight(code, PythonLexer(), HtmlFormatter(cssclass="codehilite"))


def example_block(page_source, stem, logs):
    source = ROOT / example_source(stem)
    code = SCRIPT_HEADER.sub("", source.read_text(encoding="utf-8"))
    # Relative to the Markdown source, so the link rewriting below maps it to the example page.
    route = posixpath.relpath(example_source(stem), posixpath.dirname(page_source))
    shown = excerpt(logs[stem])
    return (
        f'<div class="example">{highlighted(code)}'
        f'<p class="output-label">Output</p><pre class="output"><code>{escape(shown)}</code></pre>'
        f'<p class="example-links">{anchor(route, "Full output and download")} · '
        f"{anchor(f'{REPO}/blob/main/{example_source(stem)}', 'Source on GitHub')}</p></div>\n"
    )


def render_md(source, page, text, revision, logs=None, version=None):
    if logs is not None:
        text = EXAMPLE_DIRECTIVE.sub(lambda m: example_block(source, m[1], logs), text)
    if version is not None:
        text = INSTALL_TABS.sub(lambda m: installation(version), text)
    text = OUTPUT_FENCE.sub('<p class="output-label">Output</p>\n\n```text\n', text)
    compatibility = source == "docs/reference/library-compatibility.md"
    converter = markdown.Markdown(
        extensions=["fenced_code", "tables", "toc", "sane_lists", "codehilite"],
        extension_configs={
            "codehilite": {"guess_lang": False},
            "toc": {"toc_depth": "2-3" if compatibility else "1-6"},
        },
    )
    converter.treeprocessors.register(TableCode(converter), "table-code", 4)
    if compatibility:
        converter.treeprocessors.register(CompatibilityTables(converter), "compatibility-tables", 5)
    body = converter.convert(text)
    if compatibility:
        contents = (
            '<details class="guide-contents"><summary>Jump to a section</summary>'
            f'<nav aria-label="On this page">{converter.toc}</nav></details>'
        )
        body = body.replace("<h2 ", contents + "<h2 ", 1)
    toc = [
        (child["id"], child["name"])
        for token in converter.toc_tokens
        for child in (token["children"] if token["level"] == 1 else [token])
    ]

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
    body = re.sub(r"<table\b", '<div class="table-wrap"><table', body).replace(
        "</table>", "</table></div>"
    )
    return body, [(unescape(i), unescape(n)) for i, n in toc]


def first_paragraph(source):
    for block in (ROOT / source).read_text(encoding="utf-8").split("\n\n")[1:]:
        block = block.strip()
        if block and not block.startswith(("#", "```", "<!--", "|", "!", "-", "[")):
            plain = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", block.replace("\n", " "))
            plain = re.sub(r"[*`]", "", plain)
            sentence = re.split(r"(?<=[.!?])\s", plain, maxsplit=1)[0]
            return sentence
    return ""


def section_index(title, route):
    items = next(items for _, target, items in SECTIONS if target == route)
    parts = []
    for heading, pages in grouped(items):
        if heading:
            parts.append(f"<h2>{escape(heading)}</h2>")
        entries = "".join(
            f"<li>{anchor(site_link(route, target), label)}"
            f"<span>{escape(first_paragraph(source))}</span></li>"
            for source, target, label in pages
        )
        parts.append(f'<ul class="section-list">{entries}</ul>')
    return doc_html(route, title, f"<h1>{escape(title)}</h1>{''.join(parts)}")


def examples_index():
    page = "examples/"
    parts = [
        '<h1>Examples</h1><p class="lead">Each example makes a real library fail offline: against a closed '
        "loopback port, a local server, a mock transport or a damaged input. It shows where the "
        "credential would surface and what Hushfang writes instead. The output on each page comes "
        "from the run that built this site.</p>"
    ]
    for group, guide, entries in EXAMPLES:
        heading = escape(group)
        if guide:
            heading += f' <a class="arrow" href="{site_link(page, guide)}">Guide →</a>'
        items = "".join(
            f"<li>{anchor(site_link(page, example_route(stem)), label)}"
            f"<span>{escape(example_summary(stem))}</span></li>"
            for stem, label in entries
        )
        parts.append(f'<h2>{heading}</h2><ul class="section-list">{items}</ul>')
    return doc_html(page, "Examples", "".join(parts))


def example_summary(stem):
    source = (ROOT / example_source(stem)).read_text(encoding="utf-8")
    doc = re.search(r'^"""(.*?)"""', source, re.M | re.S)
    text = " ".join(doc[1].split()) if doc else ""
    return text.partition(": ")[2] if stem.endswith("_demo") else text


def example_page(stem, logs, revision):
    label, group, guide = EXAMPLE_INFO[stem]
    route = example_route(stem)
    source = example_source(stem)
    name = source.rpartition("/")[2]
    code = (ROOT / source).read_text(encoding="utf-8")
    guide_link = f" · {anchor(site_link(route, guide), group + ' guide')}" if guide else ""
    article = f"""<h1>{escape(label)}</h1>
<p class="lead">{escape(example_summary(stem))}</p>
<h2 id="run">Run it</h2>
<p>From a checkout of the repository, with uv:</p>
<pre><code>uv run --with-editable . --script {escape(source)}</code></pre>
<p>The script declares its dependencies inline, so uv installs the library for this run only. {anchor(name, "Download " + name)}{guide_link}</p>
<h2 id="output">Output</h2>
<p>Captured when this site was built from {anchor(f"{REPO}/tree/{revision}", revision[:7])}. Machine-specific paths are shortened.</p>
<pre class="output"><code>{escape(logs[stem].rstrip())}</code></pre>
<h2 id="source">Source</h2>
{highlighted(code)}"""
    return doc_html(
        route, label, article, [("run", "Run it"), ("output", "Output"), ("source", "Source")]
    )


def redirect_html(page, target):
    href = escape(site_link(page, target), quote=True)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Moved</title>
<meta name="robots" content="noindex"><link rel="canonical" href="{href}">
<meta http-equiv="refresh" content="0; url={href}"></head>
<body><p>This page moved to <a href="{href}">{href}</a>.</p></body></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument(
        "--examples-log", type=Path, required=True, help="output of website/run_examples.py"
    )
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
        ("website/on-page.js", "on-page.js"),
        ("benchmark/hushbench/theme.js", "theme.js"),
        ("benchmark/hushbench/snippets.js", "snippets.js"),
        ("benchmark/hushbench/snippets.css", "snippets.css"),
        ("website/style.css", "style.css"),
        ("benchmark/hushbench/theme.css", "theme.css"),
        ("benchmark/hushbench/navigation.css", "navigation.css"),
        ("benchmark/hushbench/hushfang-icon.png", "snake.png"),
        ("benchmark/hushbench/report-paper.jpg", "paper.jpg"),
        ("docs/registry-flow.svg", "registry-flow.svg"),
        ("docs/concepts/secret-lifecycle.svg", "secret-lifecycle.svg"),
    ]:
        shutil.copyfile(ROOT / source, assets / name)

    shutil.copytree(ROOT / "benchmark/hushbench/fonts", assets / "fonts", dirs_exist_ok=True)

    logs = {}
    for stem in EXAMPLE_INFO:
        log = args.examples_log / f"{stem}.log"
        if not log.exists():
            raise ValueError(f"Missing example output {log}. Run website/run_examples.py first.")
        logs[stem] = log.read_text(encoding="utf-8")
    if "Authorization: Bearer ***" not in logs["httpx_failure"]:
        raise ValueError("The verified HTTPX run is missing its expected diagnostics")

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
    version = measured[""]["versions"]["hushfang"]
    pages = {route for _, route, _ in PAGES}
    for title, route, _ in SECTIONS:
        if route not in pages:
            write(route, section_index(title, route))
    for source, (page, title) in DOCS.items():
        text = (ROOT / source).read_text(encoding="utf-8")
        article, toc = render_md(source, page, text, args.revision, logs, version)
        heading = re.search(r"^# (.+)$", text, re.M)
        write(page, doc_html(page, heading[1] if heading else title, article, toc, source))

    write("examples/", examples_index())
    for stem in EXAMPLE_INFO:
        route = example_route(stem)
        write(route, example_page(stem, logs, args.revision))
        shutil.copyfile(
            ROOT / example_source(stem), dest / route / example_source(stem).rpartition("/")[2]
        )
    for old, new in REDIRECTS.items():
        write(old, redirect_html(old, new))
    # Keep the old download address of the HTTPX example working.
    shutil.copyfile(ROOT / "examples/httpx_failure.py", dest / "httpx/httpx_failure.py")


if __name__ == "__main__":
    main()
