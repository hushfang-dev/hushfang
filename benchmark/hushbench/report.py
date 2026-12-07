"""Standalone, offline HTML reports. All fixture-derived text is HTML-escaped."""

import json
import math
from base64 import b64encode
from collections import Counter
from html import escape
from importlib.resources import files
from pathlib import Path

from .latency_report import (
    METHOD,
    duration,
    environment,
    latency_tables,
    reference_run,
    workload,
)


def _compact_size(n: int) -> str:
    for unit, suffix in ((1_000_000, "M"), (1_000, "k")):
        if n >= unit and n % unit == 0:
            return f"{n // unit}{suffix}"
    return f"{n:,}"


def _latency_chart(rows) -> str:
    rows = sorted(rows, key=lambda row: row["values"])
    left, right, top, bottom = 88, 789, 39, 222
    sizes = [math.log10(row["values"]) for row in rows]
    costs = [row[key]["added_p50_ns"] for row in rows for key in ("miss", "hit")]
    # Wide positive ranges need a logarithmic time axis. A small or negative paired
    # difference remains meaningful and is always shown on a linear axis.
    log_time = min(costs) > 0 and max(costs) / min(costs) >= 100
    if log_time:
        low = math.floor(math.log10(min(costs)))
        high = math.ceil(math.log10(max(costs)))
        ticks = [10**power for power in range(low, high + 1)]
    else:
        low, high = min(0, min(costs)), max(0, max(costs))
        target_step = max(high - low, 1) / 4
        decade = 10 ** math.floor(math.log10(target_step))
        multiplier = next(step for step in (1, 2, 5, 10) if step * decade >= target_step)
        step = multiplier * decade
        low, high = math.floor(low / step) * step, math.ceil(high / step) * step
        if low == high:
            high = low + step
        ticks = [low + i * step for i in range(round((high - low) / step) + 1)]

    def x(index):
        if sizes[-1] == sizes[0]:
            return (left + right) / 2
        return left + (right - left) * (sizes[index] - sizes[0]) / (sizes[-1] - sizes[0])

    def y(ns):
        value = math.log10(ns) if log_time else ns
        return bottom - (bottom - top) * (value - low) / (high - low)

    grid = []
    for tick in ticks:
        value = "0"
        if tick:
            divisor, unit = next(
                (n, unit)
                for n, unit in ((1e9, "s"), (1e6, "ms"), (1e3, "µs"), (1, "ns"))
                if abs(tick) >= n or n == 1
            )
            value = f"{tick / divisor:g} {unit}"
        grid.append(
            f'<path class="gridline" d="M {left} {y(tick):.2f} H {right}"/>'
            f'<text x="{left - 9}" y="{y(tick) + 4:.2f}" text-anchor="end">{value}</text>'
        )
    # Arbitrary sweeps may have densely spaced sizes. Keep the first and last labels.
    last_label = -math.inf
    for i, row in enumerate(rows):
        pos = x(i)
        if 0 < i < len(rows) - 1 and (pos - last_label < 60 or right - pos < 60):
            continue
        grid.append(
            f'<text x="{pos:.2f}" y="{bottom + 24}" text-anchor="middle">'
            f"{_compact_size(row['values'])}</text>"
        )
        last_label = pos

    series = []
    for key, label in (("miss", "Clean line"), ("hit", "One match")):
        points = [(x(i), y(row[key]["added_p50_ns"])) for i, row in enumerate(rows)]
        coordinates = " ".join(f"{px:.2f},{py:.2f}" for px, py in points)
        series.append(f'<g class="series-{key}"><polyline points="{coordinates}"/>')
        for (px, py), row in zip(points, rows, strict=True):
            unit = "value" if row["values"] == 1 else "values"
            tip = f"{label}, {row['values']:,} {unit}, {duration(row[key]['added_p50_ns'])}"
            if key == "miss":
                series.append(
                    f'<circle cx="{px:.2f}" cy="{py:.2f}" r="4"><title>{tip}</title></circle>'
                )
            else:
                series.append(
                    f'<rect x="{px - 3:.2f}" y="{py - 3:.2f}" width="6" height="6"><title>{tip}</title></rect>'
                )
        series.append("</g>")

    axis = "Added p50" + (" · logarithmic time axis" if log_time else "")
    return (
        '<figure class="latency-figure"><figcaption><strong>Added formatter latency</strong>'
        '<span class="legend"><span class="clean-key">Clean line</span>'
        '<span class="hit-key">One match</span></span></figcaption>'
        '<div class="plot-scroll"><svg viewBox="0 0 832 280" role="img" '
        'aria-label="Median added latency for clean records and records with a match. '
        'Registry size uses a logarithmic axis. Exact figures are in the measurement tables.">'
        f'<text class="axis-title" x="{left}" y="18">{axis}</text>{"".join(grid)}'
        f'{"".join(series)}<text class="axis-title" x="{(left + right) / 2}" y="273" '
        'text-anchor="middle">Registered values · logarithmic scale</text></svg></div></figure>'
    )


def latency_html(run) -> str:
    rows = run["rows"]
    sections = "".join(
        f"<h3>{escape(title)}</h3>" + table(headers, [[escape(v) for v in row] for row in data])
        for title, headers, data in latency_tables(run)
    )
    largest = max(rows, key=lambda row: row["values"])
    rss = largest["peak_process_mib"]
    unit = "value" if largest["values"] == 1 else "values"
    return (
        '<div class="latency-layout">'
        + _latency_chart(rows)
        + '<aside class="sample"><h3>At '
        + f"{largest['values']:,} registered {unit}</h3><dl>"
        + f"<dt>Added p50 · clean line</dt><dd>{duration(largest['miss']['added_p50_ns'])}</dd>"
        + f"<dt>Added p50 · one match</dt><dd>{duration(largest['hit']['added_p50_ns'])}</dd>"
        + f"<dt>Batch registration</dt><dd>{duration(largest['registration_ns'])}</dd>"
        + (f"<dt>Peak process RSS</dt><dd>{rss:,.1f} MiB</dd>" if rss is not None else "")
        + "</dl></aside></div>"
        + f'<p class="env">{escape(environment(run))}</p>'
        + '<details class="methods"><summary>Measurements and method</summary><div class="detail">'
        + f"{sections}<p>{escape(workload(run))}</p><p>{escape(METHOD)}</p>"
        + "<p>Reproduce with <code>task bench:latency</code>.</p></div></details>"
    )


def breadcrumbs(parents: list[tuple[str, str]], current: str) -> str:
    items = "".join(
        f'<li><a href="{escape(url, quote=True)}">{escape(label)}</a></li>'
        for label, url in parents
    )
    return (
        f'<nav class="breadcrumbs" aria-label="Breadcrumb"><ol>{items}'
        f'<li><span aria-current="page">{escape(current)}</span></li></ol></nav>'
    )


def site_header(root: str, icon: str, section: str) -> str:
    assets = files(__name__.rpartition(".")[0])
    return (
        assets.joinpath("site-header.html")
        .read_text(encoding="utf-8")
        .format(
            root=escape(root, quote=True),
            icon=escape(icon, quote=True),
            docs="page" if section == "docs" else "false",
            examples="page" if section == "examples" else "false",
            bench="page" if section == "hushbench" else "false",
        )
    )


def report_fonts(stylesheet: str | None) -> str:
    if stylesheet is not None:
        return f'<link rel="stylesheet" href="{escape(stylesheet, quote=True)}">'

    # A downloaded report must render from a single HTML file, including the font license.
    fonts = files(__name__.rpartition(".")[0]).joinpath("fonts")
    css = fonts.joinpath("plex.css").read_text(encoding="utf-8")
    for font in fonts.iterdir():
        if font.name.endswith(".woff2"):
            data = b64encode(font.read_bytes()).decode("ascii")
            css = css.replace(f'url("{font.name}")', f'url("data:font/woff2;base64,{data}")')
    license_text = fonts.joinpath("OFL.txt").read_text(encoding="utf-8")
    return f"<style>/*{license_text}*/\n{css}</style>"


def page(
    title: str,
    subtitle: str,
    body: str,
    nav: str = "",
    *,
    site_root: str = "https://hushfang.dev/",
    font_stylesheet: str | None = None,
    is_report_index: bool = False,
) -> str:
    assets = files(__name__.rpartition(".")[0])
    css = assets.joinpath("theme.css").read_text(encoding="utf-8")
    css += assets.joinpath("report.css").read_text(encoding="utf-8")
    css += assets.joinpath("snippets.css").read_text(encoding="utf-8")
    css += assets.joinpath("navigation.css").read_text(encoding="utf-8")
    js = assets.joinpath("report.js").read_text(encoding="utf-8")
    js += assets.joinpath("snippets.js").read_text(encoding="utf-8")
    icon = b64encode(assets.joinpath("hushfang-icon.png").read_bytes()).decode("ascii")
    header = site_header(site_root, f"data:image/png;base64,{icon}", "hushbench")
    mark = b64encode(assets.joinpath("hushbench-mark.svg").read_bytes()).decode("ascii")
    mark_url = f"data:image/svg+xml;base64,{mark}"
    sections = (
        f'<nav class="report-nav" aria-label="Report sections"><span>In this report</span>{nav}</nav>'
        if nav
        else ""
    )
    parents = [("Hushfang", site_root)]
    bench_url = site_root + "hushbench/"
    if not is_report_index:
        parents.append(("Hushbench", bench_url))
    trail = breadcrumbs(parents, "Hushbench" if is_report_index else title)
    theme = assets.joinpath("theme.js").read_text(encoding="utf-8")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="{mark_url}#head"><title>{escape(title)} | Hushbench</title><script>{theme}</script>{report_fonts(font_stylesheet)}<style>{css}</style></head><body>
{header}
<main id="main" class="wrap">{trail}<div class="mast">
<h1>{escape(title)}</h1><p class="sub">{escape(subtitle)}</p>
<a class="bench-brand" href="{escape(bench_url, quote=True)}" aria-label="Hushbench reports"><img src="{mark_url}" width="1265" height="374" alt="Hushbench"></a></div>{sections}{body}</main>
<footer class="wrap">Hushbench &nbsp; / &nbsp; Synthetic log redaction tests</footer><script>{js}</script></body></html>"""


def table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f'<th scope="col">{escape(h)}</th>' for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def badge(status: str) -> str:
    color = {"exact": "ok", "leaked": "bad", "changed": "warn"}.get(status, "neutral")
    return f'<span class="badge {color}">{escape(status)}</span>'


def password_comparison(results) -> str:
    cases = results.get("hushfang", {}).get("cases", {})
    rows = []
    for kind, title in (("dict", "Dictionary argument"), ("json", "JSON string")):
        row = [title]
        for registration in ("unregistered", "registered"):
            case_id = f"password-field-{kind}-{registration}"
            if case_id not in cases:
                return ""
            status = cases[case_id]["status"]
            row.append(f'<a href="#case-{case_id}">{badge(status)}</a>')
        rows.append(row)
    matrix = table(["SDK input", "Field rule only", "Field rule + Registry"], rows)
    return (
        '<section id="password-field" class="comparison"><div><h2>One password, four cases</h2>'
        "<p>Hushfang receives the same retry as a dictionary or a JSON string. "
        "The field-only column runs without a registry. Select a result to inspect the exact log output.</p></div>"
        f"{matrix}</section>"
    )


def quality_table(report) -> str:
    results = report["results"]
    rows = []
    for name, result in sorted(results.items(), key=lambda pair: -pair[1]["totals"]["exact"]):
        totals = result["totals"]
        count, exact = totals["records"], totals["exact"]
        percent = 100 * exact / count if count else 0
        sensitive, public = totals["sensitive_records"], totals["public_controls"]
        leaks = totals["observed_leaks"]
        errors = totals["setup_errors"] + totals["render_errors"]
        balanced_value = totals.get("balanced_exact_percent")
        balanced = "n/a" if balanced_value is None else f"{balanced_value:.1f}%"
        leak_cell = (
            f'<a href="#cases" data-exposed="{escape(name)}" aria-label="Show {leaks} cases with visible canaries for {escape(name)}">{leaks}</a>'
            if leaks
            else "0"
        )
        rows.append(
            f'<tr><th scope="row">{escape(name)}</th>'
            f'<td class="exact-cell"><div><strong>{exact}</strong><small> / {count}</small></div>'
            f'<span class="track" aria-hidden="true"><i style="width:{percent:.2f}%"></i></span></td>'
            f"<td>{balanced}</td>"
            f"<td>{leak_cell}<small> / {sensitive}</small></td>"
            f"<td>{totals['public_controls_intact']}<small> / {public}</small></td>"
            f"<td>{errors}</td><td>{totals['dropped']}</td></tr>"
        )
    return (
        '<div class="scroll"><table class="ledger"><thead><tr>'
        '<th scope="col">Adapter</th><th scope="col">Exact output</th>'
        '<th scope="col">Category-balanced</th>'
        '<th scope="col">Visible canaries</th><th scope="col">Public controls intact</th>'
        '<th scope="col">Errors</th><th scope="col">Drops</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div>"
        '<p class="table-note">Exact output counts full-record matches. Category-balanced '
        "averages the exact rate of each category. Visible canaries count "
        "sensitive cases with an exposed marker. Errors and drops count as failed cases.</p>"
    )


def html_report(
    report,
    *,
    title: str | None = None,
    site_root: str = "https://hushfang.dev/",
    font_stylesheet: str | None = None,
    is_report_index: bool = False,
) -> str:
    results = report["results"]
    corpus = report.get("corpus")
    legacy = corpus is None
    if legacy:
        # Early exports contain outcome labels and aggregate counts only.
        names = next(iter(results.values()), {}).get("cases", {})
        corpus = [
            {"id": name, "name": name, "category": "Archived", "scope": "status only"}
            for name in names
        ]
    catalog = []
    for case in corpus:
        name = case["name"]
        outcomes = {a: data["cases"][case["id"]] for a, data in results.items()}
        labels = " ".join(
            f'<span class="adapter">{escape(a)} {badge(r["status"])}</span>'
            for a, r in outcomes.items()
        )
        actual = "".join(
            f"<div><h4>{escape(a)} &nbsp; {badge(r['status'])}</h4><pre>{escape(r.get('output', r.get('error', '')))}</pre></div>"
            for a, r in outcomes.items()
        )
        evidence = (
            "<p>This archive contains status labels only.</p>"
            if legacy
            else (
                f"<p><code>{escape(case['id'])}</code> &middot; {escape(case['purpose'])}</p>"
                f'<div class="pair"><div><h4>Unmasked input</h4><pre>{escape(case["input"])}</pre></div>'
                f"<div><h4>Expected output</h4><pre>{escape(case['expected'])}</pre></div></div>"
                f'<div class="pair actual">{actual}</div>'
            )
        )
        mismatch = any(r["status"] != "exact" for r in outcomes.values())
        catalog.append(
            f'<details id="case-{escape(case["id"])}" data-exposed="{escape(" ".join(a for a, r in outcomes.items() if r["status"] == "leaked"))}" data-category="{escape(case["category"])}" data-search="{escape((name + " " + case["id"]).lower())}" data-mismatch="{int(mismatch)}">'
            f'<summary><span><b>{escape(name)}</b><small>{escape(case["category"])} / {escape(case["scope"])}</small></span><span class="labels">{labels}</span></summary>'
            f'<div class="detail">{evidence}</div></details>'
        )
    adapter_options = "".join(f"<option>{escape(a)}</option>" for a in results)
    options = "".join(
        f"<option>{escape(c)}</option>" for c in sorted({c["category"] for c in corpus})
    )
    timing = table(
        ["Adapter", "1 credential", "32 credentials", "128 credentials"],
        [
            [
                escape(name),
                *(escape(str(result["median_us_per_record"][str(size)])) for size in (1, 32, 128)),
            ]
            for name, result in results.items()
        ],
    )
    unavailable = "".join(
        f'<p class="notice"><b>{escape(name)} unavailable.</b> {escape(reason)}</p>'
        for name, reason in report.get("unavailable", {}).items()
    )
    versions = " &nbsp; / &nbsp; ".join(
        f"{escape(k)} {escape(v)}" for k, v in report["versions"].items()
    )
    cohort = ""
    if "cohort" in report:
        mix = Counter(case["category"] for case in corpus)
        composition = ""
        if len(mix) > 1:
            category, count = mix.most_common(1)[0]
            composition = (
                f" Each case has equal weight. The largest category, {escape(category)}, "
                f"supplies {count} of {len(corpus)} cases."
            )
        cohort = f'<p class="notice">{escape(report["cohort"])}{composition}</p>'
    quality = quality_table(report)
    reference = reference_run()
    body = f"""<section id="quality"><h2>Output quality</h2>{quality}{cohort}{unavailable}</section>
{password_comparison(results)}
<section id="latency"><h2>Registry latency</h2><p>Reference run on {escape(reference["cpu"])}. Each sample pairs Hushfang with the standard formatter on the same input.</p>{latency_html(reference)}</section>
<section id="timing"><h2>Adapter formatting time</h2><p>Median microseconds per record across {report["repeats"]} batches of {report["iterations"]} calls after warm-up. Registration and I/O are excluded.</p>{timing}</section>
<section id="cases"><div class="heading"><h2>Case explorer</h2><output id="count" aria-live="polite">{len(catalog)} cases</output></div>
<div class="filters"><label>Find a case<input type="search" id="query" placeholder="Case name or ID"></label><label>Category<select id="category"><option value="">All categories</option>{options}</select></label><label>Visible canaries<select id="exposed"><option value="">All results</option>{adapter_options}</select></label><label class="check"><input type="checkbox" id="mismatch"> Differences only</label></div>
{"".join(catalog)}<p id="empty" hidden>No matching cases.</p></section>
<section id="run-details"><h2>About this run</h2><!--run-metadata--><p class="env">{escape(report["platform"])}<br>{versions}</p></section>"""
    return page(
        title or ("Runtime comparison" if "cohort" in report else "Redaction report"),
        f"Python {report['python']}  /  {len(catalog)} cases  /  {len(results)} active adapters",
        body,
        '<a href="#quality">Quality</a><a href="#latency">Latency</a><a href="#cases">Cases</a>',
        site_root=site_root,
        font_stylesheet=font_stylesheet,
        is_report_index=is_report_index,
    )


def matrix_report(folder: Path) -> None:
    entries = []
    for path in folder.glob("*/results.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        if (
            not all(path.with_suffix(suffix).is_file() for suffix in (".html", ".md"))
            or "hushfang" not in data["results"]
        ):
            raise ValueError(f"Incomplete report in {path.parent.name}")
        entries.append((tuple(map(int, data["python"].split("."))), path, data))
    if not entries:
        raise ValueError("No per-version reports found")
    rows = []
    md = [
        "# Hushbench Python matrix",
        "",
        "| Python | Hushfang exact | Visible canaries | Unavailable | Report |",
        "| --- | ---: | ---: | --- | --- |",
    ]
    for _, path, data in sorted(entries):
        t = data["results"]["hushfang"]["totals"]
        href = f"{path.parent.name}/results.html"
        missing = ", ".join(data.get("unavailable", {})) or "None"
        values = [
            data["python"],
            f"{t['exact']}/{t['records']}",
            f"{t['observed_leaks']}/{t['sensitive_records']}",
            missing,
        ]
        links = f'<a href="{escape(href)}">Bundled corpus</a>'
        external = path.parent / "public-vectors" / "results.html"
        if external.is_file():
            links += f' &middot; <a href="{escape(external.relative_to(folder).as_posix())}">Public vectors</a>'
        rows.append([*(escape(v) for v in values), links])
        md.append("| " + " | ".join(values) + f" | [View]({path.parent.name}/results.md) |")
    body = table(
        ["Python", "Hushfang exact", "Visible canaries", "Unavailable", "Per-version results"], rows
    )
    (folder / "index.html").write_text(
        page("Python compatibility", f"{len(rows)} interpreter runs", body), encoding="utf-8"
    )
    (folder / "index.md").write_text("\n".join(md) + "\n", encoding="utf-8")
