"""Standalone, offline HTML reports. All fixture-derived text is HTML-escaped."""

import json
from base64 import b64encode
from html import escape
from importlib.resources import files
from pathlib import Path


def page(title: str, subtitle: str, body: str, nav: str = "") -> str:
    assets = files(__name__.rpartition(".")[0])
    css = assets.joinpath("report.css").read_text(encoding="utf-8")
    js = assets.joinpath("report.js").read_text(encoding="utf-8")
    icon = b64encode(assets.joinpath("hushfang-icon.png").read_bytes()).decode("ascii")
    art = b64encode(assets.joinpath("report-paper.jpg").read_bytes()).decode("ascii")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="data:image/png;base64,{icon}"><title>{escape(title)} | Hushbench</title><style>{css}</style></head><body>
<header><div class="wrap bar"><b class="brand"><img src="data:image/png;base64,{icon}" alt="">Hushbench</b><nav>{nav}</nav></div></header>
<main class="wrap"><div class="mast"><div><h1>{escape(title)}</h1><p class="sub">{escape(subtitle)}</p></div><img class="art" src="data:image/jpeg;base64,{art}" alt=""></div>{body}</main>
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
        "Select a result to inspect the exact log output.</p></div>"
        f"{matrix}</section>"
    )


def html_report(report) -> str:
    results = report["results"]
    cards = []
    for name, result in results.items():
        t = result["totals"]
        cards.append(
            f'<article><h3>{escape(name)}</h3><div class="big">{t["exact"]}<small> / {t["records"]}</small></div>'
            f'<div class="caption">exact outputs</div><progress aria-label="Exact outputs" max="{t["records"]}" value="{t["exact"]}"></progress>'
            f"<dl><dt>Visible canaries</dt><dd>{t['observed_leaks']}/{t['sensitive_records']}</dd>"
            f"<dt>Public controls intact</dt><dd>{t['public_controls_intact']}/{t['public_controls']}</dd>"
            f"<dt>Errors / drops</dt><dd>{t['setup_errors'] + t['render_errors']} / {t['dropped']}</dd></dl></article>"
        )
    catalog = []
    for case in report["corpus"]:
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
        mismatch = any(r["status"] != "exact" for r in outcomes.values())
        catalog.append(
            f'<details id="case-{escape(case["id"])}" data-category="{escape(case["category"])}" data-search="{escape((name + " " + case["id"]).lower())}" data-mismatch="{int(mismatch)}">'
            f'<summary><span><b>{escape(name)}</b><small>{escape(case["category"])} / {escape(case["scope"])}</small></span><span class="labels">{labels}</span></summary>'
            f'<div class="detail"><p><code>{escape(case["id"])}</code> &middot; {escape(case["purpose"])}</p><div class="pair"><div><h4>Unmasked input</h4><pre>{escape(case["input"])}</pre></div>'
            f'<div><h4>Expected output</h4><pre>{escape(case["expected"])}</pre></div></div><div class="pair actual">{actual}</div></div></details>'
        )
    options = "".join(
        f"<option>{escape(c)}</option>" for c in sorted({c["category"] for c in report["corpus"]})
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
        for name, reason in report["unavailable"].items()
    )
    versions = " &nbsp; / &nbsp; ".join(
        f"{escape(k)} {escape(v)}" for k, v in report["versions"].items()
    )
    body = f"""{password_comparison(results)}<section id="quality"><h2>Output quality</h2><div class="cards">{"".join(cards)}</div>{unavailable}</section>
<section id="cases"><div class="heading"><h2>Case explorer</h2><output id="count" aria-live="polite">{len(catalog)} cases</output></div>
<div class="filters"><label>Find a case<input type="search" id="query" placeholder="Case name or ID"></label><label>Category<select id="category"><option value="">All categories</option>{options}</select></label><label class="check"><input type="checkbox" id="mismatch"> Differences only</label></div>
{"".join(catalog)}<p id="empty" hidden>No matching cases.</p></section>
<section id="timing"><h2>Formatting time</h2><p>Median microseconds per record across {report["repeats"]} batches of {report["iterations"]} calls after warm-up. Registration and I/O are excluded.</p>{timing}</section>
<section><h2>Environment</h2><p class="env">{escape(report["platform"])}<br>{versions}</p></section>"""
    return page(
        "Redaction report",
        f"Python {report['python']}  /  {len(catalog)} cases  /  {len(results)} active adapters",
        body,
        '<a href="#quality">Quality</a><a href="#cases">Cases</a><a href="#timing">Timing</a>',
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
        missing = ", ".join(data["unavailable"]) or "None"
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
