"""Score output quality and measure formatting cost for the selected adapters."""

import copy
import platform
import statistics
import sys
import time
from html import escape
from importlib.metadata import version
from itertools import groupby
from operator import itemgetter

from .adapters import ADAPTERS
from .platforms import PLATFORMS, load_platform
from .scenarios import Case, load_corpus


def score(build, case):
    case = copy.deepcopy(case)
    try:
        render = build(case.secrets, case.fmt)
    except Exception as exc:  # noqa: BLE001 - report adapter failures and continue
        return {"status": "setup error", "error": type(exc).__name__}
    try:
        output = render(case.record())
    except Exception as exc:  # noqa: BLE001 - report adapter failures and continue
        return {"status": "render error", "error": type(exc).__name__}
    if not output or output == "[log record omitted: formatting failed]":
        status = "dropped"
    elif output == case.expected:
        status = "exact"
    elif any(token in output for token in case.forbidden):
        status = "leaked"
    else:
        status = "changed"
    return {"status": status, "output": output}


def timing(build, size, iterations, repeats):
    values = tuple(f"perf-credential-{n:05d}" for n in range(size))
    case = Case(
        id="timing",
        name="timing",
        purpose="Measure formatting cost for a known value.",
        scope="supported",
        secrets=list(values),
        msg="region=west auth=%s",
        expected="region=west auth=***",
        forbidden=[values[-1]],
        args=[values[-1]],
    )
    render = build(values, case.fmt)
    for _ in range(20):
        render(case.record())
    samples = []
    for _ in range(repeats):
        start = time.perf_counter_ns()
        for _ in range(iterations):
            render(case.record())
        samples.append((time.perf_counter_ns() - start) / iterations / 1000)
    return round(statistics.median(samples), 2)


def timed_sizes(build, iterations, repeats):
    values = {}
    for size in (1, 32, 128):
        try:
            values[str(size)] = timing(build, size, iterations, repeats)
        except Exception as exc:  # noqa: BLE001 - report adapter failures and continue
            values[str(size)] = type(exc).__name__
    return values


def totals(cases, corpus):
    statuses = [entry["status"] for entry in cases.values()]
    clean = [case for case in corpus if not case.forbidden]
    return {
        "records": len(cases),
        "exact": statuses.count("exact"),
        "sensitive_records": len(cases) - len(clean),
        "observed_leaks": statuses.count("leaked"),
        "public_controls": len(clean),
        "public_controls_intact": sum(cases[case.id]["status"] == "exact" for case in clean),
        "setup_errors": statuses.count("setup error"),
        "render_errors": statuses.count("render error"),
        "dropped": statuses.count("dropped"),
    }


def evaluate(iterations, repeats, corpus=None, adapters=None):
    corpus = load_corpus() if corpus is None else corpus
    selected = list(ADAPTERS) if adapters is None else adapters
    unavailable = {}
    results = {}
    versions = {"hushbench": version("hushbench"), "pydantic": version("pydantic")}
    for name in selected:
        if name == "logmask" and sys.version_info < (3, 12):
            unavailable[name] = "logmask 0.1.5 requires Python 3.12 or newer"
            continue
        if name in PLATFORMS:
            build, versions[name] = load_platform(name)
        else:
            build = ADAPTERS[name]
            if name != "stdlib":
                package = "hushfang" if name == "hushfang-tokens" else name
                versions[package] = version(package)
        cases = {case.id: score(build, case) for case in corpus}
        results[name] = {
            "cases": cases,
            "totals": totals(cases, corpus),
            "median_us_per_record": timed_sizes(build, iterations, repeats),
        }
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "schema_version": 1,
        "versions": versions,
        "unavailable": unavailable,
        "corpus": [
            {
                "id": c.id,
                "name": c.name,
                "scope": c.scope,
                "purpose": c.purpose,
                "category": c.category,
                "expected": c.expected,
                "input": ADAPTERS["stdlib"](c.secrets, c.fmt)(c.record()),
            }
            for c in corpus
        ],
        "iterations": iterations,
        "repeats": repeats,
        "results": results,
    }


def markdown(report):
    lines = [
        "# Hushbench | Redaction Suite",
        "",
        f"Python {report['python']} on {report['platform']}.",
        ", ".join(f"{k} {v}" for k, v in report["versions"].items()) + ".",
        "",
        "| Adapter | Exact / all | Canary visible / sensitive | Clean intact / clean | Setup or render errors | Dropped |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, result in report["results"].items():
        t = result["totals"]
        lines.append(
            f"| {name} | {t['exact']}/{t['records']} | {t['observed_leaks']}/{t['sensitive_records']} | "
            f"{t['public_controls_intact']}/{t['public_controls']} | {t['setup_errors'] + t['render_errors']} | {t['dropped']} |"
        )
    lines.extend(
        [
            "",
            "Errors and drops fail exact output and produce no observed leak. Read these columns together.",
        ]
    )
    if "cohort" in report:
        lines.extend(["", report["cohort"]])
    by_category = itemgetter("category")
    for category, cases in groupby(sorted(report["corpus"], key=by_category), key=by_category):
        lines.extend(
            [
                "",
                f"## {category.replace('-', ' ').capitalize()}",
                "",
                "| Case | Scope | " + " | ".join(report["results"]) + " |",
                "| --- | --- |" + " --- |" * len(report["results"]),
            ]
        )
        for c in cases:
            row = [r["cases"][c["id"]]["status"] for r in report["results"].values()]
            name = escape(c["name"]).replace("|", "&#124;").replace("\n", " ")
            lines.append(f"| {name} | {c['scope']} | " + " | ".join(row) + " |")
    lines.extend(
        [
            "",
            "## Median microseconds per formatted record",
            "",
            f"Median of {report['repeats']} batches of {report['iterations']} calls after warm-up. Lower is faster.",
            "",
            "| Adapter | 1 secret | 32 secrets | 128 secrets |",
            "| --- | ---: | ---: | ---: |",
        ]
    )
    for name, result in report["results"].items():
        lines.append(
            f"| {name} | "
            + " | ".join(str(v) for v in result["median_us_per_record"].values())
            + " |"
        )
    lines.extend(
        [
            "",
            "The [registry latency study](https://github.com/yupasik/hushfang/blob/1a1fda46ad239c53e15324972bfdd4874e46f925/benchmark/LATENCY.md) measures incremental formatter cost up to one million registered secrets.",
        ]
    )
    for adapter, reason in report["unavailable"].items():
        lines.extend(["", f"Unavailable: {adapter} ({reason})."])
    return "\n".join(lines) + "\n"
