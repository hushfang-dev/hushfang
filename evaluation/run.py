"""Run with python -m evaluation.run after installing the evaluation extra."""

import argparse
import copy
import json
import platform
import statistics
import time
from importlib.metadata import version
from pathlib import Path

from .adapters import ADAPTERS
from .scenarios import CASES, Case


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
    return {"status": status}


def timing(build, size, iterations, repeats):
    values = tuple(f"perf-credential-{n:05d}" for n in range(size))
    case = Case(
        "timing",
        values,
        "region=west auth=%s",
        "region=west auth=***",
        args=(values[-1],),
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


def totals(cases):
    statuses = [entry["status"] for entry in cases.values()]
    clean = [case for case in CASES if not case.forbidden]
    return {
        "records": len(cases),
        "exact": statuses.count("exact"),
        "sensitive_records": len(cases) - len(clean),
        "observed_leaks": statuses.count("leaked"),
        "public_controls": len(clean),
        "public_controls_intact": sum(
            cases[case.name]["status"] == "exact" for case in clean
        ),
        "setup_errors": statuses.count("setup error"),
        "render_errors": statuses.count("render error"),
        "dropped": statuses.count("dropped"),
    }


def evaluate(iterations, repeats):
    if len({c.name for c in CASES}) != len(CASES):
        raise ValueError("Case names must be unique")
    baseline = ADAPTERS["stdlib"]
    for case in CASES:
        raw = baseline(case.secrets, case.fmt)(case.record())
        if not all(token in raw for token in case.forbidden) or (
            not case.forbidden and raw != case.expected
        ):
            raise ValueError(f"Invalid fixture: {case.name}")
        if any(token in case.expected for token in case.forbidden):
            raise ValueError(f"Expected output still contains the canary: {case.name}")
    results = {}
    for name, build in ADAPTERS.items():
        cases = {case.name: score(build, case) for case in CASES}
        results[name] = {
            "cases": cases,
            "totals": totals(cases),
            "median_us_per_record": timed_sizes(build, iterations, repeats),
        }
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "versions": {
            pkg: version(pkg)
            for pkg in (
                "pydantic-secret-logging",
                "pydantic",
                "logmask",
                "loggingredactor",
            )
        },
        "iterations": iterations,
        "repeats": repeats,
        "results": results,
    }


def markdown(report):
    lines = [
        "# Redaction evaluation",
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
            "",
            "| Case | Scope | " + " | ".join(report["results"]) + " |",
            "| --- | --- |" + " --- |" * len(report["results"]),
        ]
    )
    for c in CASES:
        row = [r["cases"][c.name]["status"] for r in report["results"].values()]
        lines.append(f"| {c.name} | {c.scope} | " + " | ".join(row) + " |")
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
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--iterations", type=int, default=250)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if min(args.iterations, args.repeats) < 1:
        parser.error("iterations and repeats must be positive")
    report = evaluate(args.iterations, args.repeats)
    md = markdown(report)
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(md, end="")
    ours = report["results"]["secret-registry"]["cases"]
    return int(
        any(ours[c.name]["status"] != "exact" for c in CASES if c.scope == "supported")
    )


if __name__ == "__main__":
    raise SystemExit(main())
