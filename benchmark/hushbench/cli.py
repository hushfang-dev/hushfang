"""Compare redaction adapters on a corpus of synthetic logs."""

import argparse
import json
from pathlib import Path

from .adapters import ADAPTERS
from .platforms import PLATFORMS, accepts_text
from .report import html_report, matrix_report
from .run import evaluate, markdown
from .scenarios import load_corpus


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hushbench", description=__doc__)
    parser.add_argument("--corpus", type=Path, help="A corpus directory or one JSON fixture file")
    parser.add_argument(
        "--list", action="store_true", help="List selected cases without running adapters"
    )
    parser.add_argument("--category", help="Run one category")
    parser.add_argument(
        "--adapter",
        choices=[*ADAPTERS, *PLATFORMS],
        action="append",
        help="Select an adapter; repeat to compare",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write results.html, results.json and results.md into this directory",
    )
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument(
        "--matrix", type=Path, help="Build an index from per-version reports in this directory"
    )
    parser.add_argument("--iterations", type=int, default=250)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument(
        "--runtimes",
        action="store_true",
        help="Compare platform maskers on the common text-registration cohort",
    )
    args = parser.parse_args(argv)
    if args.matrix:
        try:
            matrix_report(args.matrix)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        return 0
    if min(args.iterations, args.repeats) < 1:
        parser.error("iterations and repeats must be positive")
    try:
        cases = load_corpus(args.corpus)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.category:
        cases = [c for c in cases if c.category == args.category]
    selected = args.adapter
    compare_runtimes = args.runtimes or any(name in PLATFORMS for name in selected or ())
    omitted = 0
    if compare_runtimes:
        selected = selected or [*ADAPTERS, *PLATFORMS]
        total = len(cases)
        cases = [case for case in cases if accepts_text(case.secrets)]
        omitted = total - len(cases)
    if not cases:
        parser.error("No cases matched the selected category")
    if args.list:
        for case in cases:
            print(f"{case.category:15} {case.scope:12} {case.id}")
        return 0
    try:
        report = evaluate(args.iterations, args.repeats, cases, selected)
    except ImportError as exc:
        if compare_runtimes:
            parser.error(f"{exc}. Install the comparison dependencies with 'task bench:runtimes'.")
        parser.error(str(exc))
    except (OSError, RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    if compare_runtimes:
        report["cohort"] = (
            f"Shared text-registration cohort. All adapters received the same {len(cases)} cases. "
            f"{omitted} cases requiring binary registration were excluded for every adapter. "
            "Airflow uses its stdlib filter. Actions Runner receives the rendered text via "
            "Python.NET. Runner timings include interop."
        )
    md = markdown(report)
    encoded = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "results.html").write_text(html_report(report), encoding="utf-8")
        (args.output / "results.md").write_text(md, encoding="utf-8")
        (args.output / "results.json").write_text(encoded, encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    if args.json:
        args.json.write_text(encoded, encoding="utf-8")
    print(md, end="")
    if not report["results"]:
        return 1
    contracts = {
        "hushfang": {"supported", "token-policy", "default-policy"},
        "hushfang-tokens": {"supported", "token-policy"},
    }
    for adapter, scopes in contracts.items():
        if adapter in report["results"]:
            outcomes = report["results"][adapter]["cases"]
            if any(outcomes[c.id]["status"] != "exact" for c in cases if c.scope in scopes):
                return 1
    return 0
