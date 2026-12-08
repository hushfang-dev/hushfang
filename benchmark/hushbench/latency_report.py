"""Shared tables and measurement notes for the registry scaling experiment."""

import json
from importlib.resources import files

WORKLOAD = (
    "Each row comes from a fresh process with the exact registry. "
    "A single register(*values) call receives distinct synthetic 32-character ASCII SecretStr "
    "tokens. Setup time covers registration, including preparation of encoded forms. "
    "Peak RSS is the worker's process high-water mark, including input objects and temporary "
    "allocations. Linux and macOS report RSS in this experiment."
)
URL_WORKLOAD = (
    "Each row comes from a fresh process with the exact registry. "
    "A single register(*values) call receives distinct synthetic SecretURL values whose "
    "unescaped password leaves a 5-character piece after a slash, the piece that redis-py "
    "reports as a port. The one-match line carries such a piece, so the rows measure the "
    "search for short pieces that stand as whole words. Setup time and peak RSS are measured "
    "as for the token rows."
)
METHOD = (
    "The clean line and the line containing one exact token have equal input length. "
    "Each path first checks the complete output and warms both formatters. "
    "Each subsequent sample times one format(record) call on a prebuilt record. "
    "Stdlib and Hushfang alternate first position in each pair. Added p50 is the median of "
    "the paired differences. P95 is the nearest-rank percentile of individual Hushfang calls. "
    "These measurements exclude logger dispatch, I/O, queueing, contention and field-name rules."
)


def reference_run():
    return json.loads(
        files(__name__.rpartition(".")[0])
        .joinpath("latency-reference.json")
        .read_text(encoding="utf-8")
    )


def workload(run):
    return URL_WORKLOAD if run.get("values_kind") == "urls" else WORKLOAD


def environment(run):
    digest = run.get("matcher_sha256")
    matcher = f" (matcher {digest[:12]})" if digest else ""
    return (
        f"{run['date_utc']} UTC · {run['cpu']} · {run['platform']} · Python {run['python']} · "
        f"Hushfang {run['hushfang']}{matcher} · Pydantic {run['pydantic']} · "
        f"{run['message_bytes']}-byte input · {run['samples']} paired samples per path and size."
    )


def duration(ns):
    if abs(ns) >= 1_000_000_000:
        return f"{ns / 1_000_000_000:,.2f} s"
    if abs(ns) >= 1_000_000:
        return f"{ns / 1_000_000:,.2f} ms"
    return f"{ns / 1_000:,.2f} µs"


def latency_tables(run):
    setup = []
    paths = []
    for row in run["rows"]:
        size = f"{row['values']:,}"
        rss = row["peak_process_mib"]
        setup.append(
            [size, duration(row["registration_ns"]), "n/a" if rss is None else f"{rss:,.1f}"]
        )
        for key, label in (("miss", "Clean"), ("hit", "One match")):
            values = row[key]
            paths.append(
                [
                    size,
                    label,
                    *(
                        duration(values[field])
                        for field in (
                            "stdlib_p50_ns",
                            "hushfang_p50_ns",
                            "added_p50_ns",
                            "hushfang_p95_ns",
                        )
                    ),
                ]
            )
    return [
        (
            "Per log record",
            ["Secrets", "Input", "Stdlib p50", "Hushfang p50", "Added p50", "Hushfang p95"],
            paths,
        ),
        ("Registry preparation", ["Secrets", "Register batch", "Peak process RSS (MiB)"], setup),
    ]


def latency_markdown(run):
    lines = ["# Registry latency", "", environment(run), "", workload(run), "", METHOD]
    for title, headers, rows in latency_tables(run):
        lines.extend(
            [
                "",
                f"## {title}",
                "",
                "| " + " | ".join(headers) + " |",
                "| " + " | ".join("---" for _ in headers) + " |",
            ]
        )
        lines.extend("| " + " | ".join(row) + " |" for row in rows)
    lines.extend(
        [
            "",
            "Reproduce the full sweep with `task bench:latency`. "
            "For a quick run use `task bench:latency -- --sizes 1 1000`.",
        ]
    )
    return "\n".join(lines) + "\n"
