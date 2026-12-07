"""Measure incremental formatter latency as a known-value registry grows."""

import argparse
import hashlib
import json
import logging
import math
import os
import platform
import statistics
import subprocess
import sys
from datetime import UTC, datetime
from importlib.metadata import version
from importlib.resources import files
from pathlib import Path
from time import perf_counter_ns

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry, SecretURL

SIZES = (1, 10, 100, 1_000, 10_000, 100_000, 1_000_000)
# Distinct five-character pieces that `url` can generate: an upper-case letter, a digit,
# two base-36 characters and `q`, so each one mixes case and digits like a password piece.
_BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"
URL_LIMIT = 26 * 10 * 36**2
URL_SIZES = (1, 10, 100, 1_000, 10_000, 100_000)
MESSAGE = "request=r-17 attempt=2 credential=%s"


def token(index: int) -> str:
    # A unique suffix and deterministic mixed prefixes avoid a shared leading literal.
    prefix = hashlib.blake2s(index.to_bytes(8, "big"), digest_size=12).hexdigest()
    return f"{prefix}{index:08x}"


def url(index: int) -> tuple[SecretURL, str]:
    """A URL whose unescaped password leaves a distinct 5-character piece after its slash."""
    if not 0 <= index < URL_LIMIT:
        raise ValueError(f"The URL cohort supports up to {URL_LIMIT:,} values")
    rest, letter = divmod(index, 26)
    rest, digit = divmod(rest, 10)
    piece = f"{chr(65 + letter)}{digit}{_BASE36[rest // 36]}{_BASE36[rest % 36]}q"
    password = f"h{hashlib.blake2s(index.to_bytes(8, 'big'), digest_size=6).hexdigest()}Qa/{piece}"
    return SecretURL(f"redis://:{password}@cache:6379/0"), piece


def measure_calls(plain, protected, value: str, expected: str, samples: int) -> dict:
    def record():
        return logging.LogRecord("client", logging.INFO, "", 1, MESSAGE, (value,), None)

    plain_record, protected_record = record(), record()
    calls = [(plain.format, plain_record), (protected.format, protected_record)]
    for (render, event), wanted in zip(calls, [MESSAGE % value, expected], strict=True):
        if render(event) != wanted:
            raise ValueError("Unexpected formatter output during warm-up")
    elapsed: list[list[int]] = [[], []]
    for i in range(samples):
        for j in (0, 1) if i % 2 == 0 else (1, 0):
            render, event = calls[j]
            start = perf_counter_ns()
            render(event)
            elapsed[j].append(perf_counter_ns() - start)
    baseline, masked = elapsed
    overhead = [m - b for m, b in zip(masked, baseline, strict=True)]
    return {
        "stdlib_p50_ns": statistics.median(baseline),
        "hushfang_p50_ns": statistics.median(masked),
        "hushfang_p95_ns": sorted(masked)[math.ceil(samples * 0.95) - 1],
        "added_p50_ns": statistics.median(overhead),
    }


def peak_mib() -> float | None:
    if sys.platform not in {"linux", "darwin"}:
        return None
    import resource

    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(rss / (1024**2 if sys.platform == "darwin" else 1024), 1)


def measure_size(size: int, samples: int, kind: str = "tokens") -> dict:
    if kind == "urls":
        urls = [url(i) for i in range(size)]
        values = [value for value, _ in urls]
        last = urls[-1][1]
        del urls
    else:
        values = [SecretStr(token(i)) for i in range(size)]
        last = values[-1].get_secret_value()
    registry = SecretRegistry(token_mode="exact")
    start = perf_counter_ns()
    registry.register(*values)
    registration_ns = perf_counter_ns() - start
    del values
    plain = logging.Formatter("%(message)s")
    protected = RedactingFormatter(registry, "%(message)s")
    public = "g" * len(last)
    miss = measure_calls(plain, protected, public, MESSAGE % public, samples)
    hit = measure_calls(plain, protected, last, MESSAGE % "***", samples)
    return {
        "values": size,
        "registration_ns": registration_ns,
        "peak_process_mib": peak_mib(),
        "miss": miss,
        "hit": hit,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sizes",
        nargs="+",
        type=int,
        help=f"Registry sizes (default: {', '.join(map(str, SIZES))}; "
        f"with --values urls: {', '.join(map(str, URL_SIZES))})",
    )
    parser.add_argument("--samples", type=int, default=31)
    parser.add_argument("--output", type=Path, default=Path("hushbench-report/latency"))
    parser.add_argument(
        "--values",
        choices=("tokens", "urls"),
        default="tokens",
        help="Register 32-character tokens, or URLs with short password pieces",
    )
    parser.add_argument("--worker", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    sizes = [args.worker] if args.worker is not None else args.sizes
    if sizes is None:
        sizes = URL_SIZES if args.values == "urls" else SIZES
    if min(sizes) < 1 or args.samples < 1:
        parser.error("Sizes and sample counts must be positive")
    if args.values == "urls" and max(sizes) > URL_LIMIT:
        parser.error(f"The URL cohort supports up to {URL_LIMIT:,} registered values")
    if args.worker is not None:
        print(json.dumps(measure_size(args.worker, args.samples, args.values)))
        return

    cpu = platform.processor() or platform.machine()
    if sys.platform == "darwin":
        probe = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True)
        if probe.returncode == 0:
            cpu = probe.stdout.decode().strip()
    report = {
        "schema_version": 1,
        "date_utc": datetime.now(UTC).date().isoformat(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu": cpu,
        "hushfang": version("hushfang"),
        "matcher_sha256": hashlib.sha256(
            files("hushfang").joinpath("matching.py").read_bytes()
        ).hexdigest(),
        "pydantic": version("pydantic"),
        "samples": args.samples,
        "values_kind": args.values,
        "message_bytes": len(
            (MESSAGE % (url(0)[1] if args.values == "urls" else token(0))).encode()
        ),
        "rows": [],
    }
    for size in sorted(set(sizes)):
        print(f"Measuring {size:,} registered values", file=sys.stderr, flush=True)
        result = subprocess.check_output(
            [
                sys.executable,
                "-m",
                "hushbench.latency",
                "--worker",
                str(size),
                "--samples",
                str(args.samples),
                "--values",
                args.values,
            ],
            env={**os.environ, "PYTHONHASHSEED": "7"},
            text=True,
        )
        report["rows"].append(json.loads(result))
    from .latency_report import latency_markdown
    from .report import latency_html, page

    args.output.mkdir(exist_ok=True, parents=True)
    (args.output / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (args.output / "results.md").write_text(latency_markdown(report), encoding="utf-8")
    (args.output / "results.html").write_text(
        page("Registry latency", f"{len(report['rows'])} registry sizes", latency_html(report)),
        encoding="utf-8",
    )
    print(args.output / "results.html")


if __name__ == "__main__":
    main()
