"""Research probe for exact literal spans. Run from a synced Hushbench checkout."""

import statistics
from time import perf_counter_ns

from hushbench.latency import MESSAGE, token
from pydantic import SecretStr

from hushfang import SecretRegistry


def indexed_spans(text, forms, lengths):
    for width in lengths:
        for start in range(len(text) - width + 1):
            if text[start : start + width] in forms:
                yield start, start + width


def scan_spans(text, forms):
    for form in forms:
        start = text.find(form)
        while start != -1:
            yield start, start + len(form)
            start = text.find(form, start + 1)


def measure(text, forms, lengths):
    methods = [
        lambda: sorted(scan_spans(text, forms)),
        lambda: sorted(indexed_spans(text, forms, lengths)),
    ]
    if methods[0]() != methods[1]():
        raise ValueError("Different literal spans")
    samples = [[], []]
    for repeat in range(15):
        for i in (0, 1) if repeat % 2 == 0 else (1, 0):
            start = perf_counter_ns()
            methods[i]()
            samples[i].append((perf_counter_ns() - start) / 1000)
    return [statistics.median(batch) for batch in samples]


if __name__ == "__main__":
    print("values  line_bytes  unique_widths  scan_us  length_index_us")
    for size in (1, 1_000, 10_000):
        registry = SecretRegistry()
        registry.register(*(SecretStr(token(i)) for i in range(size)))
        forms = registry._matcher.forms  # Inspect the exact same prepared forms in both trials.
        lengths = sorted({len(form) for form in forms})
        suffix = MESSAGE % token(size - 1)
        for length in (len(suffix), 4096):
            text = "x" * (length - len(suffix)) + suffix
            scan, index = measure(text, forms, lengths)
            print(f"{size:6}  {length:10}  {len(lengths):13}  {scan:7.2f}  {index:15.2f}")
