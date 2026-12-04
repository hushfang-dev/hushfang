"""Compatibility imports for the original evaluation corpus."""

from benchmark.hushbench.scenarios import Case, load_corpus

CASES = load_corpus()
__all__ = ["CASES", "Case"]
