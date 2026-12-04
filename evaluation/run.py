"""Compatibility entry point for source checkouts. The implementation lives in Hushbench."""

from benchmark.hushbench.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
