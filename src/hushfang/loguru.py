"""A loguru sink wrapper backed by a SecretRegistry. loguru itself is not imported here.

Install with ``pip install "hushfang[loguru]"`` or bring your own loguru.
"""

import sys
from collections.abc import Callable
from contextlib import suppress
from typing import Any, Protocol

from .registry import SecretRegistry

__all__ = ["RedactingSink"]

_OMITTED = "[log record omitted: redaction failed]\n"


class _Writable(Protocol):
    def write(self, text: str, /) -> Any: ...


class RedactingSink:
    """Mask registered values in each formatted loguru message, then pass it to ``sink``.

    loguru gives a sink the complete line: the formatted message, any ``extra`` fields named in
    the format string and the rendered traceback, including the variable values that
    ``diagnose=True`` prints. Pass a text stream such as ``sys.stderr`` or a callable that
    accepts a string::

        logger.add(RedactingSink(registry, sys.stderr), serialize=True)

    loguru treats the wrapper as a stream without a terminal, so colors are off unless you pass
    ``colorize=True``. Escape codes inserted inside a value can then prevent a match.
    """

    def __init__(self, registry: SecretRegistry, sink: _Writable | Callable[[str], Any]) -> None:
        if not isinstance(registry, SecretRegistry):
            raise TypeError("Expected a SecretRegistry")
        write = getattr(sink, "write", None)
        if callable(write):
            self._write = write
        elif callable(sink):
            self._write = sink
        else:
            raise TypeError("Expected a text stream or a callable that accepts a string")
        self._registry = registry
        self._sink = sink

    def write(self, message: str) -> None:
        try:
            text = self._registry.redact(str(message))
        except Exception:  # noqa: BLE001 - never pass the unredacted line on
            text = _OMITTED
        try:
            self._write(text)
        except Exception:  # noqa: BLE001 - see _report_delivery_failure
            self._report_delivery_failure()

    @staticmethod
    def _report_delivery_failure() -> None:
        # loguru would print the original, unredacted record if an exception escaped the sink.
        with suppress(Exception):  # stderr may itself be the failed destination.
            print("Hushfang: log sink delivery failed", file=sys.stderr)

    def flush(self) -> None:
        try:
            flush = getattr(self._sink, "flush", None)
            if callable(flush):
                flush()
        except Exception:  # noqa: BLE001 - see _report_delivery_failure
            self._report_delivery_failure()

    def __repr__(self) -> str:
        return f"RedactingSink({self._sink!r})"
