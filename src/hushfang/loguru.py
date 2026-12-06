"""A loguru sink wrapper backed by a SecretRegistry. loguru itself is not imported here.

Install with ``pip install "hushfang[loguru]"`` or bring your own loguru.
"""

from collections.abc import Callable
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
        self._write(text)

    def flush(self) -> None:
        flush = getattr(self._sink, "flush", None)
        if callable(flush):
            flush()

    def __repr__(self) -> str:
        return f"RedactingSink({self._sink!r})"
