"""Redact text that a library prints instead of logging.

`print()` in `http.client` debug output, the default `warnings` display and a handler a
library adds to `sys.stdout` itself, such as SQLAlchemy's `echo=True`, write to the
standard streams without a formatter. `RedactingStream` wraps such a stream and redacts
each line before it reaches the stream.
"""

from __future__ import annotations

import io
import os
import re
import sys
import threading
import weakref
from collections.abc import Callable
from typing import Any, TextIO

from .registry import SecretRegistry

__all__ = ["RedactingStream", "redact_std_streams"]

# A line longer than this is written in parts, so output without newlines cannot grow the
# buffer without bound. A part ends after a space or tab, never inside a match, and the last
# _HOLD characters, or the longest registered spelling, stay held. A line with no such break
# is held up to _MAX_HELD; past that, its unbroken run is replaced by the mask up to the next
# whitespace, so an unresolved value is never written.
_MAX_PENDING = 1 << 16
_HOLD = 1 << 12
_MAX_HELD = 1 << 20
_SPACE = re.compile(r"\s")


class RedactingStream(io.TextIOBase):
    """A text stream that redacts each line, then writes it to the stream it wraps.

    Text is held until a line ends, so a secret that `print()` writes in pieces is still
    matched whole. `flush()` writes the part of a line that is still held, redacted.
    Bytes written to the wrapped stream's `buffer` or file descriptor bypass the redaction.
    """

    def __init__(self, registry: SecretRegistry, stream: TextIO) -> None:
        super().__init__()
        if isinstance(stream, RedactingStream):
            raise TypeError("The stream already redacts")
        self._registry = registry
        self._stream = stream
        self._parts: list[str] = []
        self._size = 0
        self._limit = _MAX_PENDING
        self._masking = False
        self._lock = threading.RLock()
        if hasattr(os, "register_at_fork"):
            _streams.add(self)

    @property
    def stream(self) -> TextIO:
        """The wrapped stream."""
        return self._stream

    def write(self, text: str) -> int:
        if not isinstance(text, str):
            raise TypeError(f"write() argument must be str, not {type(text).__name__}")
        size = len(text)
        with self._lock:
            if self._masking:
                # The rest of a run that was too long to resolve: drop it up to whitespace.
                space = _SPACE.search(text)
                if space is None:
                    return size
                text = text[space.start() :]
                self._masking = False
            end = max(text.rfind("\n"), text.rfind("\r")) + 1
            if end:
                line = "".join((*self._parts, text[:end]))
                self._parts, self._size, self._limit = [], 0, _MAX_PENDING
                self._stream.write(self._registry.redact(line))
                text = text[end:]
            if text:
                self._parts.append(text)
                self._size += len(text)
            if self._size > self._limit:
                self._spill()
        return size

    @property
    def _pending(self) -> str:
        return "".join(self._parts)

    def _spill(self) -> None:
        pending = self._pending
        head, cut = self._registry._redact_head(pending, _HOLD)
        if cut:
            self._stream.write(head)
            pending = pending[cut:]
        elif len(pending) > _MAX_HELD:
            self._stream.write(self._registry.mask)
            pending = ""
            self._masking = True
        self._parts = [pending] if pending else []
        self._size = len(pending)
        # Look for a cut again once the buffer has grown by another step.
        self._limit = self._size + _MAX_PENDING

    def flush(self) -> None:
        with self._lock:
            if self._parts:
                self._stream.write(self._registry.redact(self._pending))
                self._parts, self._size, self._limit = [], 0, _MAX_PENDING
            self._stream.flush()

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return self._stream.isatty()

    def fileno(self) -> int:
        return self._stream.fileno()

    @property
    def encoding(self) -> str:  # ty: ignore[incompatible-property-override]
        return self._stream.encoding

    @property
    def errors(self) -> str | None:  # ty: ignore[incompatible-property-override]
        return self._stream.errors

    def __getattr__(self, name: str) -> Any:
        # Attributes such as `name`, `mode` or `line_buffering` come from the wrapped stream.
        return getattr(self._stream, name)


_streams: weakref.WeakSet[RedactingStream] = weakref.WeakSet()


def _after_fork() -> None:
    # A thread that held a lock in the parent does not exist in the child.
    for stream in _streams:
        stream._lock = threading.RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def redact_std_streams(registry: SecretRegistry) -> Callable[[], None]:
    """Wrap `sys.stdout` and `sys.stderr` in a `RedactingStream`, and return a function that
    restores them.

    Call it at startup, before libraries create handlers on the standard streams: a handler
    created earlier keeps the stream it was given.
    """
    previous = sys.stdout, sys.stderr
    if previous[0] is not None and not isinstance(previous[0], RedactingStream):
        sys.stdout = RedactingStream(registry, previous[0])
    if previous[1] is not None and not isinstance(previous[1], RedactingStream):
        sys.stderr = RedactingStream(registry, previous[1])

    def restore() -> None:
        for stream in (sys.stdout, sys.stderr):
            if isinstance(stream, RedactingStream):
                stream.flush()
        sys.stdout, sys.stderr = previous

    return restore
