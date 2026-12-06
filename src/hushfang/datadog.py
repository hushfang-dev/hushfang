"""A ddtrace trace filter backed by a SecretRegistry.

Install with ``pip install "hushfang[datadog]"`` or bring your own ddtrace.
"""

import logging
from typing import Any

from ddtrace.trace import TraceFilter

from .registry import SecretRegistry

__all__ = ["RedactingTraceFilter"]

_log = logging.getLogger(__name__)


class RedactingTraceFilter(TraceFilter):
    """Mask registered values in each finished trace before ddtrace encodes it.

    The filter redacts span names, resources (``GET /reset/<token>``, SQL text) and every string
    tag, including the ``error.message`` and ``error.stack`` tags that ddtrace sets for an
    exception::

        tracer.configure(trace_processors=[RedactingTraceFilter(registry)])

    ddtrace keeps span events and span links in read-only native objects. When the attributes of
    an event (such as the one ``span.record_exception`` adds) or of a link contain a registered
    value, the filter cannot mask it and drops the whole trace instead, logging a fixed warning.
    It does the same if redaction fails.
    """

    def __init__(self, registry: SecretRegistry) -> None:
        if not isinstance(registry, SecretRegistry):
            raise TypeError("Expected a SecretRegistry")
        self._registry = registry

    def process_trace(self, trace: list[Any]) -> list[Any] | None:
        try:
            for span in trace:
                if not self._redact(span):
                    _log.warning("Hushfang: trace dropped, a span event holds a registered value")
                    return None
        except Exception:  # noqa: BLE001 - never send the unredacted trace
            _log.warning("Hushfang: trace dropped, redaction failed")
            return None
        return trace

    def _redact(self, span: Any) -> bool:
        registry = self._registry
        span.name = registry.redact(span.name)
        if span.resource:
            span.resource = registry.redact(span.resource)
        for key, value in span.get_tags().items():
            redacted = registry.redact(value)
            if redacted != value:
                span.set_tag(key, redacted)
        for item in (*_items(span, "events"), *_items(span, "links")):
            attributes = getattr(item, "attributes", None) or {}
            name = getattr(item, "name", "")
            if registry.redact_data(attributes) != attributes or registry.redact(name) != name:
                return False
        return True

    def __repr__(self) -> str:
        return "RedactingTraceFilter()"


def _items(span: Any, kind: str) -> list[Any]:
    # ddtrace 4 keeps events and links in native span data, ddtrace 3 in Python attributes.
    getter = getattr(span, f"_get_{kind}", None)
    items = getter() if callable(getter) else getattr(span, f"_{kind}", None) or ()
    return list(items.values() if isinstance(items, dict) else items)
