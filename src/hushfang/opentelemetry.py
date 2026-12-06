"""OpenTelemetry SDK processors backed by a SecretRegistry.

Install with ``pip install "hushfang[opentelemetry]"`` or bring your own opentelemetry-sdk.

Wrap the processor that exports, so that the exporter only ever receives redacted data::

    provider.add_span_processor(RedactingSpanProcessor(registry, BatchSpanProcessor(exporter)))
    logs.add_log_record_processor(
        RedactingLogRecordProcessor(registry, BatchLogRecordProcessor(log_exporter))
    )
"""

from collections.abc import Mapping, Sequence
from typing import Any

from opentelemetry.sdk.trace import Event, ReadableSpan
from opentelemetry.trace import Link, Status
from opentelemetry.util.types import Attributes

from .registry import SecretRegistry

__all__ = ["RedactingLogRecordProcessor", "RedactingSpanProcessor"]

_LOG_OMITTED = "[log record omitted: redaction failed]"


def _check(registry: SecretRegistry) -> SecretRegistry:
    if not isinstance(registry, SecretRegistry):
        raise TypeError("Expected a SecretRegistry")
    return registry


def _redact_attributes(registry: SecretRegistry, attributes: Attributes) -> dict[str, Any]:
    # Attribute keys come from code. Values are strings, numbers, booleans, bytes or sequences.
    return {key: registry.redact_data(value) for key, value in (attributes or {}).items()}


def _redact_optional(registry: SecretRegistry, text: str | None) -> str | None:
    return None if text is None else registry.redact(text)


class RedactingSpanProcessor:
    """Pass a redacted copy of each finished span to ``processor``.

    The copy masks registered values in the span name, attributes (``url.full``,
    ``db.query.text``, ``http.request.header.*``), event names and attributes (the
    ``exception.message`` and ``exception.stacktrace`` that ``record_exception`` writes), link
    attributes and the status description. ``on_start`` receives the live span unchanged.
    If redaction fails, the span is not passed on.
    """

    def __init__(self, registry: SecretRegistry, processor: Any) -> None:
        self._registry = _check(registry)
        if not callable(getattr(processor, "on_end", None)):
            raise TypeError("Expected a SpanProcessor, such as BatchSpanProcessor(exporter)")
        self._processor = processor

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        self._processor.on_start(span, parent_context=parent_context)

    def _on_ending(self, span: Any) -> None:
        on_ending = getattr(self._processor, "_on_ending", None)
        if callable(on_ending):
            on_ending(span)

    def on_end(self, span: ReadableSpan) -> None:
        try:
            copy = self.redact_span(span)
        except Exception:  # noqa: BLE001 - never export the unredacted span
            return
        self._processor.on_end(copy)

    def redact_span(self, span: ReadableSpan) -> ReadableSpan:
        """Return a redacted copy of ``span``. The original is not changed."""
        registry = self._registry
        status = span.status
        if status.description:
            status = Status(status.status_code, registry.redact(status.description))
        return ReadableSpan(
            name=registry.redact(span.name),
            context=span.context,
            parent=span.parent,
            resource=span.resource,
            attributes=_redact_attributes(registry, span.attributes),
            events=[
                Event(
                    registry.redact(event.name),
                    _redact_attributes(registry, event.attributes),
                    event.timestamp,
                )
                for event in span.events
            ],
            links=[
                Link(link.context, _redact_attributes(registry, link.attributes))
                for link in span.links
            ],
            kind=span.kind,
            status=status,
            start_time=span.start_time,
            end_time=span.end_time,
            instrumentation_scope=span.instrumentation_scope,
        )

    def shutdown(self) -> None:
        self._processor.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._processor.force_flush(timeout_millis)

    def __repr__(self) -> str:
        return f"RedactingSpanProcessor({self._processor!r})"


class RedactingLogRecordProcessor:
    """Mask registered values in each log record, then pass it to ``processor``.

    OpenTelemetry's ``LoggingHandler`` copies ``exception.message``,
    ``exception.stacktrace`` and every ``extra`` field into attributes, and uses a formatter, if
    one is set, only for the body. This processor redacts the body, including mappings and
    sequences, and every attribute value, in place. Add it before any processor that exports, or
    pass that processor to it. If redaction fails, the body is replaced by a fixed text, and the
    attributes and the event name are removed.
    """

    def __init__(self, registry: SecretRegistry, processor: Any | None = None) -> None:
        self._registry = _check(registry)
        self._forward = None
        if processor is not None:
            # Earlier opentelemetry-sdk releases name the hook ``emit``.
            forward = getattr(processor, "on_emit", None) or getattr(processor, "emit", None)
            if not callable(forward):
                raise TypeError(
                    "Expected a LogRecordProcessor, such as BatchLogRecordProcessor(...)"
                )
            self._forward = forward
        self._processor = processor

    def on_emit(self, log_record: Any) -> None:
        record = getattr(log_record, "log_record", log_record)
        try:
            self._redact(record)
        except Exception:  # noqa: BLE001 - never export the unredacted record
            record.body = _LOG_OMITTED
            self._replace_attributes(record, {})
            if hasattr(record, "event_name"):
                record.event_name = None
        if self._forward is not None:
            self._forward(log_record)

    emit = on_emit

    def _redact(self, record: Any) -> None:
        registry = self._registry
        body = record.body
        if isinstance(body, (str, bytes, Mapping, Sequence)):
            record.body = registry.redact_data(body)
        attributes = record.attributes
        if attributes:
            self._replace_attributes(record, _redact_attributes(registry, attributes))
        event_name = getattr(record, "event_name", None)
        if isinstance(event_name, str):
            record.event_name = registry.redact(event_name)

    @staticmethod
    def _replace_attributes(record: Any, values: dict[str, Any]) -> None:
        attributes = record.attributes
        try:
            for key in list(attributes or ()):
                if key not in values:
                    del attributes[key]
            for key, value in values.items():
                attributes[key] = value
        except TypeError:  # immutable BoundedAttributes in older SDK releases
            record.attributes = values

    def shutdown(self) -> None:
        if self._processor is not None:
            self._processor.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        if self._processor is None:
            return True
        return self._processor.force_flush(timeout_millis)

    def __repr__(self) -> str:
        return f"RedactingLogRecordProcessor({self._processor!r})"
