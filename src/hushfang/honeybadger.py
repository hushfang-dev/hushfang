"""Honeybadger callbacks backed by a SecretRegistry. honeybadger is not imported here.

Install with ``pip install "hushfang[honeybadger]"`` or bring your own honeybadger.
"""

from typing import Any

from .registry import SecretRegistry

__all__ = ["HoneybadgerRedactor"]


def _repr(value: Any) -> str:
    # honeybadger's StringReprJSONEncoder sends repr() for any object JSON cannot encode.
    try:
        return repr(value)
    except Exception:  # noqa: BLE001 - mirror the encoder
        return "[unserializable]"


class HoneybadgerRedactor:
    """Mask registered values in Honeybadger notices and Insights events.

    A notice carries the exception message, the backtrace, the request context, ``context``
    values and, with ``report_local_variables``, the variables of the failing frame. Objects in
    it are sent as ``repr()``, so the redactor renders them the same way first::

        honeybadger.configure(api_key=..., **HoneybadgerRedactor(registry).options())

    ``before_event`` sees the event you pass to ``honeybadger.event``. Context that you set with
    ``set_event_context`` is merged in after the callback and is not covered.
    If redaction fails, the notice or event is not sent.
    """

    def __init__(self, registry: SecretRegistry) -> None:
        if not isinstance(registry, SecretRegistry):
            raise TypeError("Expected a SecretRegistry")
        self._registry = registry

    def before_notify(self, notice: Any) -> Any:
        try:
            # Notice.payload is a cached property: the redacted copy replaces the cached value.
            vars(notice)["payload"] = self._registry.redact_data(notice.payload, default=_repr)
        except Exception:  # noqa: BLE001 - anything but a Notice filters the notice out
            return None
        return notice

    def before_event(self, event: Any) -> Any:
        try:
            return self._registry.redact_data(event, default=_repr)
        except Exception:  # noqa: BLE001 - False skips the event
            return False

    def options(self, **config: Any) -> dict[str, Any]:
        """Return ``config`` for ``honeybadger.configure`` with both callbacks added."""
        result = dict(config)
        for name in ("before_notify", "before_event"):
            ours = getattr(self, name)
            own = result.get(name)
            result[name] = (
                ours if own is None else _chain(own, ours, keep_none=name == "before_event")
            )
        return result

    def __repr__(self) -> str:
        return "HoneybadgerRedactor()"


def _chain(first: Any, then: Any, *, keep_none: bool = False) -> Any:
    # before_notify drops a notice on None. before_event drops an event on False and treats None
    # as an in-place edit of its input, which must then be redacted too.
    def callback(item: Any) -> Any:
        try:
            result = first(item)
        except Exception:  # noqa: BLE001 - the SDK would send the original input
            return False if keep_none else None
        if result is None and keep_none:
            result = item
        if result is None or result is False:
            return result
        return then(result)

    return callback
