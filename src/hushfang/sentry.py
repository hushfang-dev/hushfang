"""Sentry SDK hooks backed by a SecretRegistry. sentry_sdk is imported only by ``options()``.

Install with ``pip install "hushfang[sentry]"`` or bring your own sentry-sdk.
"""

from collections.abc import Callable
from typing import Any

from .registry import SecretRegistry

__all__ = ["SentryRedactor"]

# Every sentry_sdk.init() hook that receives a payload on its way out, in the SDK versions that
# have it: errors and messages, 2.x transactions, cron check-ins, logs, metrics and 3.x spans.
_HOOKS = (
    "before_send",
    "before_send_transaction",
    "before_send_check_in",
    "before_send_log",
    "before_send_metric",
    "before_send_span",
)
_SPAN_OMITTED = "[span omitted: redaction failed]"

Hook = Callable[[Any, Any], Any]


class SentryRedactor:
    """Mask registered values in everything the Sentry SDK sends.

    The SDK serializes an event before ``before_send``: exception messages, frame local variables
    (``include_local_variables`` is on by default), breadcrumbs, request data, ``extra`` and
    contexts are plain strings at that point. The redactor walks the whole payload and masks
    every string, so the request ID and the failure reason around a credential stay readable.

    ::

        sentry_sdk.init(**SentryRedactor(registry).options(dsn=..., traces_sample_rate=0.2))

    ``options()`` adds the hooks that the installed SDK accepts. Pass your own hooks to it, and
    they run first: the redactor sees what your hook returns, so a value your hook adds is
    masked too. If redaction fails, the event, log, metric or check-in is dropped. A span
    cannot be dropped in Sentry, so it keeps only a fixed name.
    """

    def __init__(self, registry: SecretRegistry) -> None:
        if not isinstance(registry, SecretRegistry):
            raise TypeError("Expected a SecretRegistry")
        self._registry = registry

    def before_send(self, event: Any, hint: Any = None) -> Any:
        """Errors, messages, 2.x transactions and check-ins: dropped if redaction fails."""
        try:
            return self._registry.redact_data(event)
        except Exception:  # noqa: BLE001 - never send the unredacted payload
            return None

    before_send_transaction = before_send
    before_send_check_in = before_send
    before_send_log = before_send
    before_send_metric = before_send

    def before_send_span(self, span: Any, hint: Any = None) -> Any:
        """3.x spans. Sentry keeps the original span if this hook raises, so it never does."""
        try:
            return self._registry.redact_data(span)
        except Exception:  # noqa: BLE001 - see the class docstring
            return {"name": _SPAN_OMITTED, "attributes": {}}

    def options(self, **init_options: Any) -> dict[str, Any]:
        """Return ``init_options`` for ``sentry_sdk.init`` with the redacting hooks added.

        A hook you pass runs first and the redactor runs on its result. Options that are not
        payload hooks pass through unchanged. Hooks the installed SDK does not have are left out.
        """
        from sentry_sdk.consts import DEFAULT_OPTIONS

        result = dict(init_options)
        for name in _HOOKS:
            own = result.get(name)
            if name not in DEFAULT_OPTIONS:
                if own is not None:
                    raise TypeError(f"The installed sentry_sdk has no {name} option")
                continue
            if name == "before_send_span" and not _streams_spans(init_options):
                # sentry-sdk 2.x warns when the hook is set without span streaming.
                if own is None:
                    continue
            ours: Hook = getattr(self, name)
            if own is None:
                result[name] = ours
            elif name == "before_send_span":
                result[name] = _chain_span(own, ours)
            else:
                result[name] = _chain(own, ours)
        return result

    def __repr__(self) -> str:
        return "SentryRedactor()"


def _streams_spans(options: dict[str, Any]) -> bool:
    from sentry_sdk.consts import DEFAULT_OPTIONS

    if "before_send_transaction" not in DEFAULT_OPTIONS:
        return True  # 3.x sends every span on its own
    lifecycle = options.get("trace_lifecycle")
    if lifecycle is None:
        lifecycle = (options.get("_experiments") or {}).get("trace_lifecycle")
    return lifecycle == "stream"


def _chain(first: Hook, then: Hook) -> Hook:
    def hook(payload: Any, hint: Any) -> Any:
        result = first(payload, hint)
        return None if result is None else then(result, hint)

    hook.__name__ = getattr(first, "__name__", "hook")
    return hook


def _chain_span(first: Hook, then: Hook) -> Hook:
    # Sentry keeps the original span when the hook raises or returns something else than a
    # span. Redact the original in those cases instead.
    def hook(span: Any, hint: Any) -> Any:
        try:
            result = first(span, hint)
        except Exception:  # noqa: BLE001 - see above
            result = None
        return then(result if isinstance(result, dict) and "name" in result else span, hint)

    hook.__name__ = getattr(first, "__name__", "hook")
    return hook
