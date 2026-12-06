"""A Bugsnag delivery wrapper backed by a SecretRegistry. bugsnag is imported on first use.

Install with ``pip install "hushfang[bugsnag]"`` or bring your own bugsnag.
"""

import json
from typing import Any

from .registry import SecretRegistry

__all__ = ["RedactingDelivery"]


class RedactingDelivery:
    """Mask registered values in the JSON body that Bugsnag is about to send.

    Bugsnag encodes an event, with its exception message, stack trace, breadcrumbs, metadata
    and request tab, after every callback has run. The wrapper parses that body, masks every
    string except the top-level ``apiKey`` and passes it to the delivery it wraps::

        bugsnag.configure(api_key=..., delivery=RedactingDelivery(registry))

    Without a ``delivery`` argument it wraps Bugsnag's default delivery. If redaction fails, the
    event is not sent and a fixed line is logged through Bugsnag's logger.
    """

    def __init__(self, registry: SecretRegistry, delivery: Any | None = None) -> None:
        if not isinstance(registry, SecretRegistry):
            raise TypeError("Expected a SecretRegistry")
        if delivery is None:
            from bugsnag.delivery import create_default_delivery

            delivery = create_default_delivery()
        self._registry = registry
        self._delivery = delivery

    def deliver(self, config: Any, payload: Any, options: Any = None) -> None:
        try:
            body = self._redact(payload)
        except Exception:  # noqa: BLE001 - never send the unredacted body
            config.logger.warning("Hushfang: Bugsnag event omitted, redaction failed")
            callback = (options or {}).get("post_delivery_callback")
            if callable(callback):
                callback()  # Bugsnag waits for in-flight requests on exit
            return
        self._delivery.deliver(config, body, options)

    def deliver_sessions(self, config: Any, payload: Any, options: Any = None) -> None:
        # Session payloads hold counts, the app and device, and no event text.
        self._delivery.deliver_sessions(config, payload, options)

    def _redact(self, payload: Any) -> str:
        data = json.loads(payload)
        api_key = data.pop("apiKey", None) if isinstance(data, dict) else None
        data = self._registry.redact_data(data)
        if api_key is not None:
            data["apiKey"] = api_key
        return json.dumps(data, separators=(",", ":"))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._delivery, name)

    def __repr__(self) -> str:
        return f"RedactingDelivery({self._delivery!r})"
