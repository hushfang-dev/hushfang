"""A Rollbar payload handler backed by a SecretRegistry. rollbar is not imported here.

Install with ``pip install "hushfang[rollbar]"`` or bring your own pyrollbar.
"""

from typing import Any

from .registry import SecretRegistry

__all__ = ["RollbarPayloadHandler"]


class RollbarPayloadHandler:
    """Mask registered values in each Rollbar item just before it is serialized and sent.

    pyrollbar collects frame local variables by default (``locals.enabled``), shortened to about
    100 characters, plus the exception message, request data and ``extra_data``. Register the
    handler last, after any handler of your own::

        rollbar.events.add_payload_handler(RollbarPayloadHandler(registry))

    Only the ``data`` part of the payload is redacted: the access token next to it must reach
    Rollbar even when your settings registered it. If redaction fails, the item is not sent.
    """

    def __init__(self, registry: SecretRegistry) -> None:
        if not isinstance(registry, SecretRegistry):
            raise TypeError("Expected a SecretRegistry")
        self._registry = registry

    def __call__(self, payload: Any, **kw: Any) -> Any:
        try:
            redacted = dict(payload)
            redacted["data"] = self._registry.redact_data(payload["data"], default=repr)
            return redacted
        except Exception:  # noqa: BLE001 - False stops pyrollbar from sending the item
            return False

    def __repr__(self) -> str:
        return "RollbarPayloadHandler()"
