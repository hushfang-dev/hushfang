"""structlog processors backed by a SecretRegistry. structlog itself is not imported here.

Install with ``pip install "hushfang[structlog]"`` or bring your own structlog.
"""

from collections.abc import Callable, Collection, Mapping, MutableMapping
from typing import Any

from .registry import SecretRegistry, _mask_fields

__all__ = ["MaskFields", "RedactingProcessor"]

_OMITTED = "[log event omitted: redaction failed]"


class RedactingProcessor:
    """Mask registered values in the rendered line. Place it after the renderer.

    The processor receives the renderer's ``str`` or ``bytes`` output. At that point the
    traceback, ``repr()`` of arbitrary objects and JSON escapes are all part of the text, so the
    registry sees exactly what the destination will store. It rejects an event dictionary,
    because masking only some objects inside an event before rendering would be a silent gap.
    """

    def __init__(self, registry: SecretRegistry) -> None:
        if not isinstance(registry, SecretRegistry):
            raise TypeError("Expected a SecretRegistry")
        self._registry = registry

    def __call__(self, logger: object, method_name: str, event: object) -> str | bytes:
        if isinstance(event, str):
            return self._redact(self._registry.redact, event, _OMITTED)
        if isinstance(event, (bytes, bytearray)):
            return self._redact(self._registry.redact_bytes, bytes(event), _OMITTED.encode())
        raise TypeError(
            "RedactingProcessor must follow the renderer (for example JSONRenderer or "
            f"ConsoleRenderer), got {type(event).__name__}"
        )

    @staticmethod
    def _redact(redact: Callable[[Any], Any], value: Any, fallback: Any) -> Any:
        try:
            return redact(value)
        except Exception:  # noqa: BLE001 - never return the unredacted line
            return fallback


class MaskFields:
    """Replace the values of named keys in an event dictionary with a mask.

    Use it before the renderer for fields whose values were never registered, such as a
    password in a request payload. Nested mappings, lists and tuples are copied, never mutated.
    Keys match regardless of case, as in ``RedactingFormatter(mask_extra=...)``.
    """

    def __init__(self, fields: Collection[str], *, mask: str = "***") -> None:
        if isinstance(fields, str):
            raise TypeError("Pass a collection of field names")
        self._fields = frozenset(field.casefold() for field in fields)
        self._mask = mask

    def __call__(
        self, logger: object, method_name: str, event_dict: MutableMapping[str, Any]
    ) -> MutableMapping[str, Any]:
        if not isinstance(event_dict, Mapping):
            raise TypeError("MaskFields must run before the renderer")
        for key, value in list(event_dict.items()):
            if isinstance(key, str) and key.casefold() in self._fields:
                event_dict[key] = self._mask
            else:
                event_dict[key] = _mask_fields(value, self._fields, self._mask)
        return event_dict
