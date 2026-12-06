"""Logfire scrubbing backed by a SecretRegistry.

Install with ``pip install "hushfang[logfire]"`` or bring your own logfire.
"""

from collections.abc import Callable
from typing import Any

from .registry import SecretRegistry

__all__ = ["scrubbing_options"]

_OMITTED = "[value omitted: redaction failed]"


def scrubbing_options(registry: SecretRegistry, **options: Any) -> Any:
    """Return ``logfire.ScrubbingOptions`` that mask registered values in every string.

    Logfire calls ``transform_string`` for span names, messages, attribute values at any depth,
    exception messages and stack traces, status descriptions, event names and log records, before
    its own pattern scrubbing. The registry masks only the registered value, so the rest of the
    string stays searchable. Other options, such as ``extra_patterns``, pass through. A
    ``transform_string`` you pass runs first::

        logfire.configure(scrubbing=scrubbing_options(registry, extra_patterns=["session"]))

    Logfire keeps the original string when the transformer raises, so a failed redaction
    replaces the string with a fixed text instead.
    """
    if not isinstance(registry, SecretRegistry):
        raise TypeError("Expected a SecretRegistry")
    import dataclasses

    import logfire

    if "transform_string" not in {f.name for f in dataclasses.fields(logfire.ScrubbingOptions)}:
        raise RuntimeError("This logfire release has no ScrubbingOptions.transform_string")
    own: Callable[[Any], str] | None = options.pop("transform_string", None)

    def transform_string(value: Any) -> str:
        try:
            return registry.redact(value.value if own is None else own(value))
        except Exception:  # noqa: BLE001 - see the docstring
            return _OMITTED

    return logfire.ScrubbingOptions(transform_string=transform_string, **options)
