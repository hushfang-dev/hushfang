"""An Elastic APM agent processor backed by a SecretRegistry. elasticapm is not imported here.

Install with ``pip install "hushfang[elasticapm]"`` or bring your own elastic-apm.

The agent loads processors by dotted path, so create the processor in one of your modules and
add its path after the default processors::

    # myservice/observability.py
    apm_redactor = ElasticAPMProcessor(registry)

    ELASTIC_APM = {
        "PROCESSORS": [*default_processors(), "myservice.observability.apm_redactor"],
    }
"""

from typing import Any

from .registry import SecretRegistry

__all__ = ["ElasticAPMProcessor", "default_processors"]


class ElasticAPMProcessor:
    """Mask registered values in every event the agent sends: errors, transactions, spans,
    metric sets and log records forwarded by its logging handler.

    The agent runs processors on the event dictionary before it encodes the event. Error events
    carry the exception message, the culprit, the log message and, with ``CAPTURE_BODY`` or
    ``COLLECT_LOCAL_VARIABLES``, request bodies and frame variables; spans carry
    ``context.db.statement`` and the destination URL. If redaction fails, the event is dropped.
    """

    __name__ = "ElasticAPMProcessor"  # the agent names the processor in its log messages

    def __init__(self, registry: SecretRegistry) -> None:
        if not isinstance(registry, SecretRegistry):
            raise TypeError("Expected a SecretRegistry")
        self._registry = registry

    def __call__(self, client: Any, event: Any) -> Any:
        try:
            return self._registry.redact_data(event)
        except Exception:  # noqa: BLE001 - a false result makes the agent drop the event
            return None

    def __repr__(self) -> str:
        return "ElasticAPMProcessor()"


def default_processors() -> list[str]:
    """The agent's default processor paths, to keep them when you add your own."""
    from elasticapm.conf import Config

    defaults = Config.processors  # the descriptor returns its default on the class
    return list(getattr(defaults, "default", defaults))
