# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "confluent-kafka==2.16.2"]
# ///
"""confluent-kafka: the client configuration with sasl.password sits in the caller's variables."""

import logging
import sys
import traceback

from confluent_kafka import KafkaException
from confluent_kafka.admin import AdminClient

from hushfang import RedactingFormatter, SecretRegistry, SecretText

SASL_PASSWORD = SecretText("kafka-Pa55w0rd_Q7x")
registry = SecretRegistry()
registry.register(SASL_PASSWORD)


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.WARNING, handlers=[handler], force=True)
log = logging.getLogger("events")


def main() -> None:
    config = {
        "bootstrap.servers": "127.0.0.1:1",
        "security.protocol": "SASL_PLAINTEXT",
        "sasl.mechanisms": "PLAIN",
        "sasl.username": "svc-events",
        "sasl.password": SASL_PASSWORD.get_secret_value(),
        # Route librdkafka's own messages into Python logging; it writes to stderr otherwise.
        "logger": logging.getLogger("rdkafka"),
        "log_level": 0,
    }
    try:
        AdminClient(config).list_topics(timeout=1)
    except KafkaException:
        log.exception("topic listing failed")


main()
