# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "kafka-python==3.0.13"]
# ///
"""kafka-python: a failed bootstrap keeps the SASL password in the consumer's variables."""

import logging
import sys
import traceback

import kafka
from kafka.errors import KafkaError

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
logging.getLogger("kafka").setLevel(logging.CRITICAL)  # keep the example output short
log = logging.getLogger("events")


def main() -> None:
    try:
        kafka.KafkaConsumer(
            "orders",
            bootstrap_servers="127.0.0.1:1",
            security_protocol="SASL_PLAINTEXT",
            sasl_mechanism="PLAIN",
            sasl_plain_username="svc-events",
            sasl_plain_password=SASL_PASSWORD.get_secret_value(),
            request_timeout_ms=1000,
            bootstrap_timeout_ms=1000,
        )
    except KafkaError:
        log.exception("consumer start failed")


main()
