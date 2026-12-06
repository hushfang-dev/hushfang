# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "pika==1.5.1"]
# ///
"""pika: a refused AMQP connection keeps the broker URL in frame variables."""

import logging
import sys
import traceback

import pika
from pika.exceptions import AMQPConnectionError

from hushfang import RedactingFormatter, SecretDSN, SecretRegistry

BROKER_URL = SecretDSN(
    "amqp://svc-events:kafka-Pa55w0rd_Q7x@127.0.0.1:1/%2F?connection_attempts=1&socket_timeout=1"
)
registry = SecretRegistry()
registry.register(BROKER_URL)


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.WARNING, handlers=[handler], force=True)
logging.getLogger("pika").setLevel(logging.CRITICAL)  # keep the example output short
log = logging.getLogger("events")


def main() -> None:
    url = BROKER_URL.get_secret_value()
    try:
        pika.Connection(pika.URLParameters(url), timeout=1)
    except AMQPConnectionError:
        log.exception("broker unavailable")


main()
