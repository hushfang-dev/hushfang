# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "psycopg[binary]==3.3.9"]
# ///
"""psycopg: a refused connection keeps the DSN in the frame variables an error reporter prints."""

import logging
import sys
import traceback

import psycopg

from hushfang import RedactingFormatter, SecretDSN, SecretRegistry

# Port 1 refuses the connection, so the example runs without a database.
DATABASE_URL = SecretDSN("postgresql://app:Tr0ub4dor&3-horse@127.0.0.1:1/orders")
registry = SecretRegistry()
registry.register(DATABASE_URL)


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
log = logging.getLogger("orders")


def main() -> None:
    try:
        psycopg.connect(DATABASE_URL.get_secret_value(), connect_timeout=1)
    except psycopg.OperationalError:
        log.exception("database unavailable request=r-17")


main()
