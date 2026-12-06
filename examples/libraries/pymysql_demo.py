# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "pymysql==1.2.4"]
# ///
"""PyMySQL: a refused connection keeps the password in the frame variables a reporter prints."""

import logging
import sys
import traceback

import pymysql

from hushfang import RedactingFormatter, SecretRegistry, SecretText

DB_PASSWORD = SecretText("Tr0ub4dor&3-horse")
registry = SecretRegistry()
registry.register(DB_PASSWORD)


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
        pymysql.connect(
            host="127.0.0.1",
            port=1,
            user="app",
            password=DB_PASSWORD.get_secret_value(),
            database="orders",
            connect_timeout=1,
        )
    except pymysql.err.OperationalError:
        log.exception("database unavailable request=r-17")


main()
