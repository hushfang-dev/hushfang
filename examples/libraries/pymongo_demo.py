# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "pymongo==4.20.2"]
# ///
"""PyMongo: an unescaped "@" in the password leaves the URL and its pieces in frame variables."""

import logging
import sys
import traceback

import pymongo
from pymongo.errors import InvalidURI

from hushfang import RedactingFormatter, SecretDSN, SecretRegistry

# The password "Qx7@kL9#mPz2vW8" should have been percent-encoded in the URL.
MONGO_URL = SecretDSN("mongodb://app:Qx7@kL9#mPz2vW8@db.internal:27017/orders")
registry = SecretRegistry()
registry.register(MONGO_URL)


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
        pymongo.MongoClient(MONGO_URL.get_secret_value(), connect=False)
    except InvalidURI:
        log.exception("database configuration rejected")


main()
