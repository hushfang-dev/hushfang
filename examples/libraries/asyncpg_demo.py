# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "asyncpg==0.32.0"]
# ///
"""asyncpg: a refused connection keeps the DSN and the parsed password in frame variables."""

import asyncio
import logging
import sys
import traceback

import asyncpg

from hushfang import RedactingFormatter, SecretDSN, SecretRegistry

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


async def main() -> None:
    try:
        await asyncpg.connect(DATABASE_URL.get_secret_value(), timeout=1)
    except OSError:
        log.exception("database unavailable request=r-17")


asyncio.run(main())
