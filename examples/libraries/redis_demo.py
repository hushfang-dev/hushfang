# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "redis==8.2.0"]
# ///
"""redis-py: an unescaped "/" in the password turns part of it into a port error message."""

import logging
import sys

import redis

from hushfang import RedactingFormatter, SecretDSN, SecretRegistry

# The password contains "/", which should have been written as %2F in the URL.
REDIS_URL = SecretDSN("redis://:Zr9!xK2/wq8Lm-Pf3@cache.internal:6379/0")
registry = SecretRegistry()
registry.register(REDIS_URL)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
log = logging.getLogger("sessions")

try:
    redis.Redis.from_url(REDIS_URL.get_secret_value())
except ValueError as error:
    # redis-py reports the piece before "/" as the port: "...integer value as 'Zr9!xK2'".
    log.error("cache configuration rejected: %s", error)
