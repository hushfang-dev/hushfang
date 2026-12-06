# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "minio==7.2.20"]
# ///
"""minio: the Credentials repr prints the secret key next to the access key."""

import logging
import sys

import minio

from hushfang import RedactingFormatter, SecretCredentials, SecretRegistry

STORAGE_KEYS = SecretCredentials.from_pair(
    "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)
registry = SecretRegistry()
registry.register(STORAGE_KEYS)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)
log = logging.getLogger("uploads")

access_key, _, secret_key = STORAGE_KEYS.get_secret_value().partition(":")
client = minio.Minio("storage.internal:9000", access_key=access_key, secret_key=secret_key)
# A debug line that prints the client's credentials, as a support script might.
log.debug("storage credentials %r", client._provider.retrieve())
