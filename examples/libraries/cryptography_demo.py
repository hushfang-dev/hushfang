# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "cryptography==51.0.1"]
# ///
"""cryptography: a debug dump of PEM envelopes and a bad key length both carry the private key."""

import logging
import sys
import traceback

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from hushfang import RedactingFormatter, SecretKey, SecretRegistry

# Register the key as it is loaded: 32 raw bytes from a secrets file, here written in hex.
SIGNING_KEY = SecretKey(
    bytes.fromhex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
)
registry = SecretRegistry()
registry.register(SIGNING_KEY)


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)
log = logging.getLogger("signer")


def main() -> None:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(SIGNING_KEY.get_secret_value())
    # A migration script prints the exported key: Hushfang finds the raw key inside each envelope.
    for name, fmt in (
        ("PKCS#8", serialization.PrivateFormat.PKCS8),
        ("OpenSSH", serialization.PrivateFormat.OpenSSH),
    ):
        pem = key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption())
        log.debug("exported %s key\n%s", name, pem.decode().strip())

    # A key file with one trailing byte too many.
    raw = SIGNING_KEY.get_secret_value() + b"\n"
    try:
        ed25519.Ed25519PrivateKey.from_private_bytes(raw)
    except ValueError:
        log.exception("signing key rejected")


main()
