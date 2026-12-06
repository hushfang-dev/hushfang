# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "pynacl==1.6.2"]
# ///
"""PyNaCl: encoders print the seed, and a typo in the hex seed stays in frame variables."""

import logging
import sys
import traceback

import nacl.encoding
import nacl.exceptions
import nacl.signing

from hushfang import RedactingFormatter, SecretKey, SecretRegistry

SEED_HEX = SecretKey("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
registry = SecretRegistry()
registry.register(SEED_HEX)


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)
log = logging.getLogger("signer")


def main() -> None:
    key = nacl.signing.SigningKey(SEED_HEX.get_secret_value(), encoder=nacl.encoding.HexEncoder)
    log.debug("seed as Base64: %s", key.encode(nacl.encoding.Base64Encoder).decode())
    log.debug("seed bytes: %r", bytes(key))
    log.debug("verify key: %s", key.verify_key.encode(nacl.encoding.HexEncoder).decode())

    typo = SEED_HEX.get_secret_value()[:-1] + "g"
    try:
        nacl.signing.SigningKey(typo, encoder=nacl.encoding.HexEncoder)
    except (ValueError, nacl.exceptions.CryptoError):
        log.exception("signing key rejected")


main()
