# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "coincurve==21.0.0"]
# ///
"""coincurve: the integer, hex, DER and PEM forms of a secp256k1 key all reveal it."""

import logging
import sys

import coincurve

from hushfang import RedactingFormatter, SecretKey, SecretRegistry

PRIVATE_KEY = SecretKey("0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
registry = SecretRegistry()
registry.register(PRIVATE_KEY)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)
log = logging.getLogger("wallet")

key = coincurve.PrivateKey.from_hex(PRIVATE_KEY.get_secret_value().removeprefix("0x"))
log.debug("scalar: %d", key.to_int())
log.debug("hex: %s", key.to_hex())
log.debug("DER: %s", key.to_der().hex())
log.debug("PEM:\n%s", key.to_pem().decode().strip())
log.debug("public key: %s", key.public_key.format().hex())
