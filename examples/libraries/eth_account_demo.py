# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "eth-account==0.14.0"]
# ///
"""eth-account: a typo in a recovery phrase puts the whole phrase into the error message."""

import logging
import sys

from eth_account import Account
from eth_keys import keys

from hushfang import RedactingFormatter, SecretKey, SecretMnemonic, SecretRegistry

# A public BIP-39 test vector and the eth-account documentation key. Neither holds funds.
PHRASE = SecretMnemonic(
    "legal winner thank year wave sausage worth useful legal winner thank yellow"
)
PRIVATE_KEY = SecretKey("0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
registry = SecretRegistry()
registry.register(PHRASE, PRIVATE_KEY)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)
log = logging.getLogger("wallet")

Account.enable_unaudited_hdwallet_features()
typo = PHRASE.get_secret_value().replace("yellow", "yelow")
try:
    Account.from_mnemonic(typo)
except Exception as error:  # eth-account raises ValidationError
    log.error("wallet import failed: %s", error)

# eth-keys prints the key itself in repr() and str().
log.debug("loaded %r", keys.PrivateKey(bytes.fromhex(PRIVATE_KEY.get_secret_value()[2:])))
log.debug("address %s", Account.from_key(PRIVATE_KEY.get_secret_value()).address)
