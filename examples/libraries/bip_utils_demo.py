# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "bip-utils==2.14.1"]
# ///
"""bip-utils: a bad checksum keeps the phrase in frame variables; a child key needs its own registration."""

import logging
import sys
import traceback

from bip_utils import Bip39SeedGenerator, Bip44, Bip44Changes, Bip44Coins, MnemonicChecksumError

from hushfang import RedactingFormatter, SecretKey, SecretMnemonic, SecretRegistry

# A public BIP-39 test vector. It holds no funds.
PHRASE = SecretMnemonic(
    "legal winner thank year wave sausage worth useful legal winner thank yellow"
)
registry = SecretRegistry()
registry.register(PHRASE)


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)
log = logging.getLogger("wallet")


def main() -> None:
    try:
        Bip39SeedGenerator(PHRASE.get_secret_value().replace("yellow", "year")).Generate()
    except MnemonicChecksumError:
        log.exception("wallet import failed")

    # The registered phrase already covers its seed and master keys. A child key depends on
    # the derivation path: register it when your code derives it.
    seed = Bip39SeedGenerator(PHRASE.get_secret_value()).Generate()
    account = Bip44.FromSeed(seed, Bip44Coins.ETHEREUM).Purpose().Coin().Account(0)
    child = account.Change(Bip44Changes.CHAIN_EXT).AddressIndex(0)
    registry.register(SecretKey(child.PrivateKey().Raw().ToBytes()))
    log.debug("seed %s", seed.hex())
    log.debug("child key %s", child.PrivateKey().Raw().ToHex())
    log.debug("child address %s", child.PublicKey().ToAddress())


main()
