# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "bip-utils==2.14.1"]
# ///
"""bip-utils: a bad checksum keeps the phrase in frame variables; derived keys are covered."""

import logging
import sys
import traceback

from bip_utils import Bip39SeedGenerator, Bip44, Bip44Changes, Bip44Coins, MnemonicChecksumError

from hushfang import RedactingFormatter, SecretMnemonic, SecretRegistry

# A public BIP-39 test vector. It holds no funds. Common wallet paths are covered by
# default; name any other path your code derives from.
PHRASE = SecretMnemonic(
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    paths=["m/44'/60'/0'/0/42"],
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

    # The registered phrase covers its seed, master keys and the child keys on common paths
    # and on the paths passed at registration. Addresses and public keys stay visible.
    seed = Bip39SeedGenerator(PHRASE.get_secret_value()).Generate()
    account = Bip44.FromSeed(seed, Bip44Coins.ETHEREUM).Purpose().Coin().Account(0)
    log.debug("seed %s", seed.hex())
    for index in (0, 42):
        child = account.Change(Bip44Changes.CHAIN_EXT).AddressIndex(index)
        log.debug("child %d key %s", index, child.PrivateKey().Raw().ToHex())
        log.debug("child %d address %s", index, child.PublicKey().ToAddress())


main()
