# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "web3==8.0.0"]
# ///
"""web3: debug request lines and connection errors repeat the RPC project key in the URL."""

import logging
import sys

from web3 import HTTPProvider, Web3

from hushfang import RedactingFormatter, SecretRegistry, SecretURL

# Port 1 on loopback stands in for an unreachable RPC endpoint.
RPC_URL = SecretURL("http://127.0.0.1:1/v3/9aa3d95b3bc440fa88ea12eaa4456161")
registry = SecretRegistry()
registry.register(RPC_URL)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.WARNING, handlers=[handler], force=True)
logging.getLogger("web3.providers.HTTPProvider").setLevel(logging.DEBUG)
log = logging.getLogger("wallet")

w3 = Web3(HTTPProvider(RPC_URL.get_secret_value(), request_kwargs={"timeout": 1}))
try:
    height = w3.eth.block_number
except Exception as error:  # requests.ConnectionError, wrapped by web3
    log.error("block height unavailable: %s", error)
else:
    log.info("block height %d", height)
