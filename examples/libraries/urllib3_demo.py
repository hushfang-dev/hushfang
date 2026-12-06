# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "urllib3==2.8.0"]
# ///
"""urllib3: retry warnings and MaxRetryError repeat a key from the request path."""

import logging
import sys

import urllib3

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

API_KEY = SecretToken("tok_live_8f3K29xQm4Lp7Vb2")
registry = SecretRegistry()
registry.register(API_KEY)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
log = logging.getLogger("inventory")

pool = urllib3.PoolManager(retries=urllib3.Retry(total=1, backoff_factor=0))
try:
    pool.request("GET", f"http://127.0.0.1:1/v1/stock?api_key={API_KEY.get_secret_value()}")
except urllib3.exceptions.MaxRetryError as error:
    log.error("stock refresh failed request=r-17: %s", error)
