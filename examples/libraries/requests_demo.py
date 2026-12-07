# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "requests==2.34.2"]
# ///
"""requests: urllib3 retries and the final ConnectionError repeat an API key from the query."""

import logging
import sys

import requests
from requests.adapters import HTTPAdapter
from urllib3 import Retry

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

# Wrap the key where settings load it and register it before the client sees the string.
API_KEY = SecretToken("tok_live_8f3K29xQm4Lp7Vb2")
registry = SecretRegistry()
registry.register(API_KEY)

# One formatter on the handler covers your records and the records of requests and urllib3.
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
log = logging.getLogger("billing")

session = requests.Session()
session.mount("http://", HTTPAdapter(max_retries=Retry(total=1, backoff_factor=0)))
try:
    # Nothing listens on port 1, so urllib3 retries once and gives up.
    session.get(
        "http://127.0.0.1:1/v1/invoices",
        params={"api_key": API_KEY.get_secret_value(), "page": 2},
        timeout=1,
    )
except requests.ConnectionError as error:
    log.error("invoice sync failed request=r-17: %s", error)
