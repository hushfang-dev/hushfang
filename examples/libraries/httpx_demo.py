# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "httpx==0.29.0"]
# ///
"""httpx: the request log line and HTTPStatusError carry an access token in the query."""

import logging
import sys

import httpx

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

ACCESS_TOKEN = SecretToken("tok_live_8f3K29xQm4Lp7Vb2")
registry = SecretRegistry()
registry.register(ACCESS_TOKEN)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
log = logging.getLogger("reports")


def reject(request: httpx.Request) -> httpx.Response:
    # An offline stand-in for an API that rejects the token.
    return httpx.Response(401, headers={"X-Request-ID": "r-17"})


with httpx.Client(transport=httpx.MockTransport(reject)) as client:
    try:
        response = client.get(
            "https://api.example.com/v1/reports",
            params={"access_token": ACCESS_TOKEN.get_secret_value(), "page": 2},
        )
        response.raise_for_status()
    except httpx.HTTPStatusError as error:
        log.error(
            "report download failed request=%s: %s", error.response.headers["X-Request-ID"], error
        )
