# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "azure-storage-blob==12.31.1"]
# ///
"""azure-storage-blob: a key cut during copy and paste stays in the signing error's variables."""

import logging
import sys
import traceback

from azure.storage.blob import BlobServiceClient

from hushfang import RedactingFormatter, SecretDSN, SecretRegistry

ACCOUNT_KEY = (
    "Zm9vYmFyYmF6cXV4c2VjcmV0a2V5MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OQ=="
)
CONNECTION_STRING = SecretDSN(
    "DefaultEndpointsProtocol=https;AccountName=devacct;"
    f"AccountKey={ACCOUNT_KEY};EndpointSuffix=core.windows.net"
)
registry = SecretRegistry()
registry.register(CONNECTION_STRING)


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.WARNING, handlers=[handler], force=True)
log = logging.getLogger("archive")


def main() -> None:
    # The deployment lost the last characters of the key, so signing fails before any request.
    damaged = CONNECTION_STRING.get_secret_value().replace(ACCOUNT_KEY, ACCOUNT_KEY[:-3])
    try:
        service = BlobServiceClient.from_connection_string(damaged)
        service.get_container_client("orders").get_container_properties()
    except Exception:
        log.exception("archive container check failed request=r-17")


main()
