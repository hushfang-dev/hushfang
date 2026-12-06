# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "google-auth==2.63.3", "cryptography==51.0.1"]
# ///
"""google-auth: a damaged service-account key leaves every intact PEM line in frame variables."""

import json
import logging
import sys
import traceback

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from google.oauth2 import service_account

from hushfang import RedactingFormatter, SecretKey, SecretRegistry

# A throwaway RSA key in a service-account file, as the deployment would mount it.
pem = (
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    .private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    .decode()
)
SERVICE_ACCOUNT = json.dumps(
    {
        "type": "service_account",
        "project_id": "demo",
        "private_key_id": "k1",
        "private_key": pem,
        "client_email": "exporter@demo.iam.gserviceaccount.com",
        "client_id": "1",
        "token_uri": "https://oauth2.googleapis.com/token",
    }
)

# Register the key itself as SecretKey: Hushfang then knows its PEM lines and Base64 runs.
registry = SecretRegistry()
registry.register(SecretKey(json.loads(SERVICE_ACCOUNT)["private_key"]))


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
log = logging.getLogger("exports")


def main() -> None:
    info = json.loads(SERVICE_ACCOUNT)
    lines = info["private_key"].splitlines()
    lines[5] = lines[5][::-1]  # one line damaged in transit
    info["private_key"] = "\n".join(lines) + "\n"
    try:
        service_account.Credentials.from_service_account_info(info)
    except ValueError:
        log.exception("service account rejected request=r-17")


main()
