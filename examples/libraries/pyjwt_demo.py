# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "pyjwt==2.15.1"]
# ///
"""PyJWT: key errors keep the signing secret in frame variables; a minted token is a new secret."""

import logging
import sys
import traceback

import jwt

from hushfang import RedactingFormatter, SecretRegistry, SecretText, SecretToken

SIGNING_SECRET = SecretText("jwt-signing-S3cret-2026-Qx7Lm9-Kp4w")
registry = SecretRegistry()
registry.register(SIGNING_SECRET)


class LocalsFormatter(RedactingFormatter):
    """Print frame variables with a traceback, as Sentry, rich and structlog can."""

    def formatException(self, ei):
        return "".join(traceback.TracebackException(*ei, capture_locals=True).format())


handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(LocalsFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)
log = logging.getLogger("auth")


def main() -> None:
    try:
        # A configuration typo: an unsupported algorithm name.
        jwt.encode({"sub": "user-42"}, SIGNING_SECRET.get_secret_value(), algorithm="HS265")
    except NotImplementedError:
        log.exception("token signing failed")

    # A JWT minted with the secret is a new value. Register it as SecretToken when you create it.
    token = jwt.encode({"sub": "user-42"}, SIGNING_SECRET.get_secret_value(), algorithm="HS256")
    registry.register(SecretToken(token))
    log.debug("outbound Authorization: Bearer %s", token)


main()
