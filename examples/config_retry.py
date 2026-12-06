# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang>=0.1.0,<0.3"]
# ///
"""Read a password from TOML and replay an SDK diagnostic without making a network call."""

import base64
import logging
import tomllib
from pathlib import Path
from urllib.request import Request

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretModel, SecretRegistry, revealing, validate_model


class Settings(SecretModel):
    username: str
    password: SecretStr


def main() -> None:
    registry = SecretRegistry()
    with Path(__file__).with_name("service.example.toml").open("rb") as source:
        settings = validate_model(Settings, tomllib.load(source), registry)
    handler = logging.StreamHandler()
    handler.setFormatter(RedactingFormatter(registry, "%(message)s"))
    logger = logging.getLogger("example.client")
    logger.propagate = False
    logger.addHandler(handler)
    try:
        with revealing(settings.password, registry=registry) as (password,):
            token = base64.b64encode(f"{settings.username}:{password}".encode()).decode("ascii")
            request = Request(
                "https://example.invalid", headers={"Authorization": f"Basic {token}"}
            )
            # Replay what a verbose SDK might record after receiving a 401.
            logger.warning(
                "request=r-17 attempt=2 status=401 auth=%s", request.get_header("Authorization")
            )
    finally:
        logger.removeHandler(handler)
        handler.close()


if __name__ == "__main__":
    main()
