import base64
import logging
import sys

from pydantic import BaseModel, Field, SecretBytes, SecretStr

from pydantic_secret_logging import RedactingFormatter, SecretRegistry


class Account(BaseModel):
    token: SecretStr = Field(exclude=True)


class Settings(BaseModel):
    accounts: dict[str, Account]
    keys: list[SecretBytes]
    region: str


def main() -> None:
    settings = Settings.model_validate(
        {
            "accounts": {"primary": {"token": "example-token-42"}},
            "keys": [b"example-binary-key"],
            "region": "test-region",
        }
    )
    registry = SecretRegistry()
    registry.register_model(settings)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(RedactingFormatter(registry, "%(levelname)s %(message)s"))
    logger = logging.getLogger("example.client")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(handler)
    try:
        token = settings.accounts["primary"].token.get_secret_value()
        logger.info("Connecting to %s with %s", settings.region, token)
        key = settings.keys[0].get_secret_value()
        logger.warning("Client diagnostic %s", base64.b64encode(key).decode("ascii"))
        try:
            raise ConnectionError(f"Credential {token} was rejected")
        except ConnectionError:
            logger.exception("Request failed")
    finally:
        logger.removeHandler(handler)


if __name__ == "__main__":
    main()
