# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "sqlalchemy==2.1.10"]
# ///
"""SQLAlchemy: the engine log and OperationalError repeat bound parameters, including a secret."""

import logging
import sys

import sqlalchemy as sa

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

# A webhook token that the application stores for a customer.
WEBHOOK_TOKEN = SecretToken("whk_9Qx2Lm7Vb4Zr8Tp3Ks6")
registry = SecretRegistry()
registry.register(WEBHOOK_TOKEN)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.WARNING, handlers=[handler], force=True)
# Use the logger level, not echo=True: echo adds SQLAlchemy's own handler without your formatter.
logging.getLogger("sqlalchemy.engine").setLevel(logging.INFO)
log = logging.getLogger("hooks")

engine = sa.create_engine("sqlite://")
with engine.begin() as connection:
    connection.execute(sa.text("create table hooks (customer text, token text)"))
    connection.execute(
        sa.text("insert into hooks values (:customer, :token)"),
        {"customer": "acme", "token": WEBHOOK_TOKEN.get_secret_value()},
    )
try:
    with engine.begin() as connection:
        connection.execute(
            sa.text("insert into hook (customer, token) values (:customer, :token)"),
            {"customer": "acme", "token": WEBHOOK_TOKEN.get_secret_value()},
        )
except sa.exc.OperationalError as error:
    log.error("saving the webhook failed request=r-17: %s", error)
