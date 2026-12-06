# Quickstart

This page takes you from an unprotected log line to a masked one in three steps. You need Hushfang [installed](installation.md) and nothing else.

## 1. See the problem

Settings hold an API key as a Pydantic `SecretStr`. Printing the settings shows a mask. The client that makes the request, however, needs the real string, and some clients repeat it when a request fails.

```python
import logging

from pydantic import BaseModel, SecretStr

logging.basicConfig(format="%(levelname)s %(name)s %(message)s")


class Settings(BaseModel):
    api_key: SecretStr


settings = Settings(api_key="tok_live_8f3K29xQm4Lp7Vb2")
print(settings)

# What a client might log on a retry:
key = settings.api_key.get_secret_value()
logging.getLogger("sdk").warning("retry 2/3 GET /v1/items?api_key=%s status=503", key)
```

```output
api_key=SecretStr('**********')
WARNING sdk retry 2/3 GET /v1/items?api_key=tok_live_8f3K29xQm4Lp7Vb2 status=503
```

The wrapper protected the value until the client unwrapped it. From then on it is an ordinary string.

## 2. Register the secret where you load it

Create one `SecretRegistry` for the process and register the settings right after validation. `register_model` walks the model and registers every secret field, including nested models.

## 3. Put the formatter on the handler

`RedactingFormatter` formats the record as `logging.Formatter` would, then masks every registered value in the finished text.

```python
import logging

from pydantic import BaseModel, SecretStr

from hushfang import RedactingFormatter, SecretRegistry


class Settings(BaseModel):
    api_key: SecretStr


settings = Settings(api_key="tok_live_8f3K29xQm4Lp7Vb2")

registry = SecretRegistry()
registry.register_model(settings)  # step 2

handler = logging.StreamHandler()
handler.setFormatter(RedactingFormatter(registry, "%(levelname)s %(name)s %(message)s"))  # step 3
logging.basicConfig(handlers=[handler])

key = settings.api_key.get_secret_value()
logging.getLogger("sdk").warning("retry 2/3 GET /v1/items?api_key=%s status=503", key)
```

```output
WARNING sdk retry 2/3 GET /v1/items?api_key=*** status=503
```

The retry count, the path and the status survive. Only the key is gone.

## What else gets masked

The registry prepares the spellings a value can take, so a client does not have to log it verbatim. The same registry masks the key when it is URL-encoded, Base64-encoded, JSON-escaped, part of a Basic authorization header, or inside a traceback:

```python
import base64
import json
import logging
from urllib.parse import quote

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry

password = SecretStr("maple@42/Lx9")
registry = SecretRegistry()
registry.register(password)

handler = logging.StreamHandler()
handler.setFormatter(RedactingFormatter(registry, "%(message)s"))
log = logging.getLogger("demo")
log.addHandler(handler)

raw = password.get_secret_value()
log.warning("url-encoded: %s", quote(raw, safe=""))
log.warning("json: %s", json.dumps({"user": "svc", "password": raw}))
log.warning("basic: Authorization: Basic %s", base64.b64encode(f"svc:{raw}".encode()).decode())
try:
    raise ConnectionError(f"login rejected for svc:{raw}")
except ConnectionError:
    log.exception("upstream failed request=r-17")
```

```output
url-encoded: ***
json: {"user": "svc", "password": "***"}
basic: Authorization: Basic ***
upstream failed request=r-17
Traceback (most recent call last):
  ...
ConnectionError: login rejected for svc:***
```

## Next steps

- Follow the [tutorial](tutorial.md) to protect a service: settings, logging configuration, client calls, exceptions and a test.
- Pick a [secret kind](../how-to/settings.md#choose-a-kind) such as `SecretDSN` or `SecretToken` so Hushfang knows which parts to mask and which to keep.
- Configure your logging stack: [standard logging and dictConfig](../how-to/stdlib-logging.md), [structlog](../how-to/structlog.md) or [loguru](../how-to/loguru.md).
