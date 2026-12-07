# Tutorial: protect a service

This tutorial protects a small service, `invoice-sync`, from end to end. It reads two credentials, calls an upstream API, retries, and finally gives up with a traceback. By the end:

- the credentials are typed secrets, validated and registered in one call,
- every handler masks them, including records from third-party libraries,
- a client call that fails cannot carry the credential out in its exception,
- a test fails if a later change lets a credential reach the log.

Each step adds code to the previous one. The output under each block is what that step adds.

## Step 1: Declare the settings

Declare each credential with the [kind](../how-to/settings.md#choose-a-kind) that describes it. A kind tells Hushfang which spellings to mask and which parts to keep readable. `SecretToken` is a bearer token; `SecretDSN` is a connection string whose host and database stay visible.

`SecretModel` is a Pydantic `BaseModel` that also validates defaults and keeps secret defaults out of the JSON schema. `validate_model` validates the input and, only if validation succeeds, registers every secret field.

```python
import logging
import logging.config
import os

from hushfang import SecretDSN, SecretModel, SecretRegistry, SecretToken, validate_model

# In production these come from the deployment.
os.environ["INVOICE_API_TOKEN"] = "tok_live_8f3K29xQm4Lp7Vb2"
os.environ["INVOICE_DB_URL"] = "postgresql://sync:Tr0ub4dor&3-horse@db.internal:5432/billing"


class Settings(SecretModel):
    api_url: str = "https://billing.example.com"
    api_token: SecretToken
    database_url: SecretDSN


registry = SecretRegistry()  # one per process, shared by every handler
settings = validate_model(
    Settings,
    {
        "api_token": os.environ["INVOICE_API_TOKEN"],
        "database_url": os.environ["INVOICE_DB_URL"],
    },
    registry,
)
print(settings)
```

```output
api_url='https://billing.example.com' api_token=SecretToken('**********') database_url=SecretDSN('postgresql://db.internal:5432')
```

The DSN prints its origin, so an operator still sees which database the service uses.

Invalid input never reaches the registry or the error message. `validate_model` raises `RedactedValidationError`, which names the field and the error code but not the input:

<!-- continue -->
```python
from hushfang import RedactedValidationError

try:
    validate_model(Settings, {"api_token": 12345, "database_url": "x"}, SecretRegistry())
except RedactedValidationError as error:
    print("invalid settings:", error)
```

```output
invalid settings: api_token (string_type)
```

## Step 2: Configure logging once

Attach a `RedactingFormatter` to every handler that writes text. With `logging.config.dictConfig`, the `()` key builds the formatter and `ext://` passes the registry object. In an application module the reference would be `ext://invoice_sync.secrets.registry`.

<!-- continue -->
```python
logging.config.dictConfig(
    {
        "version": 1,
        "formatters": {
            "redacted": {
                "()": "hushfang.RedactingFormatter",
                "registry": "ext://__main__.registry",
                "fmt": "%(levelname)s %(name)s %(message)s",
            }
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "formatter": "redacted",
                "stream": "ext://sys.stdout",
            }
        },
        "root": {"handlers": ["console"], "level": "INFO"},
    }
)
log = logging.getLogger("invoice_sync")
log.info("starting with %s", settings)
```

```output
INFO invoice_sync starting with api_url='https://billing.example.com' api_token=SecretToken('**********') database_url=SecretDSN('postgresql://db.internal:5432')
```

The root logger's handler also receives records from every library logger that propagates to it, so library diagnostics go through the same formatter.

## Step 3: Call the client

This stand-in for an SDK behaves the way real clients do: it logs a retry with the token in the URL and raises an exception that repeats the URL.

<!-- continue -->
```python
from urllib.parse import quote


def fetch_invoices(base_url: str, token: str) -> list:
    sdk_log = logging.getLogger("billing_sdk")
    url = f"{base_url}/v1/invoices?token={quote(token, safe='')}"
    for attempt in (1, 2):
        sdk_log.warning("attempt %d failed for %s: 503", attempt, url)
    raise ConnectionError(f"giving up on {url}")
```

Reveal the token only for the call that needs it. `revealing` returns the raw values and, if the block raises, cleans the exception before it leaves: arguments, notes, chained causes and attributes. Log the failure once, where you decide to give up.

<!-- continue -->
```python
from hushfang import revealing

try:
    with revealing(settings.api_token, registry=registry) as (token,):
        fetch_invoices(settings.api_url, token)
except ConnectionError as error:
    log.error("invoice sync failed request=r-17: %s", error)
    print("exception text:", error)
```

```output
WARNING billing_sdk attempt 1 failed for https://billing.example.com/v1/invoices?token=***: 503
WARNING billing_sdk attempt 2 failed for https://billing.example.com/v1/invoices?token=***: 503
ERROR invoice_sync invoice sync failed request=r-17: giving up on https://billing.example.com/v1/invoices?token=***
exception text: giving up on https://billing.example.com/v1/invoices?token=***
```

The SDK's warnings are masked by the formatter. The exception itself is clean too, so an error reporter that reads it directly, or the `print` above, gets no token. The host and route stay readable.

## Step 4: Keep the traceback

`log.exception` renders the traceback before the formatter masks the text, so a credential inside a frame line or the exception message is masked as well.

<!-- continue -->
```python
try:
    raise RuntimeError(f"database rejected {settings.database_url.get_secret_value()}")
except RuntimeError:
    log.exception("nightly export failed request=r-18")
```

```output
ERROR invoice_sync nightly export failed request=r-18
Traceback (most recent call last):
  ...
RuntimeError: database rejected ***
```

## Step 5: Test the log output

A test that sends a synthetic credential through your real logging configuration catches the two regressions that matter: a new handler without the formatter, and a format that drops the context you need. Compare whole lines so that an over-masked request ID fails too.

```python
import io
import logging
import unittest

from hushfang import RedactingFormatter, SecretRegistry, SecretToken


class LogOutputTest(unittest.TestCase):
    def test_retry_line_masks_the_token_and_keeps_the_request_id(self):
        registry = SecretRegistry()
        registry.register(SecretToken("tok_test_Lm4Qx8Vb2Zr7"))
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(RedactingFormatter(registry, "%(levelname)s %(message)s"))
        log = logging.Logger("billing_sdk")
        log.addHandler(handler)

        log.warning("request=r-17 retry token=%s", "tok_test_Lm4Qx8Vb2Zr7")

        self.assertEqual(stream.getvalue(), "WARNING request=r-17 retry token=***\n")


unittest.main(argv=["test"], exit=False, verbosity=0)
```

```output
----------------------------------------------------------------------
Ran 1 test in ...s

OK
```

In your project, build the handler from the same configuration the service uses at startup. [More on testing log output](../how-to/test-log-output.md)

## What you built

| Concern | Where it lives |
| --- | --- |
| What is secret, and what kind | The `Settings` model |
| Registration | `validate_model`, once at startup |
| Masking text output | `RedactingFormatter` on every handler |
| Exceptions leaving a client call | `revealing` |
| Regression protection | A test on the real handler |

Next, look up your client libraries in the how-to guides, starting with [HTTP clients](../how-to/http-clients.md), or read [what Hushfang does not cover](../concepts/limits.md).
