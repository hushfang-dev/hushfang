# Hushfang documentation

Hushfang keeps credentials out of Python logs without throwing away the evidence you need to debug a failure. The code that loads a secret registers it. A formatter on your log handler then masks that value wherever it shows up: in an SDK retry warning, an exception message, a traceback or a JSON line. The request ID, the status code and the traceback stay readable.

```python
import logging
from urllib.parse import quote

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry

api_key = SecretStr("cedar/47+mint")  # loaded from your settings
registry = SecretRegistry()
registry.register(api_key)

handler = logging.StreamHandler()
handler.setFormatter(RedactingFormatter(registry, "%(levelname)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler])

# A client URL-encodes the key and repeats it in a retry warning.
logging.warning("request=r-17 attempt=2 rejected %s", quote(api_key.get_secret_value(), safe=""))
```

```output
WARNING request=r-17 attempt=2 rejected ***
```

## Why register at the source?

When your settings loader reads `api_key`, it knows three things that no log filter can guess later: the value is private, it is an API key, and the client will send it in a URL. Once an SDK has the plain string, a log line is just text, and a pattern-based scrubber has to guess. Hushfang moves the decision to the place that knows. [Read the reasoning](concepts/mask-at-the-source.md)

## Find your way

| You want to | Start here |
| --- | --- |
| See it work in five minutes | [Quickstart](get-started/quickstart.md) |
| Protect a real service step by step | [Tutorial](get-started/tutorial.md) |
| Configure `logging`, structlog or loguru | [Standard logging](how-to/stdlib-logging.md) · [structlog](how-to/structlog.md) · [loguru](how-to/loguru.md) |
| Protect a client library you already use | [HTTP clients](how-to/http-clients.md) · [Databases](how-to/databases.md) · [Cloud SDKs](how-to/cloud-sdks.md) · [Message brokers](how-to/message-brokers.md) · [Signing keys and wallets](how-to/signing-keys.md) |
| Keep secrets out of Sentry, OpenTelemetry and other trackers | [Error trackers and log shippers](how-to/destinations.md) |
| Pick the right type for a secret | [Choose a secret kind](how-to/settings.md#choose-a-kind) |
| Look up a class or parameter | [API reference](reference/registry.md) |
| Know what Hushfang does not cover | [Limits](concepts/limits.md) |

Every Python example on these pages runs in the test suite, and the output shown under it is what it printed. The [library examples](../examples/README.md) run real clients against offline endpoints.

## Install

```sh
python -m pip install hushfang
```

Hushfang needs Python 3.11 or later and depends only on Pydantic. [Installation options](get-started/installation.md)
