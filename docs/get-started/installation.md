# Installation

Hushfang supports Python 3.11 and later. Its only dependency is Pydantic 2.

<!-- install-tabs -->
```sh
python -m pip install hushfang
```

With uv:

```sh
uv add hushfang
```
<!-- /install-tabs -->

## Optional integrations

The structlog and loguru integrations and the error-tracker hooks ship in the same package and import nothing until you use them. The extras only pin a tested version of each library:

```sh
python -m pip install "hushfang[structlog]"
python -m pip install "hushfang[loguru]"
python -m pip install "hushfang[sentry]"
```

Extras for trackers: `sentry`, `opentelemetry`, `elasticapm`, `logfire`, `datadog`, `rollbar`, `bugsnag`, `honeybadger`. See [Error trackers and log shippers](../how-to/destinations.md).

The secret kinds `SecretDSN`, `SecretToken` and `SecretCredentials`, the integrations and the error-tracker hooks need Hushfang 0.3.0 or later. [Changes in each release](https://github.com/hushfang-dev/hushfang/blob/main/CHANGELOG.md)

## Check the installation

```python
import hushfang
from hushfang import RedactingFormatter, SecretRegistry

registry = SecretRegistry()
print(type(registry).__name__, RedactingFormatter.__name__)
```

```output
SecretRegistry RedactingFormatter
```

Next: [Quickstart](quickstart.md)
