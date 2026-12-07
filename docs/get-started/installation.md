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

## Unreleased features

These pages describe the `main` branch. The secret kinds `SecretDSN`, `SecretToken` and `SecretCredentials`, the `hushfang.structlog` and `hushfang.loguru` modules, the error-tracker hooks (`hushfang.sentry`, `hushfang.opentelemetry` and the rest), and `RedactingFormatter.wrap` are not in a PyPI release yet. To try them, install from GitHub:

```sh
python -m pip install "hushfang @ git+https://github.com/yupasik/hushfang"
```

Until then, register those values as `SecretStr` or `SecretText`. They are still masked, with fewer kind-specific spellings.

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
