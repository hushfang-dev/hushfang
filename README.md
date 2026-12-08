# Hushfang

![Hushfang, value-based redaction for Python logs](https://raw.githubusercontent.com/hushfang-dev/hushfang/1a1fda46ad239c53e15324972bfdd4874e46f925/docs/brand/readme.svg)

[![PyPI](https://img.shields.io/pypi/v/hushfang.svg)](https://pypi.org/project/hushfang/)
[![Python 3.11–3.15 tested](https://img.shields.io/badge/Python-3.11%E2%80%933.15-blue.svg)](https://github.com/hushfang-dev/hushfang/actions/workflows/evaluation.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/hushfang-dev/hushfang/blob/main/LICENSE)

**Mask a secret where your code knows it best: where it is read, received or generated.**

The code that loads a credential registers it as a typed Pydantic secret. A formatter on your log handler then masks that value wherever it shows up, in an SDK retry warning, an exception or a traceback, and keeps the request ID and the failure reason. The only dependency is Pydantic.

[Documentation](https://hushfang.dev/docs/) · [Quickstart](https://hushfang.dev/docs/get-started/quickstart/) · [Examples for 24 libraries](https://hushfang.dev/examples/) · [Hushbench](https://hushfang.dev/hushbench/)

## Install

```sh
python -m pip install hushfang    # or: uv add hushfang
```

Python 3.11 or later.

## Example

A client URL-encodes an API key and repeats it in a retry warning:

```python
import logging
from urllib.parse import quote

from pydantic import BaseModel, SecretStr

from hushfang import RedactingFormatter, SecretRegistry


class Settings(BaseModel):
    api_key: SecretStr


settings = Settings(api_key="cedar/47+mint")
registry = SecretRegistry()
registry.register_model(settings)  # 1. register where the secret is loaded

handler = logging.StreamHandler()
handler.setFormatter(
    RedactingFormatter(registry, "%(levelname)s %(message)s")
)  # 2. mask at the handler
logging.basicConfig(handlers=[handler])

key = settings.api_key.get_secret_value()
logging.warning("request=r-17 attempt=2 rejected %s", quote(key, safe=""))
```

```output
WARNING request=r-17 attempt=2 rejected ***
```

## What it covers

| | |
| --- | --- |
| **Spellings** | The literal value, URL, JSON, HTML and `repr` escapes, Base64, hex, HTTP Basic, and per kind: DSN passwords split by a parser, key integers and PEM envelopes, recovery phrases with typos and the seed and master keys derived from them |
| **Secret kinds** | `SecretToken`, `SecretURL`, `SecretDSN`, `SecretCredentials`, `SecretKey`, `SecretSeed`, `SecretMnemonic`, or plain `SecretStr` ([choose one](https://hushfang.dev/docs/how-to/settings/#choose-a-kind)) |
| **Logging stacks** | [`logging` and dictConfig](https://hushfang.dev/docs/how-to/stdlib-logging/), [structlog](https://hushfang.dev/docs/how-to/structlog/), [loguru](https://hushfang.dev/docs/how-to/loguru/), JSON formatters |
| **Exceptions** | [`revealing` and `sanitize_exception`](https://hushfang.dev/docs/how-to/error-reporters/) clean messages, notes and chained causes before an exception leaves |
| **Error trackers** | [Sentry, OpenTelemetry, Elastic APM, Logfire, Datadog, Rollbar, Bugsnag, Honeybadger](https://hushfang.dev/docs/how-to/destinations/) get the masked payload, ECS and Logstash formatters too |
| **Tested libraries** | [HTTP](https://hushfang.dev/docs/how-to/http-clients/): requests, httpx, aiohttp, urllib3 · [Databases](https://hushfang.dev/docs/how-to/databases/): psycopg, asyncpg, SQLAlchemy, PyMySQL, redis-py, PyMongo · [Cloud](https://hushfang.dev/docs/how-to/cloud-sdks/): boto3, MinIO, Azure Storage, google-auth · [Brokers](https://hushfang.dev/docs/how-to/message-brokers/): kafka-python, confluent-kafka, pika · [Keys](https://hushfang.dev/docs/how-to/signing-keys/): cryptography, PyNaCl, coincurve, eth-account, web3, bip-utils, PyJWT |

Hushfang masks registered values in text that reaches its formatter. It does not guess unknown secrets. A registered recovery phrase or seed also covers the keys a wallet derives on common paths, and a signing secret covers the JWTs it signed; other derived secrets need their own registration. [Limits](https://hushfang.dev/docs/concepts/limits/)

## Documentation

| | |
| --- | --- |
| **Get started** | [Installation](https://hushfang.dev/docs/get-started/installation/) · [Quickstart](https://hushfang.dev/docs/get-started/quickstart/) · [Tutorial: protect a service](https://hushfang.dev/docs/get-started/tutorial/) |
| **How-to guides** | [Logging setup](https://hushfang.dev/docs/how-to/stdlib-logging/) · [Client libraries](https://hushfang.dev/docs/how-to/http-clients/) · [Load and register secrets](https://hushfang.dev/docs/how-to/settings/) · [Error trackers](https://hushfang.dev/docs/how-to/destinations/) · [Test log output](https://hushfang.dev/docs/how-to/test-log-output/) |
| **Concepts** | [Mask at the source](https://hushfang.dev/docs/concepts/mask-at-the-source/) · [How matching works](https://hushfang.dev/docs/concepts/how-matching-works/) · [Comparison](https://hushfang.dev/docs/concepts/comparison/) |
| **Reference** | [API](https://hushfang.dev/docs/reference/registry/) · [Library compatibility](https://hushfang.dev/docs/reference/library-compatibility/) · [Latency](https://hushfang.dev/docs/reference/latency/) |

## Evidence

- **Hushbench** compares Hushfang with logmask, loggingredactor, the Airflow masker and the GitHub Actions runner on the same log lines, and reports exposed secrets, damaged public values and cost. On 82 shared cases Hushfang produced 77 exact lines, the next best 44. [Report](https://hushfang.dev/hushbench/)
- **Latency:** one registered value adds a median 3.0 µs per record; one million values add 14.0 µs (CPython 3.14, Apple M1 Max). [Details](https://hushfang.dev/docs/reference/latency/)
- **Every example in the docs runs in CI**, and the 24 library examples make the real clients fail offline. [Examples](https://hushfang.dev/examples/)

## Contributing

Install [uv](https://docs.astral.sh/uv/), [Task](https://taskfile.dev/) and Gitleaks, then run `task setup` and `task hooks`. `task` lists the commands: `task test`, `task test:libraries`, `task bench`. Every pull request runs the [quality gate](https://github.com/hushfang-dev/hushfang/actions/workflows/evaluation.yml).

## License

[MIT](https://github.com/hushfang-dev/hushfang/blob/main/LICENSE). Test vectors in `benchmark/licenses` keep their original licenses.
