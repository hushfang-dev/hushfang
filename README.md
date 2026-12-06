# Hushfang

![Hushfang, value-based redaction for Python logs](https://raw.githubusercontent.com/yupasik/hushfang/main/docs/brand/readme.svg)

[![PyPI version](https://img.shields.io/pypi/v/hushfang.svg)](https://pypi.org/project/hushfang/)

Hushfang masks Pydantic secrets in formatted Python logs, including values revealed to a client or SDK. Tell Hushfang which values are private when you load them. Its logging formatter can then recognize them in client messages and tracebacks. The library depends only on Pydantic.

[Design principles for logging secrets](https://github.com/yupasik/hushfang/blob/main/docs/design-principles.md) · [Hushbench](https://github.com/yupasik/hushfang/tree/main/benchmark)

## Installation

Hushfang requires Python 3.11 or later. To add it to a uv project, run

```sh
uv add hushfang
```

To install it with pip in your active environment, run

```sh
python -m pip install hushfang
```

## Why a secret registry?

![Settings register the SecretStr with SecretRegistry before the SDK receives a plain string. RedactingFormatter uses that same registry to mask the SDK's retry diagnostic before the handler writes it.](https://raw.githubusercontent.com/yupasik/hushfang/main/docs/registry-flow.svg)

The idea grew out of validating application settings. When a service reads a field declared as `SecretStr`, it knows exactly which value is private. Printing the wrapper shows a mask. An SDK making an authenticated request, however, needs the actual value. Once it calls a retry logger with an ordinary string, the field name and the Pydantic type are gone.

Suppose the token is `cedar/47+mint`. A client URL-encodes it and logs a rejection. Here is the same retry before and after redaction.

```text
SDK diagnostic:   request=r-17 attempt=2 rejected cedar%2F47%2Bmint
Protected output: request=r-17 attempt=2 rejected ***
```

An operator can recognize `r-17` as a request ID, but what makes the last string private? Only the settings loader saw it arrive as an API key. A **`SecretRegistry`** is the in-memory collection of known secret values and the forms they can take. The settings loader adds to it, and the log handler consults it.

1. **Register at the source.** Pass one wrapped value to `registry.register(secret)`, or pass validated settings to `registry.register_model(settings)`. Registration prepares matching data in process memory. For a text token this includes its literal value and common encodings. A `SecretMnemonic` can also match a run of recovery words. The declared type tells Hushfang which forms to look for.
2. **Match at the handler.** Give the same registry to `RedactingFormatter`. After Python interpolates the arguments and formats any traceback, the formatter replaces matching spans in the resulting text with `***`. The client gets the credential it needs, and the operator keeps the request ID and retry count.

For a retry event you control, a request ID, attempt number and status code are usually enough. The registry also covers recognized values that an SDK includes in its own diagnostic. [Designing a retry event](https://github.com/yupasik/hushfang/blob/main/docs/design-principles.md#what-to-record-on-a-retry)

## Run the example

```python
import logging
from urllib.parse import quote

from pydantic import BaseModel, SecretStr

from hushfang import RedactingFormatter, SecretRegistry


class Settings(BaseModel):
    api_key: SecretStr


settings = Settings(api_key="cedar/47+mint")
registry = SecretRegistry()
registry.register_model(settings)

handler = logging.StreamHandler()
handler.setFormatter(RedactingFormatter(registry, "%(message)s"))
logger = logging.getLogger("example.sdk")
logger.propagate = False
logger.addHandler(handler)


def sdk_retry(request_id: str, attempt: int, token: str) -> None:
    # Simulate a client that includes the URL-encoded value in a retry message.
    logger.warning("request=%s attempt=%d rejected %s", request_id, attempt, quote(token, safe=""))


sdk_retry("r-17", 2, settings.api_key.get_secret_value())
# request=r-17 attempt=2 rejected ***
```

See how each adapter handles exposed credentials and public values in the [detailed Hushbench report](https://github.com/yupasik/hushfang/blob/main/benchmark/RESULTS.md).

For two more runnable cases, see [loading credentials from TOML and signing with a generated key](https://github.com/yupasik/hushfang/blob/main/examples/README.md).

You can also run the demo from a repository checkout.

```sh
uv sync --locked
uv run --no-sync python demo.py
```

### Who owns the registry?

Create a registry for the application or worker and share that instance with its text handlers. Register a replacement credential before the first request that uses it. Keep the old value registered while queued records can still mention it. Calling `clear()` removes **all** registrations from that instance. Treat the registry as sensitive for its entire lifetime because it holds values and reversible encodings.

The registry can recognize only what its matching rules cover. For example, an unregistered token can pass through, while registering the short value `prod` in the default mode also masks those letters in `production`. A separate error reporter that sends an exception directly needs its own redaction step. [Design principles and the secret lifecycle](https://github.com/yupasik/hushfang/blob/main/docs/design-principles.md)

## Coverage

[Secret types, validation, disclosure and exceptions](https://github.com/yupasik/hushfang/blob/main/docs/secret-handling.md) · [Cryptographic test vectors](https://github.com/yupasik/hushfang/blob/main/benchmark/SOURCES.md)

- Register individual `SecretStr` and `SecretBytes` instances, or walk stored fields on an already validated model. The walk includes excluded fields, extras, nested models and standard containers. It handles cycles and skips computed properties.
- Matching covers complete literals, Python and JSON escapes, standard and URL-safe padded Base64, hexadecimal, and common URL encodings. For a URL with credentials, the registry also covers its password and Basic credentials encoded as UTF-8 or Latin-1 when representable. A validated `Secret[HttpUrl]` can be registered directly.
- Overlapping matches are merged. Registering a short value can also mask ordinary text containing it. With the default policy, fragments of a truncated credential may survive. Select `SecretRegistry(token_mode="delimited")` for clients that log token fragments.
- Pass `mask_extra={"password"}` to the formatter to replace that top-level log-record field even if its value is unknown. The same rule applies to nested mapping keys in messages, arguments and extras.
- Install the formatter on each text handler that needs masking. Direct writes, separate telemetry exporters, validation failures before registration and logs emitted before registration are outside its coverage. A formatting failure emits a fixed diagnostic so the logging error path cannot echo the bad arguments.

## Test and compare

With [Task](https://taskfile.dev/) and uv installed, run `task` to list commands, `task bench` for the full comparison or `task bench:password` for the four password cases. Open `hushbench-report/results.html` after the full run.

Hushbench is the benchmark workspace member. It compares Hushfang, Python's standard formatter, logmask and loggingredactor on the same synthetic records. Reports show exact output, exposed canaries, altered public controls, dropped records and formatting cost. Expand a case in the HTML report to see the original event alongside each adapter's output.

```sh
uv sync --locked --all-packages
uv run --no-sync hushbench --output hushbench-report
uv run --no-sync ruff check .
uv run --no-sync ruff format --check .
uv run --no-sync ty check
```

CI runs the library tests and benchmark on Python 3.11, 3.12, 3.13, 3.14 and 3.15. The combined artifact contains an offline HTML index with a report for each interpreter. [Results by scenario](https://github.com/yupasik/hushfang/blob/main/benchmark/RESULTS.md) · [Corpus and metrics](https://github.com/yupasik/hushfang/blob/main/benchmark/README.md) · [CI runs and downloads](https://github.com/yupasik/hushfang/actions/workflows/evaluation.yml)

The CI artifact includes a second report from **1,630 public cryptographic test events** on each Python version. [Sources and reproduction](https://github.com/yupasik/hushfang/blob/main/benchmark/SOURCES.md)

## Packaging

The library and benchmark share a uv lockfile. Installing Hushfang alone brings in Pydantic. The release rehearsal builds the library's wheel and source distribution and tests each in a clean environment. [Packaging and release workflow](https://github.com/yupasik/hushfang/blob/main/docs/releasing.md)

## Related Pydantic experiment

An unsuccessful model validation can include the original input before a secret wrapper exists. On Pydantic 2.14.4, `hide_input_in_errors=True` hides input when printing the exception. Structured outputs still include it unless the caller passes `include_input=False`. The accompanying fork changes that default for structured errors and preserves explicit overrides. [Experimental patch and regression tests](https://github.com/yupasik/pydantic/commit/f263021eb5b703709e839d243e47a72fa07c8a03) | [Pydantic issue 7461](https://github.com/pydantic/pydantic/issues/7461)
