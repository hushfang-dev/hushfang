# Hushfang

[![PyPI version](https://img.shields.io/pypi/v/hushfang.svg)](https://pypi.org/project/hushfang/)

Hushfang masks Pydantic secrets in formatted Python logs, including values revealed to a client or SDK. A log handler applies the registry to the formatted message, including exception chains, stack text and interpolated arguments. The library depends only on Pydantic.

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

## Run the example

```python
import logging

from pydantic import BaseModel, SecretStr
from hushfang import RedactingFormatter, SecretRegistry


class Settings(BaseModel):
    api_key: SecretStr


settings = Settings(api_key="example-token-42")
registry = SecretRegistry()
registry.register_model(settings)

handler = logging.StreamHandler()
handler.setFormatter(RedactingFormatter(registry, "%(message)s"))
logger = logging.getLogger("client")
logger.propagate = False
logger.addHandler(handler)

logger.warning("Retrying with credential %s", settings.api_key.get_secret_value())
# Retrying with credential ***
```

See how each adapter handles exposed credentials and public values in the [detailed Hushbench report](https://github.com/yupasik/hushfang/blob/main/benchmark/RESULTS.md).

You can also run the demo from a repository checkout.

```sh
uv sync --locked
uv run --no-sync python demo.py
```

Each registry belongs to its application or worker. Register secrets before clients can log them. Register replacements before rotating credentials. Old values remain available for delayed log messages until the registry is cleared or released. The registry holds sensitive values and reversible representations in memory.

## Coverage

[Secret types, validation, disclosure and exceptions](https://github.com/yupasik/hushfang/blob/main/docs/secret-handling.md) · [Cryptographic test vectors](https://github.com/yupasik/hushfang/blob/main/benchmark/SOURCES.md)

- Register individual `SecretStr` and `SecretBytes` instances, or walk stored fields on an already validated model. The walk includes excluded fields, extras, nested models and standard containers. It handles cycles and skips computed properties.
- Matching covers complete literals, Python and JSON escapes, standard and URL-safe padded Base64, hexadecimal, and common URL encodings. For a URL with credentials, the registry also covers its password and Basic credentials encoded as UTF-8 or Latin-1 when representable. A validated `Secret[HttpUrl]` can be registered directly.
- Overlapping matches are merged. Registering a short value can also mask ordinary text containing it. With the default policy, fragments of a truncated credential may survive. Select `SecretRegistry(token_mode="delimited")` for clients that log token fragments.
- Pass `mask_extra={"password"}` to the formatter to replace that top-level log-record field even if its value is unknown. The same rule applies to nested mapping keys in messages, arguments and extras.
- Install the formatter on each text handler that needs masking. Direct writes, separate telemetry exporters, validation failures before registration and logs emitted before registration are outside its coverage. A formatting failure emits a fixed diagnostic so the logging error path cannot echo the bad arguments.

## Test and compare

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
