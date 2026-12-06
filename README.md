# Hushfang

![Hushfang, value-based redaction for Python logs](https://raw.githubusercontent.com/yupasik/hushfang/1a1fda46ad239c53e15324972bfdd4874e46f925/docs/brand/readme.svg)

[![PyPI version](https://img.shields.io/pypi/v/hushfang.svg)](https://pypi.org/project/hushfang/)

[Documentation](https://hushfang.dev/docs/) · [HTTPX example](https://hushfang.dev/httpx/) · [Interactive Hushbench report](https://hushfang.dev/hushbench/)

Hushfang lets the code that loads a credential teach the logger what to hide. Register a Pydantic secret while its type and purpose are known. When an SDK repeats it in a retry message or traceback, Hushfang can mask the recognized value and leave the request ID and failure reason intact. The library depends only on Pydantic.

[Design principles for logging secrets](https://hushfang.dev/docs/design/) · [Hushbench](https://hushfang.dev/hushbench/)

## Installation

Hushfang requires Python 3.11 or later. To add it to a uv project, run

```sh
uv add hushfang
```

To install it with pip in your active environment, run

```sh
python -m pip install hushfang
```

The structlog and loguru integrations ship in the same package and import nothing extra. The `hushfang[structlog]` and `hushfang[loguru]` extras only pin a tested version of each library. [Logging libraries](#logging-libraries)

Keep each secret wrapped until an integration consumes its raw value. [Copy the ast-grep policy into your project](https://hushfang.dev/docs/reveal-policy/) to flag disclosure outside your chosen Python modules.

## Mask by field name

Hushfang 0.2.1 supports `RedactingFormatter(mask_extra={"password"}, mask="[redacted]")` without a runtime registry. Use it when you know the field name. A registry can additionally recognize credentials in SDK messages that lost the field name. [Runnable field-only example](https://hushfang.dev/docs/fields/) · [Hushbench comparison](https://hushfang.dev/hushbench/#password-field)

## Why a secret registry?

![Settings register the SecretStr with SecretRegistry before the SDK receives a plain string. RedactingFormatter uses that same registry to mask the SDK's retry diagnostic before the handler writes it.](https://raw.githubusercontent.com/yupasik/hushfang/1a1fda46ad239c53e15324972bfdd4874e46f925/docs/registry-flow.svg)

Runtime value registries also exist in Airflow, GitHub Actions and logmask. Hushfang brings typed Pydantic registration, explicit reveal boundaries and type-specific matching into an application-owned registry. Hushbench compares their actual output. [Runtime registry design and prior art](https://hushfang.dev/docs/registry/) · [Runtime comparison](https://hushfang.dev/hushbench/)

The idea grew out of validating application settings. When a service reads a field declared as `SecretStr`, it knows exactly which value is private. Printing the wrapper shows a mask. An SDK making an authenticated request, however, needs the actual value. Once it calls a retry logger with an ordinary string, the field name and the Pydantic type are gone.

Suppose the token is `cedar/47+mint`. A client URL-encodes it and logs a rejection. Here is the same retry before and after redaction.

```text
SDK diagnostic:   request=r-17 attempt=2 rejected cedar%2F47%2Bmint
Protected output: request=r-17 attempt=2 rejected ***
```

An operator can recognize `r-17` as a request ID, but what makes the last string private? Only the settings loader saw it arrive as an API key. A **`SecretRegistry`** is the in-memory collection of known secret values and the forms they can take. The settings loader adds to it, and the log handler consults it.

1. **Register at the source.** Pass one wrapped value to `registry.register(secret)`, or pass validated settings to `registry.register_model(settings)`. Registration prepares matching data in process memory. For a text token this includes its literal value and common encodings. A `SecretMnemonic` can also match a run of recovery words. The declared type tells Hushfang which forms to look for. [Choose a kind](docs/secret-handling.md#choose-a-kind)
2. **Match at the handler.** Give the same registry to `RedactingFormatter`. After Python interpolates the arguments and formats any traceback, the formatter replaces matching spans in the resulting text with `***`. The client gets the credential it needs, and the operator keeps the request ID and retry count.

For a retry event you control, a request ID, attempt number and status code are usually enough. The registry also covers recognized values that an SDK includes in its own diagnostic. [Designing a retry event](https://hushfang.dev/docs/design/#what-to-record-on-a-retry)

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

Inspect this behavior in the [detailed Hushbench report](https://hushfang.dev/hushbench/#cases) or compare [Airflow, GitHub Actions and Python masking libraries side by side](https://hushfang.dev/hushbench/).

For two more runnable cases, see [loading credentials from TOML and signing with a generated key](https://github.com/yupasik/hushfang/blob/1a1fda46ad239c53e15324972bfdd4874e46f925/examples/README.md).

You can also run the demo from a repository checkout.

```sh
uv sync --locked
uv run --no-sync python demo.py
```

### Who owns the registry?

Create a registry for the application or worker and share that instance with its text handlers. Register a replacement credential before the first request that uses it. Keep the old value registered while queued records can still mention it. Calling `clear()` removes **all** registrations from that instance. Treat the registry as sensitive for its entire lifetime because it holds values and reversible encodings.

The registry can recognize only what its matching rules cover. For example, an unregistered token can pass through, while the default policy masks the registered word `prod` and preserves the public word `production`. A separate error reporter that sends an exception directly needs its own redaction step. [Design principles and the secret lifecycle](https://hushfang.dev/docs/design/)

## Coverage

[Secret types, validation, disclosure and exceptions](https://hushfang.dev/docs/secrets/) · [Cryptographic test vectors](https://hushfang.dev/docs/data/)

- Register individual `SecretStr` and `SecretBytes` instances, or walk stored fields on an already validated model. The walk includes excluded fields, extras, nested models and standard containers. It handles cycles and skips computed properties.
- Matching covers complete literals, Python and JSON escapes, standard and URL-safe padded Base64, hexadecimal, and common URL encodings. For a URL with credentials, the registry also covers its password and Basic credentials encoded as UTF-8 or Latin-1 when representable. A validated `Secret[HttpUrl]` can be registered directly.
- Overlapping matches are merged. The 0.2.1 default matches bounded fragments of token-shaped credentials and preserves short alphabetic values embedded in longer words. Use `SecretRegistry(token_mode="exact")` for the original literal-substring policy.
- Pass `mask_extra={"password"}` to the formatter to replace that top-level log-record field even if its value is unknown. The same rule applies to nested mapping keys in messages, arguments and extras. In this checkout it also masks matching members inside complete JSON objects in the rendered line. It preserves the spelling, order and spacing of other members. Field names match regardless of case, so `Authorization` also covers the lowercase header names that HTTP/2 clients log. Malformed JSON has no field-level guarantee; registered-value masking still applies to rendered text.
- Install the formatter on each text handler that needs masking. Direct writes, separate telemetry exporters, validation failures before registration and logs emitted before registration are outside its coverage. A formatting failure emits a fixed diagnostic so the logging error path cannot echo the bad arguments.

### Logging libraries

The same registry protects the final line of other logging stacks. Each integration masks text after the library has rendered the message, its fields and any traceback.

```python
# Any stdlib formatter, for example python-json-logger
handler.setFormatter(RedactingFormatter.wrap(registry, JsonFormatter(), mask_extra={"password"}))

# structlog: last processor, after the renderer
from hushfang.structlog import RedactingProcessor

structlog.configure(
    processors=[..., structlog.processors.JSONRenderer(), RedactingProcessor(registry)]
)

# loguru: wrap the sink and remove the default stderr handler
from hushfang.loguru import RedactingSink

logger.remove()
logger.add(RedactingSink(registry, sys.stderr), serialize=True)
```

[Integration guide, placement rules and limits](https://hushfang.dev/docs/logging-libraries/) · [Runnable example](https://github.com/yupasik/hushfang/blob/main/examples/logging_libraries.py)

### Credentials in URLs and HTTP headers

A failed request can repeat a credential in the client log, an authorization header and the exception message. Register the private URL components and header tokens before constructing the request. Register the username too when it is confidential. Install the formatter on every text handler receiving application or client records.

The [offline HTTPX example](https://hushfang.dev/httpx/) sends two requests through `MockTransport`. Each receives a 403. It checks the entire console and file output, including HTTPX's own request line and the traceback from `raise_for_status()`. One of the protected diagnostics reads:

```text
outbound https://***:***@api.example.invalid/files/***?access_token=***&page=2 Authorization: Basic ***
```

Run `task demo:httpx` from this checkout. The second request exercises a Bearer header. A separate exporter, reverse proxy or handler that bypasses the formatter needs its own redaction. [HTTP fixtures and public controls](https://hushfang.dev/hushbench/http/)

### Library compatibility

Hushfang is tested with 25 libraries that take credentials: requests, httpx, aiohttp and urllib3; psycopg, asyncpg, SQLAlchemy, PyMySQL, redis-py and PyMongo; boto3, minio, azure-storage-blob and google-auth; kafka-python, confluent-kafka and pika; cryptography, PyNaCl, ecdsa, coincurve, eth-account, web3, bip-utils and PyJWT. Each test makes the real client fail against a loopback endpoint or with broken input. It proves the credential reaches a log line, an exception, the frame locals that structlog, rich or Sentry print, loguru's `diagnose` output or an object's `repr()`. Then it proves Hushfang masks it and keeps the request ID or error reason.

The tests found spellings that earlier releases missed. A password with an unescaped `/` or `#` that redis-py or PyMongo reports as a port or host is now masked, as are libpq's escaped conninfo, a truncated Base64 account key, the lines of an RSA service-account key, and a private key inside a SEC1, PKCS#8 or OpenSSH envelope. Little-endian integers and bit strings of a key are masked too. Derived secrets, such as a seed computed from a recovery phrase, still need their own registration. [Compatibility matrix, transformations and known gaps](https://github.com/yupasik/hushfang/blob/main/docs/library-compatibility.md)

```sh
task test:libraries   # real clients, pinned in tests/compat/requirements.txt
task bench:libraries  # 16 lines captured from these libraries, all adapters
```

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

CI runs the library tests and benchmark on Python 3.11, 3.12, 3.13, 3.14 and 3.15. The combined artifact contains an offline HTML index with a report for each interpreter. [Results by scenario](https://hushfang.dev/hushbench/#cases) · [Corpus and metrics](https://hushfang.dev/docs/data/) · [CI runs and downloads](https://github.com/yupasik/hushfang/actions/workflows/evaluation.yml)

The CI artifact includes a second report from **1,630 public cryptographic test events** on each Python version. [Sources and reproduction](https://hushfang.dev/docs/data/)

### How does Hushfang compare?

The Hushfang maintainer writes Hushbench, so read it as evidence of behavior on Hushfang's own contract rather than as an independent ranking. Earlier versions of the default corpus were 56% wallet cases that only a typed key or recovery phrase can match. Those 78 cases now form a separate opt-in suite (`task bench:wallet`). The default corpus covers 12 categories, including structured payloads, values an SDK read without registering them, and cases where competitors do better.

On the 82 shared text-registration cases, both Hushfang policies produced 77 exact lines (86.5% averaged per category). Logmask produced 44 (48.7%), the GitHub Actions runner 40 (48.5%), loggingredactor 38 (44.6%) and the Airflow filter 32 (37.2%). Hushfang failed all five exploratory cases: three credentials an SDK read from the environment, a header kept as a list of pairs, and a credential the client lowercased. Logmask was the only configuration to mask the lowercased credential, and it also changed the paired public catalog slug. In this run the Airflow filter and loggingredactor formatted a record faster than Hushfang with 1, 32 and 128 registered values, and logmask was faster with one. [Runtime comparison and methodology](https://github.com/yupasik/hushfang/blob/main/benchmark/RUNTIMES.md) · [Current comparison](https://hushfang.dev/hushbench/)

## How much latency does Hushfang add?

On an Apple M1 Max with CPython 3.14, one registered value added a median **3.0 µs** to a clean text record and **3.6 µs** to a record with one match. With **one million** registered values those medians were **14.0 µs** and **14.6 µs**. Hushfang 0.1.0 took **1.47 s** and **1.41 s** on the same million-value workload. Registering that batch in 0.2.0 took **12.43 s** and peak worker memory was **1.50 GiB**.

The test formatted a 66-byte record without I/O, using the default exact policy. Long tracebacks, binary records and more varied credential lengths need their own measurements. Run `task bench:latency` to reproduce the sweep. [All sizes, p95 and memory](https://hushfang.dev/docs/latency/)

## Development roadmap

The next experiments measure rotation and memory costs, test credentials across queue boundaries, and follow structured events into telemetry exporters. Each milestone has a paired public control and a destination-level acceptance test. [Research and roadmap](https://hushfang.dev/docs/roadmap/)

## Packaging

The library and benchmark share a uv lockfile. Installing Hushfang alone brings in Pydantic. The release rehearsal builds the library's wheel and source distribution and tests each in a clean environment. [Packaging and release workflow](https://github.com/yupasik/hushfang/blob/1a1fda46ad239c53e15324972bfdd4874e46f925/docs/releasing.md)

## Related Pydantic experiment

An unsuccessful model validation can include the original input before a secret wrapper exists. On Pydantic 2.14.4, `hide_input_in_errors=True` hides input when printing the exception. Structured outputs still include it unless the caller passes `include_input=False`. The accompanying fork changes that default for structured errors and preserves explicit overrides. [Experimental patch and regression tests](https://github.com/yupasik/pydantic/commit/f263021eb5b703709e839d243e47a72fa07c8a03) | [Pydantic issue 7461](https://github.com/pydantic/pydantic/issues/7461)


## Contributing

Install uv and Gitleaks, run `task setup`, then `task hooks`. The staged hook runs Gitleaks, Ruff, ty and Bandit. Run `uv run --locked prek run --all-files` to check the whole checkout.

Every pull request runs the required **Quality gate**. It checks the history of the checked-out branch for secrets, scans the uv lockfile for high and critical vulnerabilities with Trivy, installs the wheel and source distribution in isolation, exercises the consumer ast-grep rule, and tests the library on Python 3.11–3.15. Chromium exercises the report navigation and filters. Hushbench compares whole log lines, including public fields, against the expected output. [CI workflow](https://github.com/yupasik/hushfang/actions/workflows/evaluation.yml)

## License

Hushfang and Hushbench are released under the [MIT License](LICENSE). Test vectors in `benchmark/licenses` keep their original licenses.
