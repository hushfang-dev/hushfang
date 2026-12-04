# Hushfang

Hushfang masks Pydantic secrets after an application hands their values to a client or SDK. A log handler applies the registry to the formatted message, including exception chains, stack text and interpolated arguments. The library depends only on Pydantic.

**[Detailed test report](evaluation/RESULTS.md)** | [Redaction Suite runs and downloadable reports](https://github.com/yupasik/hushfang/actions/workflows/evaluation.yml)

The report shows the outcome for each scenario, including leaked secrets, excessive masking and registration errors. It also compares formatting time with 1, 32 and 128 registered credentials.

## Run the example

From a checkout with Python 3.12 or later:

```sh
python -m pip install .
python demo.py
```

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

Each registry belongs to its application or worker. Register secrets before clients can log them. Register replacements before rotating credentials. Old values remain available for delayed log messages until the registry is cleared or released. The registry holds sensitive values and reversible representations in memory.

## Coverage

- Register individual `SecretStr` and `SecretBytes` instances, or walk stored fields on an already validated model. The walk includes excluded fields, extras, nested models and standard containers. It handles cycles and skips computed properties.
- Matching covers complete literals, Python and JSON escapes, standard and URL-safe padded Base64, hexadecimal, and common URL encodings. For an HTTP(S) URL with credentials, the registry also covers its password and Basic credentials encoded as UTF-8 or Latin-1 when representable. A validated `Secret[HttpUrl]` can be registered directly.
- Overlapping matches are merged. Registering a short value can also mask ordinary text containing it. Fragments of a truncated credential may survive.
- Pass `mask_extra={"password"}` to the formatter to replace that top-level log-record field even if its value is unknown. Nested keys inside arbitrary payloads require their own policy.
- Install the formatter on each text handler that needs masking. Direct writes, separate telemetry exporters, validation failures before registration and logs emitted before registration are outside its coverage. A formatting failure emits a fixed diagnostic so the logging error path cannot echo the bad arguments.

## Redaction Suite

The suite runs identical synthetic log records through this library, standard Python logging, logmask and loggingredactor. It reports output correctness and timing separately. Both third-party redactors are optional evaluation dependencies.

```sh
uv sync --frozen --extra evaluation
uv run --no-sync python -m unittest discover -s tests -v
uv run --no-sync python -m evaluation.run --json evaluation-report.json
```

Each push and pull request runs the suite in GitHub Actions. Open a run to see its summary or download the Markdown and JSON reports from its artifacts.

| Metric | Interpretation |
| --- | --- |
| Exact output | The final text equals the expected redacted record, including useful public context. Dropped records and setup errors fail. |
| Canary visible | At least one specified synthetic secret or identifying fragment survives. An adapter that refuses a secret produces no observed leak but still fails that case. |
| Clean records intact | Number of public control records preserved byte for byte. The substring collision case deliberately tests excessive masking. |
| Errors and drops | Registration errors, formatting errors, and missing output are reported separately from leaks. |
| Time per record | Median microseconds over repeated warmed batches with 1, 32 and 128 registered credentials. Measures record creation and formatting for one interpolated message. Excludes registration, I/O and network time. |

Cases marked `supported` define this library's current contract. CI fails if its output differs from the expected result on any supported case. Exploratory cases count toward overall quality and show limits of all implementations. Timing is informational. The corpus is small, public and shaped by development of this library. Its scores describe these inputs and adapter configurations.

To add a scenario, put a synthetic event, its expected output and any forbidden canaries in [scenarios.py](evaluation/scenarios.py). To add a library, implement the adapter interface in [adapters.py](evaluation/adapters.py) and pin its version in the evaluation extra. All adapters receive the same secret values and fresh records. The regex-based adapter gets escaped literal patterns and a sensitive-key rule. The logmask adapter uses its public text masker after the standard formatter. The registry formatter uses its public API with the same named extra-field policy.

## Related Pydantic experiment

An unsuccessful model validation can include the original input before a secret wrapper exists. On Pydantic 2.14.4, `hide_input_in_errors=True` hides input when printing the exception. Structured outputs still include it unless the caller passes `include_input=False`. The accompanying fork changes that default for structured errors and preserves explicit overrides. [Experimental patch and regression tests](https://github.com/yupasik/pydantic/commit/f263021eb5b703709e839d243e47a72fa07c8a03) | [Pydantic issue 7461](https://github.com/pydantic/pydantic/issues/7461)
