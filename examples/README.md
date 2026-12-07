# Examples

Every example runs offline after its dependencies are installed, and asserts or shows that the credential is masked. The site shows each one with the output of its last run: [hushfang.dev/examples](https://hushfang.dev/examples/).

## Libraries

[`libraries/`](libraries/) holds one example for each of the 24 libraries Hushfang is tested with. Each makes the real client fail against a closed loopback port, a local server, a mock transport or a damaged input, and logs the failure through a `RedactingFormatter`.

```sh
uv run --with-editable . --script examples/libraries/requests_demo.py
```

To run all of them in one environment and save their output:

```sh
uv run --locked --all-packages --with-requirements tests/compat/requirements.txt \
  python website/run_examples.py --output hushbench-report/examples
```

`tests/compat/test_examples.py` runs them in the library test job and checks that each library really exposed a credential and that none is left in the output. Guides: [HTTP clients](../docs/how-to/http-clients.md) · [Databases](../docs/how-to/databases.md) · [Cloud SDKs](../docs/how-to/cloud-sdks.md) · [Message brokers](../docs/how-to/message-brokers.md) · [Signing keys and wallets](../docs/how-to/signing-keys.md)

## Walkthroughs

| Example | What the client receives | What remains useful in the diagnostic |
| --- | --- | --- |
| [TOML and an HTTP retry](config_retry.py) | A Basic authorization header built from a synthetic password | Request ID, attempt, HTTP status and header scheme |
| [HTTPX status error](httpx_failure.py) | URL userinfo, a path token, a query token and Basic or Bearer authorization | Host, public route and query parameters, 403 status, request ID and the traceback in both destinations |
| [Logging libraries](logging_libraries.py) | A registered API key in a message, an exception and a structured field, plus an unregistered password field | Request ID, attempt and exception type in python-json-logger, structlog and loguru output |
| [P-256 signing](signing_failure.py) | A freshly generated private scalar and a digest | Request ID, algorithm and the cause of a rejected digest |

```sh
uv run --script examples/config_retry.py
uv run --script examples/signing_failure.py
uv run --with-editable . --script examples/httpx_failure.py
uv run --with-editable . --script examples/logging_libraries.py
```

With Task installed, the same commands are available as `task demo:retry`, `task demo:sign`, `task demo:httpx` and `task demo:loggers`.

The retry example validates [the sample TOML](service.example.toml) and registers its password. A simulated HTTP 401 triggers a diagnostic containing a real encoded header. The configured text handler masks the credential before writing the line.

The signing example verifies an actual signature and then supplies a 20-byte digest to a signer expecting SHA-256. The cryptography library raises a length error. The example wrapper deliberately adds the private scalar in hex to an exception note. On leaving `revealing`, Hushfang scrubs the note before the caller reads it. A reporter that captures frame locals needs its own controls.

[Compare the password cases](../benchmark/RESULTS.md#password-field)

The HTTPX example runs with a local [mock transport](https://www.python-httpx.org/advanced/transports/#mock-transports). It exercises URL userinfo with an encoded password, a path token, a query token, and Basic and Bearer headers. The handler captures a diagnostic from the mock transport, the client's own request log and a real [HTTPStatusError](https://www.python-httpx.org/exceptions/). Both the console capture and temporary log file must preserve `request=r-17 status=403`, contain the traceback, and contain none of the synthetic credential markers. The exception object still carries a request. An exporter that reads it directly needs its own policy.
