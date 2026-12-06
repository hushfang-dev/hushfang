# Where a secret can surface

Run any example from a checkout with uv. Both run offline after dependency installation.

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
