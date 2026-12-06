# Two places a secret can surface

Run either example from a checkout with uv. Both run offline after dependency installation.

| Example | What the client receives | What remains useful in the diagnostic |
| --- | --- | --- |
| [TOML and an HTTP retry](config_retry.py) | A Basic authorization header built from a synthetic password | Request ID, attempt, HTTP status and header scheme |
| [P-256 signing](signing_failure.py) | A freshly generated private scalar and a digest | Request ID, algorithm and the cause of a rejected digest |

```sh
uv run --script examples/config_retry.py
uv run --script examples/signing_failure.py
```

With Task installed, the same commands are available as `task demo:retry` and `task demo:sign`.

The retry example validates [the sample TOML](service.example.toml) and registers its password. A simulated HTTP 401 triggers a diagnostic containing a real encoded header. The configured text handler masks the credential before writing the line.

The signing example verifies an actual signature and then supplies a 20-byte digest to a signer expecting SHA-256. The cryptography library raises a length error. The example wrapper deliberately adds the private scalar in hex to an exception note. On leaving `revealing`, Hushfang scrubs the note before the caller reads it. A reporter that captures frame locals needs its own controls.

[Compare the password cases](../benchmark/RESULTS.md#password-field)
