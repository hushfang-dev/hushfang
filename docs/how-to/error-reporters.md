# Clean exceptions before they leave

A log formatter masks text. An exception object travels further: an error reporter serializes it, a framework returns it in a response, a task queue pickles it. Its message, its arguments, its notes, its chained causes and any attributes a library attached can all hold a credential.

Hushfang gives you two tools for that path: `revealing` for the call that uses a credential, and `sanitize_exception` for an exception you are about to forward.

## Reveal a credential for one call

`revealing(*secrets, registry=registry)` yields the raw values. If the block raises, it cleans the exception with the same registry before the exception leaves the block.

```python
from hushfang import SecretRegistry, SecretToken, revealing

registry = SecretRegistry()
token = SecretToken("tok_live_8f3K29xQm4Lp7Vb2")


class UpstreamError(Exception):
    def __init__(self, message, url):
        super().__init__(message)
        self.url = url


def call_api(raw_token):
    url = f"https://api.example.com/v1/items?token={raw_token}"
    error = UpstreamError(f"401 for {url}", url)
    error.add_note(f"sent Authorization: Bearer {raw_token}")
    raise error


try:
    with revealing(token, registry=registry) as (raw_token,):
        call_api(raw_token)
except UpstreamError as error:
    print(error)
    print(error.url)
    print(error.__notes__)
```

```output
401 for https://api.example.com/v1/items?token=***
https://api.example.com/v1/items?token=***
['sent Authorization: Bearer ***']
```

`revealing` registers the values it reveals. Without `registry=`, it uses a private registry for the block, so the exception is still cleaned, but your log formatter does not learn the value.

## Clean an exception you caught

`sanitize_exception(error, registry)` cleans the exception in place and returns the exception to forward. It walks `args`, attributes, notes, `__cause__`, `__context__` and exception groups. If it cannot clean an exception safely, for example a built-in exception whose fields it must not alter, it returns a `RedactedError("Exception detail omitted")` instead.

```python
from hushfang import SecretRegistry, SecretText, sanitize_exception

registry = SecretRegistry()
registry.register(SecretText("Tr0ub4dor&3-horse"))

try:
    try:
        raise ValueError("bad password Tr0ub4dor&3-horse")
    except ValueError as inner:
        raise RuntimeError("login failed") from inner
except RuntimeError as error:
    safe = sanitize_exception(error, registry)

print(repr(safe), "<-", repr(safe.__cause__))
```

```output
RuntimeError('login failed') <- ValueError('bad password ***')
```

A Pydantic `ValidationError` keeps the input in its structured errors, so `sanitize_exception` always replaces it. Use [`validate_model`](settings.md#validate-and-register-in-one-step) at the settings boundary instead.

## Error reporters

An error reporter such as Sentry builds its own event from the exception, including frame variables, and sends it without a logging formatter. Hushfang ships ready hooks for Sentry, OpenTelemetry, Elastic APM, Logfire, Datadog, Rollbar, Bugsnag and Honeybadger: see [Error trackers and log shippers](destinations.md).

For another reporter, clean the event in its hook before sending: serialize it, mask it, and parse it back. A registered value inside a JSON string is matched in its escaped form, so the result is still valid JSON. Or turn off local-variable capture, if you do not need it.

```python
import json

from hushfang import SecretRegistry, SecretText

registry = SecretRegistry()
registry.register(SecretText('pa"ss-Tr0ub4dor&3'))


def before_send(event, hint=None):
    return json.loads(registry.redact(json.dumps(event)))


event = {
    "exception": {"values": [{"type": "ConnectionError", "value": "login failed"}]},
    "frames": [{"function": "connect", "vars": {"password": 'pa"ss-Tr0ub4dor&3', "host": "db"}}],
}
print(json.dumps(before_send(event)["frames"]))
```

```output
[{"function": "connect", "vars": {"password": "***", "host": "db"}}]
```

## Copy wrapped values for serialization

`reveal_structure(value)` returns a plain copy of a structure with every secret wrapper unwrapped, preserving aliases, cycles and named tuples. Use it at the one place where you deliberately serialize credentials, such as writing a config file for a child process.

```python
from hushfang import SecretToken, reveal_structure

config = {"service": "billing", "auth": {"token": SecretToken("tok_live_8f3K29xQm4Lp7Vb2")}}
print(config)
print(reveal_structure(config))
```

```output
{'service': 'billing', 'auth': {'token': SecretToken('**********')}}
{'service': 'billing', 'auth': {'token': 'tok_live_8f3K29xQm4Lp7Vb2'}}
```

To make sure only a few modules can unwrap secrets, add the [reveal-boundary check](../../integrations/ast-grep/README.md) to your CI.
