# structlog

`hushfang.structlog` gives you two processors:

- **`RedactingProcessor(registry)`** goes **last**, after the renderer. It masks registered values in the finished line, where the traceback, the `repr()` of every object and JSON escapes are already part of the text.
- **`MaskFields(names)`** goes **before** the renderer. It replaces the values of named keys, at any depth and in any letter case, for values that were never registered.

Install with `pip install "hushfang[structlog]"`, or bring your own structlog 24.1 or later. Hushfang does not import structlog until you import `hushfang.structlog`.

## JSON output

```python
import structlog

from hushfang import SecretRegistry, SecretToken
from hushfang.structlog import MaskFields, RedactingProcessor

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))

structlog.configure(
    processors=[
        MaskFields({"password"}),  # optional: named fields with unknown values
        structlog.processors.add_log_level,
        structlog.processors.format_exc_info,
        structlog.processors.JSONRenderer(),
        RedactingProcessor(registry),  # always last
    ],
)
log = structlog.get_logger()

log.warning(
    "upstream_retry",
    request_id="r-17",
    url="https://api.example.com/v1/items?api_key=tok_live_8f3K29xQm4Lp7Vb2",
    payload={"user": "ann", "Password": "never-registered"},
)
try:
    raise ConnectionError("rejected token tok_live_8f3K29xQm4Lp7Vb2")
except ConnectionError:
    log.exception("upstream_failed", request_id="r-17")
```

```output
{"request_id": "r-17", "url": "https://api.example.com/v1/items?api_key=***", "payload": {"user": "ann", "Password": "***"}, "event": "upstream_retry", "level": "warning"}
{"request_id": "r-17", "event": "upstream_failed", "level": "error", "exception": "Traceback (most recent call last):\n  ...\nConnectionError: rejected token ***"}
```

`RedactingProcessor` raises `TypeError` if it receives an event dictionary instead of a rendered string, so a processor placed before the renderer fails on the first call instead of silently masking only part of an event.

## Console output for development

The console renderer works the same way. Turn colors off, or a color code inserted inside a value can split it and prevent a match.

```python
import structlog

from hushfang import SecretRegistry, SecretToken
from hushfang.structlog import RedactingProcessor

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))

structlog.configure(
    processors=[
        structlog.processors.add_log_level,
        structlog.dev.ConsoleRenderer(colors=False),
        RedactingProcessor(registry),
    ],
)
structlog.get_logger().info("calling", authorization="Bearer tok_live_8f3K29xQm4Lp7Vb2")
```

```output
[info     ] calling                        authorization='Bearer ***'
```

## Frame variables in tracebacks

`structlog.processors.dict_tracebacks` can include the local variables of every frame. That is useful for debugging and dangerous for secrets: the variable that holds a password is printed as is. Because `RedactingProcessor` runs after the renderer, it masks registered values there too.

```python
import structlog
from structlog.tracebacks import ExceptionDictTransformer

from hushfang import SecretRegistry, SecretText
from hushfang.structlog import RedactingProcessor

registry = SecretRegistry()
registry.register(SecretText("Tr0ub4dor&3-horse"))

structlog.configure(
    processors=[
        structlog.processors.ExceptionRenderer(ExceptionDictTransformer(show_locals=True)),
        structlog.processors.JSONRenderer(),
        RedactingProcessor(registry),
    ],
)


def connect(password: str) -> None:
    raise ConnectionRefusedError("database refused the connection")


try:
    connect("Tr0ub4dor&3-horse")
except ConnectionRefusedError:
    structlog.get_logger().exception("db_down")
```

```output
{"event": "db_down", "exception": [{..."locals": {"password": "'***'"}...}]}
```

## Records from the standard library

Libraries log through `logging`, not structlog. Route those records through `structlog.stdlib.ProcessorFormatter` and end its processor chain with the same `RedactingProcessor`:

```python
import logging
import sys

import structlog

from hushfang import SecretRegistry, SecretToken
from hushfang.structlog import RedactingProcessor

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))

formatter = structlog.stdlib.ProcessorFormatter(
    processors=[
        structlog.stdlib.ProcessorFormatter.remove_processors_meta,
        structlog.processors.JSONRenderer(),
        RedactingProcessor(registry),
    ],
)
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(formatter)
logging.basicConfig(level=logging.INFO, handlers=[handler])

logging.getLogger("urllib3").warning("Retrying /v1/items?api_key=%s", "tok_live_8f3K29xQm4Lp7Vb2")
```

```output
{"event": "Retrying /v1/items?api_key=***"}
```

## Where the processor must go

| Position | Result |
| --- | --- |
| After the renderer, last in the chain | Every registered value in the final line is masked |
| Before the renderer | `TypeError` on the first event |
| Missing from `ProcessorFormatter` | Records from `logging` are written unmasked |

[API reference](../reference/integrations.md#hushfangstructlog) · [Runnable example with all three stacks](../../examples/logging_libraries.py)
