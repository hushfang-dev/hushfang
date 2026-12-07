# loguru

loguru hands each sink the complete line: the formatted message, any `extra` fields named in the format, and the rendered traceback, including the variable values that `diagnose=True` prints. `hushfang.loguru.RedactingSink` masks that line and passes it on to your destination.

Install with `pip install "hushfang[loguru]"`, or bring your own loguru 0.7 or later.

## Replace the default sink

loguru starts with a handler that writes to stderr without masking. Remove it first.

```python
import sys

from loguru import logger

from hushfang import SecretRegistry, SecretToken
from hushfang.loguru import RedactingSink

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))

logger.remove()  # the default stderr handler is not redacted
logger.add(RedactingSink(registry, sys.stdout), format="{level} {message} {extra}")

logger.bind(request_id="r-17").warning("retry token={}", "tok_live_8f3K29xQm4Lp7Vb2")
```

```output
WARNING retry token=*** {'request_id': 'r-17'}
```

## JSON lines

With `serialize=True` loguru renders the record as JSON before the sink sees it. A registered value inside a JSON string is matched in its escaped form, so each line stays valid JSON.

```python
import json
import sys

from loguru import logger

from hushfang import SecretRegistry, SecretText
from hushfang.loguru import RedactingSink

registry = SecretRegistry()
registry.register(SecretText('pa"ss\\word-9Qx'))

lines = []
logger.remove()
logger.add(RedactingSink(registry, lines.append), serialize=True)

logger.error("login failed password={}", 'pa"ss\\word-9Qx')
record = json.loads(lines[0])
print(record["text"].strip())
print(record["record"]["message"])
```

```output
... | ERROR    | __main__:<module>:... - login failed password=***
login failed password=***
```

The sink accepts any text stream or any callable that takes a string, such as `lines.append` above or a function that ships lines to a collector.

## Tracebacks with `diagnose=True`

loguru's default `diagnose=True` prints the value of each variable on the failing lines. Those values are part of the text the sink receives, so registered values are masked there as well.

```python
import sys

from loguru import logger

from hushfang import SecretRegistry, SecretText
from hushfang.loguru import RedactingSink

registry = SecretRegistry()
registry.register(SecretText("Tr0ub4dor&3-horse"))
logger.remove()
logger.add(RedactingSink(registry, sys.stdout), format="{message}", diagnose=True, backtrace=False)


def connect(password):
    raise ConnectionRefusedError("refused for " + password[:4] + "...")


try:
    connect("Tr0ub4dor&3-horse")
except ConnectionRefusedError:
    logger.exception("database unavailable")
```

```output
database unavailable
Traceback (most recent call last):

  File ".../example.py", line 19, in <module>
    connect("***")
    -> <function connect at ...>

  File ".../example.py", line 15, in connect
    raise ConnectionRefusedError("refused for " + password[:4] + "...")
                                                  -> '***'

ConnectionRefusedError: refused for Tr0u...
```

The last line shows the limit: `password[:4]` is a new, shorter value, and Hushfang masks only registered values and their encodings. Keep slices of secrets out of messages.

## Files

loguru's rotation and retention options belong to its own file sink, which `RedactingSink` replaces. Open the file yourself and pass the stream, or use the standard library's `logging.handlers.RotatingFileHandler` through [standard logging](stdlib-logging.md).

<!-- fragment -->
```python
logfile = open("service.log", "a", encoding="utf-8", buffering=1)
logger.add(RedactingSink(registry, logfile), serialize=True)
```

## Records from the standard library

To send `logging` records from libraries into loguru, use loguru's documented `InterceptHandler` recipe. Those records then reach the same `RedactingSink`.

```python
import logging
import sys

from loguru import logger

from hushfang import SecretRegistry, SecretToken
from hushfang.loguru import RedactingSink

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))
logger.remove()
logger.add(RedactingSink(registry, sys.stdout), format="{level} {extra[name]} {message}")


class InterceptHandler(logging.Handler):
    def emit(self, record):
        logger.bind(name=record.name).opt(exception=record.exc_info).log(
            record.levelname, record.getMessage()
        )


logging.basicConfig(handlers=[InterceptHandler()], level=0, force=True)
logging.getLogger("urllib3").warning("Retrying /v1/items?api_key=%s", "tok_live_8f3K29xQm4Lp7Vb2")
```

```output
WARNING urllib3 Retrying /v1/items?api_key=***
```

## Delivery failures

If writing to the destination raises, loguru would print the original record to stderr, unmasked. `RedactingSink` catches the error and prints a fixed `Hushfang: log sink delivery failed` line instead.

[API reference](../reference/integrations.md#hushfangloguru) · [Runnable example with all three stacks](../../examples/logging_libraries.py)
