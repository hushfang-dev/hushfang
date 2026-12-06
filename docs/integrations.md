# Logging integrations

Hushfang masks registered values in the finished text a handler is about to write. Each integration below applies that same step at the point where a logging library has produced its final line. None of them imports the logging library at module import, so the core package still depends only on Pydantic. The extras only pin a tested lower bound.

```sh
python -m pip install "hushfang[structlog]"
python -m pip install "hushfang[loguru]"
```

Register credentials before the first log call that can mention them, and share one `SecretRegistry` between every sink in the process.

## Standard library with another formatter

`RedactingFormatter` renders with `logging.Formatter`. To keep a formatter you already use, such as python-json-logger or structlog's `ProcessorFormatter`, wrap it:

```python
from pythonjsonlogger.json import JsonFormatter

from hushfang import RedactingFormatter

handler.setFormatter(RedactingFormatter.wrap(registry, JsonFormatter(), mask_extra={"password"}))
```

The wrapped formatter renders a copy of each record, so its cached traceback text never reaches other handlers. `mask_extra` replaces named extra fields and named keys in nested mappings before rendering. A registered value inside a JSON string is matched in its escaped form, so the line stays valid JSON.

## structlog

Add `RedactingProcessor` as the last processor, after the renderer. At that point the traceback, the `repr()` of any object and JSON escapes are already part of the text.

```python
import structlog

from hushfang.structlog import MaskFields, RedactingProcessor

structlog.configure(
    processors=[
        MaskFields({"password"}),  # optional: values that were never registered
        structlog.processors.add_log_level,
        structlog.processors.format_exc_info,
        structlog.processors.JSONRenderer(),
        RedactingProcessor(registry),
    ],
)
```

`RedactingProcessor` accepts `str` or `bytes` and raises `TypeError` for an event dictionary, so a misplaced processor fails on the first call instead of masking only part of an event. `MaskFields` runs before the renderer and replaces the values of named keys, in any letter case, at any depth without mutating the caller's objects.

For stdlib records routed through structlog, put the same processor at the end of `ProcessorFormatter(processors=[..., renderer, RedactingProcessor(registry)])`.

## loguru

Wrap the destination in `RedactingSink`. loguru gives a sink the complete line, including `extra` fields named in the format, the rendered traceback and the local variable values that `diagnose=True` prints.

```python
import sys

from loguru import logger

from hushfang.loguru import RedactingSink

logger.remove()  # the default stderr handler is not redacted
logger.add(RedactingSink(registry, sys.stderr), serialize=True)
```

The wrapper accepts a text stream or a callable that takes a string. If writing or flushing the destination raises, the wrapper prints a fixed `Hushfang: log sink delivery failed` line to stderr instead of letting loguru print the original record. loguru treats it as a stream without a terminal, so colors stay off unless you pass `colorize=True`. With colors on, an escape code inserted inside a value can prevent a match. For a file, open it and pass the stream. loguru's rotation and retention options apply only to its own file sink, which this wrapper replaces.

Run `task demo:loggers` to send one failed retry through all three stacks and check that no credential marker reaches any destination. [Example](../examples/logging_libraries.py)

## What these integrations do not cover

The registry only knows values that were registered, in the encodings its matching rules cover. A record emitted before registration, a sink added without the wrapper and an error reporter that serializes an exception on its own all bypass it. [Coverage and limits](../README.md#coverage)
