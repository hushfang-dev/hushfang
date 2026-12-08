# SecretRegistry, RedactingFormatter and RedactingStream

```python
from hushfang import RedactingFormatter, RedactingStream, SecretRegistry, redact_std_streams
```

## SecretRegistry

<!-- fragment -->
```python
SecretRegistry(*, token_mode="auto", mask="***")
```

An application-owned collection of secret values and the spellings they can take. Create one per process and share it with every formatter, processor and sink.

| Parameter | Default | Meaning |
| --- | --- | --- |
| `token_mode` | `"auto"` | How fragments of token-shaped secrets and short alphabetic secrets are matched: `"auto"`, `"delimited"` or `"exact"`. Any other value raises `ValueError`. [Token modes](../concepts/how-matching-works.md#token-modes) |
| `mask` | `"***"` | Replacement text. Formatters use it unless they set their own. |

### Methods

| Method | Description |
| --- | --- |
| `register(*secrets)` | Register one or more Pydantic secret wrappers: Hushfang kinds, `SecretStr`, `SecretBytes`, `Secret[...]`. The whole call is atomic. A value that is not a secret wrapper raises `TypeError`. |
| `register_model(model)` | Register every secret in a validated Pydantic model: fields, excluded fields, extras, nested models and standard containers. Cycles are handled; computed properties are skipped. |
| `redact(text)` | Return `text` with every match replaced by the mask. Overlapping matches are merged. Raises `TypeError` for anything but `str`. |
| `redact_bytes(value)` | The same for `bytes`, with the mask encoded as UTF-8. Use it for binary channels. |
| `clear()` | Remove **all** registrations. |
| `mask` | Read-only property: the replacement text. |

```python
from pydantic import SecretStr

from hushfang import SecretRegistry

registry = SecretRegistry(mask="[hidden]")
registry.register(SecretStr("Tr0ub4dor&3-horse"))
print(registry.redact("password=Tr0ub4dor&3-horse"))
print(registry.redact_bytes(b"password=Tr0ub4dor&3-horse"))
registry.clear()
print(registry.redact("password=Tr0ub4dor&3-horse"))
```

```output
password=[hidden]
b'password=[hidden]'
password=Tr0ub4dor&3-horse
```

### Concurrency and processes

Registration builds a new immutable matcher and swaps it in under a lock, so readers never see a partial registration. Threads and asyncio tasks can register and log at the same time. After `os.fork()` the child keeps the parent's registrations and gets a fresh lock.

## RedactingFormatter

<!-- fragment -->
```python
RedactingFormatter(registry=None, fmt=None, datefmt=None, *, mask_extra=(), mask=None)
```

A `logging.Formatter` that formats a copy of the record, including the traceback, and masks the finished text.

| Parameter | Default | Meaning |
| --- | --- | --- |
| `registry` | `None` | The registry to match against. With `None`, only `mask_extra` field rules apply. |
| `fmt`, `datefmt` | `None` | As for `logging.Formatter`, `%`-style. |
| `mask_extra` | `()` | Field names to mask regardless of value, matched case-insensitively. Covers custom record attributes, dictionary keys at any depth in the message and arguments, and members of complete JSON objects in the output. A plain string raises `TypeError`; a standard record attribute such as `msg` raises `ValueError`. [Field rules](../how-to/field-masking.md) |
| `mask` | `None` | Replacement text for this formatter. Defaults to the registry's mask, or `***` without a registry. |

### `RedactingFormatter.wrap`

<!-- fragment -->
```python
RedactingFormatter.wrap(registry, formatter, *, mask_extra=(), mask=None, binary=None)
```

Return a formatter that renders each record with `formatter`, any `logging.Formatter` such as a JSON formatter or structlog's `ProcessorFormatter`, and masks its output. The wrapped formatter receives a copy of the record, so the traceback text it caches never reaches other handlers. Anything but a `logging.Formatter` raises `TypeError`.

A formatter that returns `bytes`, such as python-logstash's, gets `bytes` back, and so does the fixed line that replaces a record that failed to format. `binary=None` detects python-logstash formatters; pass `binary=True` for another formatter that returns bytes. [Logstash example](../how-to/destinations.md#ecs-logging-and-logstash)

### Behavior

- The original record is not modified; other handlers see it unchanged.
- If formatting raises, for example because the arguments do not fit the format string, the formatter returns `[log record omitted: formatting failed]` instead of letting the logging module print the original message.
- Registrations made after the formatter was created are used immediately.

```python
import logging
import sys

from hushfang import RedactingFormatter

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(None, "%(message)s"))
log = logging.getLogger("demo")
log.addHandler(handler)
log.warning("two placeholders %s %s", "only one")
```

```output
[log record omitted: formatting failed]
```

## RedactingStream

<!-- fragment -->
```python
RedactingStream(registry, stream)
redact_std_streams(registry)  # returns restore()
```

A text stream that redacts each line, then writes it to `stream`. Use it for output that bypasses logging: `print()`, `http.client` debug output, the default `warnings` display and handlers that a library attaches to `sys.stdout` or `sys.stderr` itself, such as SQLAlchemy's `echo=True`.

- Text is held until a line ends at `\n` or `\r`, so a value written in pieces is matched whole. `flush()` writes a held partial line, redacted. A line longer than 64 KiB is written in parts. A part ends after a space or tab, never inside a match, and the last 4 KiB, or the longest registered spelling if that is longer, stays held, so a value that the next write completes is still masked and a word keeps its context. A line without such a break, such as one long token, is held up to 1 MiB. Past that, its unbroken run is replaced by the mask up to the next whitespace. After `os.fork()` the child's stream gets a fresh lock.
- `isatty()`, `fileno()`, `encoding`, `errors` and other attributes come from the wrapped stream. Wrapping a `RedactingStream` again raises `TypeError`.
- Bytes written to the wrapped stream's `buffer` or its file descriptor bypass the redaction.

`redact_std_streams(registry)` wraps `sys.stdout` and `sys.stderr` and returns a function that flushes and restores them. A handler created before the call keeps the stream it was given, so call it at startup.
