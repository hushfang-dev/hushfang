# Integrations

The structlog and loguru modules import nothing from their logging library at import time. The core package still depends only on Pydantic.

## hushfang.structlog

```python
from hushfang.structlog import MaskFields, RedactingProcessor
```

### RedactingProcessor

<!-- fragment -->
```python
RedactingProcessor(registry)
```

A structlog processor for the end of the chain, after the renderer. It masks registered values in the rendered `str` or `bytes` and returns the same type. An event dictionary raises `TypeError` that names the misplacement. If masking fails, it returns `[log event omitted: redaction failed]` instead of the original line. A `registry` that is not a `SecretRegistry` raises `TypeError`.

### MaskFields

<!-- fragment -->
```python
MaskFields(fields, *, mask="***")
```

A processor for before the renderer. It replaces the values of keys named in `fields`, case-insensitively and at any depth, copying nested mappings, lists and tuples instead of mutating them. A plain string for `fields` raises `TypeError`; a rendered string as the event raises `TypeError`.

## hushfang.loguru

```python
from hushfang.loguru import RedactingSink
```

### RedactingSink

<!-- fragment -->
```python
RedactingSink(registry, sink)
```

A loguru sink that masks each formatted message and passes it to `sink`: a text stream with `write`, or a callable that takes a string. If masking fails, it writes `[log record omitted: redaction failed]`. If writing or flushing the destination raises, it prints `Hushfang: log sink delivery failed` to stderr instead of letting loguru print the unmasked record. `flush()` flushes the destination when it has a `flush` method.

[structlog guide](../how-to/structlog.md) · [loguru guide](../how-to/loguru.md)

## Error trackers and log shippers

The hooks for Sentry (`hushfang.sentry`), OpenTelemetry (`hushfang.opentelemetry`), Elastic APM (`hushfang.elasticapm`), Logfire (`hushfang.logfire`), Datadog (`hushfang.datadog`), Rollbar (`hushfang.rollbar`), Bugsnag (`hushfang.bugsnag`) and Honeybadger (`hushfang.honeybadger`) are described with their setup in [Error trackers and log shippers](../how-to/destinations.md).
