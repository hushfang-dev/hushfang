# Error trackers and log shippers

A `RedactingFormatter` masks the text that a logging handler writes. Error trackers, APM agents and OpenTelemetry exporters do not use that text. They build their own payload from the exception object, the variables of each frame, span attributes and request data, and send it over their own transport. A credential that never reaches a log line can still reach Sentry in a frame variable or Elastic APM in a span's SQL text.

Each hook below runs where the SDK has finished building its payload, right before the transport sends it. It masks the registered value inside each string and leaves the rest alone, so the request ID, the exception type and the error reason stay searchable. The modules import their SDK only when you use them. The core package still depends only on Pydantic, and each extra only pins a tested lower bound.

| Destination | Install | Hook |
| --- | --- | --- |
| Sentry | `hushfang[sentry]` | `SentryRedactor(registry).options(**init_options)` |
| OpenTelemetry SDK | `hushfang[opentelemetry]` | `RedactingSpanProcessor`, `RedactingLogRecordProcessor` |
| Elastic APM | `hushfang[elasticapm]` | `ElasticAPMProcessor` in `PROCESSORS` |
| ECS logging, Logstash | none | `RedactingFormatter.wrap` around their formatter |
| Logfire | `hushfang[logfire]` | `scrubbing_options(registry)` |
| Datadog (ddtrace) | `hushfang[datadog]` | `RedactingTraceFilter` in `trace_processors` |
| Rollbar | `hushfang[rollbar]` | `RollbarPayloadHandler` as a payload handler |
| Bugsnag | `hushfang[bugsnag]` | `RedactingDelivery` as the delivery |
| Honeybadger | `hushfang[honeybadger]` | `HoneybadgerRedactor(registry).options(**config)` |

Register credentials before you initialize the SDK, and share the same `SecretRegistry` with your logging handlers. Every hook fails closed: if redaction raises, the event is dropped instead of sent unredacted.

## Sentry

<!-- fragment -->
```python
import sentry_sdk

from hushfang.sentry import SentryRedactor

sentry_sdk.init(**SentryRedactor(registry).options(dsn=SENTRY_DSN, traces_sample_rate=0.2))
```

`options()` returns your keyword arguments with a redacting hook for every payload type the installed SDK has: `before_send` (errors, messages and the breadcrumbs attached to them), `before_send_transaction` (2.x), `before_send_check_in`, `before_send_log`, `before_send_metric` and `before_send_span` (3.x, or 2.x with span streaming). If you pass a hook of your own, it runs first and the redactor masks what it returns.

Sentry serializes an event before `before_send`, so the redactor sees the exact strings that will be sent: the exception message, `repr()` of every frame variable (`include_local_variables` is on by default), request headers and bodies, `extra`, contexts and tags. Tested with sentry-sdk 2.20, 2.77 and 3.0.

Sentry puts the name of the root span into the trace header of span envelopes and into the `baggage` header of outgoing requests before any hook runs. Do not name a span after a value that contains a credential, such as a raw URL with a token in its path.

## OpenTelemetry

Wrap each processor that exports. The exporter then only receives redacted copies.

<!-- fragment -->
```python
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from hushfang.opentelemetry import RedactingLogRecordProcessor, RedactingSpanProcessor

tracer_provider.add_span_processor(
    RedactingSpanProcessor(registry, BatchSpanProcessor(span_exporter))
)
logger_provider.add_log_record_processor(
    RedactingLogRecordProcessor(registry, BatchLogRecordProcessor(log_exporter))
)
```

The span processor masks the span name, attributes such as `url.full`, `db.query.text` and captured headers, the `exception.message` and `exception.stacktrace` that `record_exception` adds to an event, link attributes and the status description. `on_start` still receives the live span.

OpenTelemetry's `LoggingHandler` uses a formatter, if you set one, only for the log body. It copies `exception.message`, `exception.stacktrace` and every `extra` field into attributes without formatting them. `RedactingLogRecordProcessor` masks the body and every attribute value. A processor added before it still sees the original record, so wrap the exporting processor rather than adding the redactor next to it. Tested with opentelemetry-sdk 1.22 to 1.45.

## Elastic APM

The agent loads processors by dotted path. Create the processor in one of your modules and add its path after the default processors:

<!-- fragment -->
```python
# myservice/observability.py
from hushfang.elasticapm import ElasticAPMProcessor, default_processors

apm_redactor = ElasticAPMProcessor(registry)

ELASTIC_APM = {
    "SERVICE_NAME": "orders",
    "PROCESSORS": [*default_processors(), "myservice.observability.apm_redactor"],
}
```

The processor masks every event the agent sends: errors with their message, culprit and frame variables (`COLLECT_LOCAL_VARIABLES`), transactions with request bodies (`CAPTURE_BODY`), spans with `context.db.statement` and destination URLs, and records from the agent's logging handler.

## ECS logging and Logstash

These ship log records, so they go through a formatter. Wrap the formatter they provide:

<!-- fragment -->
```python
import ecs_logging
import logstash

handler.setFormatter(RedactingFormatter.wrap(registry, ecs_logging.StdlibFormatter()))

tcp = logstash.TCPLogstashHandler("logstash.internal", 5959, version=1)
tcp.setFormatter(RedactingFormatter.wrap(registry, tcp.formatter))
```

A value inside a JSON string is matched in its escaped form, so each line stays one valid document, with `error.stack_trace` masked. python-logstash formatters return bytes, and the wrapper returns bytes too, including the fixed line that replaces a record that failed to format. A `str` there would make the handler fail and print the original record, with its arguments, to stderr. The wrapper detects python-logstash formatters; pass `binary=True` to `wrap` for another formatter that returns bytes. For python-logstash-async, wrap the `LogstashFormatter` you pass to `AsynchronousLogstashHandler`. For structlog with `ecs_logging.StructlogFormatter()`, put `RedactingProcessor` after it, as for any renderer.

## Logfire

<!-- fragment -->
```python
import logfire

from hushfang.logfire import scrubbing_options

logfire.configure(scrubbing=scrubbing_options(registry))
```

Logfire calls the `transform_string` hook for span names, messages, attribute values at any depth, exception messages and stack traces, status descriptions and log records, before its own pattern scrubbing. Logfire's patterns replace a whole value when a key such as `password` matches. The registry masks only the credential, so a message such as `connecting to postgresql://app:***@db` stays readable. Other `ScrubbingOptions` arguments pass through. Requires Logfire 6.0 or later.

## Datadog

<!-- fragment -->
```python
from ddtrace.trace import tracer

from hushfang.datadog import RedactingTraceFilter

tracer.configure(trace_processors=[RedactingTraceFilter(registry)])
```

The filter masks span names, resources (`GET /reset/<token>`, SQL text) and string tags, including the `error.message` and `error.stack` tags that ddtrace sets for an exception. ddtrace stores span events and links in read-only objects. When an event, such as the one `span.record_exception` adds, holds a registered value, the filter drops the whole trace and logs `Hushfang: trace dropped, a span event holds a registered value`. Tested with ddtrace 3.10 and 4.17.

## Rollbar

<!-- fragment -->
```python
import rollbar

from hushfang.rollbar import RollbarPayloadHandler

rollbar.init(ROLLBAR_TOKEN, environment="production")
rollbar.events.add_payload_handler(RollbarPayloadHandler(registry))
```

pyrollbar collects frame local variables by default. The handler masks the item data, including those variables, the exception message and `extra_data`. The access token next to the data is left alone, so Rollbar still accepts the item when your settings registered it. Add the handler after your own payload handlers.

## Bugsnag

<!-- fragment -->
```python
import bugsnag

from hushfang.bugsnag import RedactingDelivery

bugsnag.configure(api_key=BUGSNAG_KEY, delivery=RedactingDelivery(registry))
```

Bugsnag encodes an event, with its message, stack trace, breadcrumbs, metadata and request tab, after every callback has run. `RedactingDelivery` masks that JSON body, except the top-level `apiKey`, and passes it to Bugsnag's default delivery, or to the delivery you give it as the second argument.

## Honeybadger

<!-- fragment -->
```python
from honeybadger import honeybadger

from hushfang.honeybadger import HoneybadgerRedactor

honeybadger.configure(**HoneybadgerRedactor(registry).options(api_key=HONEYBADGER_KEY))
```

`before_notify` masks the whole notice: the message, backtrace, context, request data and, with `report_local_variables=True`, the variables of the failing frame. Honeybadger sends `repr()` of objects it cannot encode as JSON, so the redactor renders them the same way first. `before_event` masks the events you pass to `honeybadger.event`, also when your own `before_event` edits the event in place and returns `None`. If your own callback raises, the notice or event is dropped, because Honeybadger would otherwise send the original. Context you set with `set_event_context` is merged in after the callback and is not covered.

## Limits

- **Values cut by a length limit.** Several SDKs shorten long strings: Elastic APM cuts frame variables at 200 characters (`local_var_max_length`), pyrollbar at about 100 (`locals.sizes`). A cut token of at least ten characters is still recognized from its first or last part. A cut password leaves its first characters visible. Raise the limit when frame variables can hold long connection strings.
- **Payloads without a hook.** Sentry attachments and profiles, ddtrace Exception Replay snapshots and the span name in Sentry's trace header are sent without passing through these hooks.
- **What was never registered.** As with logging, a credential the registry does not know, or a spelling its rules do not derive, is sent as it is. [Limits](../concepts/limits.md)

Each destination has a test in [`tests/compat/test_destinations.py`](../../tests/compat/test_destinations.py) that runs the real SDK twice: once to show that the credential reaches its transport, once to show that it is masked and that the request ID is still there. Run them with `task test:libraries`.
