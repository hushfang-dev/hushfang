"""Error trackers, APM agents and log shippers: run the real SDK and capture what it would send.

Each test sends the same failure twice, once without and once with Hushfang, and inspects the
exact bytes or objects that the SDK hands to its transport. The first run proves the SDK carries
the credential (in an exception message, frame variables, a span attribute or a log field), the
second proves it is masked while the request ID survives.
"""

import io
import json
import logging
import os
import socketserver
import sys
import threading
import time
import unittest
from collections.abc import Callable
from unittest import mock

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry

from .harness import installed

PASSWORD = "Zq7#vU2!kp9Lm"
TOKEN = "".join(("tk", "_", "8f3KdLq92XyZpA7mN4"))
REQUEST = "req-4711"
DSN = f"postgresql://app:{PASSWORD}@db.internal:5432/orders"
NEEDLES = (PASSWORD, TOKEN, json.dumps(PASSWORD)[1:-1])


def registry() -> SecretRegistry:
    secrets = SecretRegistry()
    secrets.register(SecretStr(PASSWORD), SecretStr(TOKEN))
    return secrets


def connect(dsn: str, token: str) -> None:
    headers = {"Authorization": f"Bearer {token}"}  # a frame variable the SDK may capture
    raise ConnectionError(f"auth failed for {dsn} request_id={REQUEST} ({len(headers)} headers)")


def run_job() -> None:
    connect(DSN, TOKEN)


class DestinationCase(unittest.TestCase):
    def assertLeakThenMasked(self, raw: str, safe: str, *, keep: tuple[str, ...] = ()) -> None:  # noqa: N802
        self.assertTrue(
            any(n in raw for n in NEEDLES), "the SDK no longer sends the credential at all"
        )
        lines = [line[:300] for line in safe.splitlines() if any(n in line for n in NEEDLES)]
        self.assertEqual(lines, [], "credential reached the transport")
        for context in (REQUEST, *keep):
            self.assertIn(context, safe, f"context {context!r} was lost")


@unittest.skipUnless(installed("sentry_sdk"), "sentry-sdk is not installed")
class SentryTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        import sentry_sdk
        from sentry_sdk.consts import DEFAULT_OPTIONS
        from sentry_sdk.transport import Transport

        from hushfang.sentry import SentryRedactor

        sent: list[str] = []

        class Capture(Transport):
            def capture_envelope(self, envelope):
                sent.append(envelope.serialize().decode("utf-8", "replace"))

            def flush(self, *args, **kwargs):
                pass

            def kill(self):
                pass

        options: dict = {
            "dsn": "https://public@o1.ingest.example.invalid/1",
            "transport": Capture,
            "traces_sample_rate": 1.0,
            "default_integrations": True,
        }
        for name in ("enable_logs", "send_default_pii"):
            if name in DEFAULT_OPTIONS:
                options[name] = True
        if redacted:
            options = SentryRedactor(registry()).options(**options)
        sentry_sdk.init(**options)
        log = logging.getLogger("hushfang.compat.sentry")
        log.addHandler(logging.NullHandler())
        log.propagate = False
        try:
            starter = getattr(sentry_sdk, "start_transaction", None) or sentry_sdk.start_span
            with starter(name="sync orders") as span:
                setter = getattr(span, "set_attribute", None) or span.set_data
                setter("db.url", f"{DSN}?request_id={REQUEST}")
                if hasattr(sentry_sdk, "logger"):
                    sentry_sdk.logger.info("retrying with {token}", token=TOKEN)
                sentry_sdk.add_breadcrumb(message=f"retrying with token {TOKEN}")
                log.warning("retrying with token %s", TOKEN)  # a breadcrumb with logging
                try:
                    run_job()
                except ConnectionError:
                    sentry_sdk.capture_exception()
            sentry_sdk.flush()
        finally:
            sentry_sdk.get_client().close()
            sentry_sdk.init(dsn=None)
        return "\n".join(sent)

    def test_events_breadcrumbs_logs_and_spans(self):
        raw = self.capture(redacted=False)
        self.assertIn('"vars"', raw)  # include_local_variables is on by default
        self.assertLeakThenMasked(raw, self.capture(redacted=True), keep=("ConnectionError",))


@unittest.skipUnless(installed("opentelemetry.sdk"), "opentelemetry-sdk is not installed")
class OpenTelemetryTests(DestinationCase):
    def setUp(self) -> None:
        import warnings

        warnings.filterwarnings("ignore", category=DeprecationWarning, module="opentelemetry.*")

    def capture(self, redacted: bool, *, processor: bool = True) -> str:
        from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
        from opentelemetry.sdk._logs import export as log_export
        from opentelemetry.sdk._logs.export import SimpleLogRecordProcessor
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor
        from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
        from opentelemetry.trace import Status, StatusCode

        from hushfang.opentelemetry import RedactingLogRecordProcessor, RedactingSpanProcessor

        secrets = registry()
        # Renamed from InMemoryLogExporter in opentelemetry-sdk 1.39.
        memory = getattr(log_export, "InMemoryLogRecordExporter", None)
        spans, logs = InMemorySpanExporter(), (memory or log_export.InMemoryLogExporter)()
        tracer_provider, logger_provider = TracerProvider(), LoggerProvider()
        span_processor = SimpleSpanProcessor(spans)
        log_processor = SimpleLogRecordProcessor(logs)
        if redacted and processor:
            span_processor = RedactingSpanProcessor(secrets, span_processor)
            log_processor = RedactingLogRecordProcessor(secrets, log_processor)
        tracer_provider.add_span_processor(span_processor)
        logger_provider.add_log_record_processor(log_processor)
        handler = LoggingHandler(logger_provider=logger_provider)
        if redacted:
            handler.setFormatter(RedactingFormatter(secrets))  # covers the body only
        log = logging.getLogger("hushfang.compat.otel")
        log.addHandler(handler)
        log.propagate = False
        try:
            tracer = tracer_provider.get_tracer("compat")
            with tracer.start_as_current_span(f"GET /v1/reset/{TOKEN}") as span:
                span.set_attribute(
                    "url.full", f"https://api.invalid/v1?token={TOKEN}&rid={REQUEST}"
                )
                try:
                    run_job()
                except ConnectionError as error:
                    span.record_exception(error)
                    span.set_status(Status(StatusCode.ERROR, str(error)))
                    log.exception("job failed", extra={"dsn": DSN, "request_id": REQUEST})
        finally:
            log.removeHandler(handler)
            tracer_provider.shutdown()
            logger_provider.shutdown()
        records = [span.to_json() for span in spans.get_finished_spans()]
        for record in logs.get_finished_logs():
            # LogData before opentelemetry-sdk 1.39 serializes through its log record.
            records.append((getattr(record, "to_json", None) or record.log_record.to_json)())
        return "\n".join(records)

    def test_spans_events_status_and_log_attributes(self):
        safe = self.capture(redacted=True)
        self.assertLeakThenMasked(
            self.capture(redacted=False), safe, keep=("exception.stacktrace",)
        )
        self.assertIn("/v1/reset/***", safe)

    def test_failed_redaction_clears_body_attributes_and_event_name(self):
        from opentelemetry.sdk._logs import LoggerProvider

        from hushfang.opentelemetry import RedactingLogRecordProcessor

        secrets = registry()
        seen: list = []

        class Keep:
            def on_emit(self, log_record):
                seen.append(getattr(log_record, "log_record", log_record))

            emit = on_emit

            def shutdown(self):
                pass

            def force_flush(self, timeout_millis=30000):
                return True

        provider = LoggerProvider()
        provider.add_log_record_processor(RedactingLogRecordProcessor(secrets, Keep()))
        with mock.patch.object(secrets, "redact_data", side_effect=RuntimeError("boom")):
            logger = provider.get_logger("compat")
            from opentelemetry._logs import LogRecord

            record = LogRecord(body=f"retry {TOKEN}", attributes={"dsn": DSN})
            if hasattr(record, "event_name"):
                record.event_name = f"retry.{TOKEN}"
            logger.emit(record)
        provider.shutdown()
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].body, "[log record omitted: redaction failed]")
        self.assertFalse(seen[0].attributes)
        self.assertFalse(getattr(seen[0], "event_name", None))

    def test_a_formatter_alone_leaves_exception_attributes(self):
        body_only = self.capture(redacted=True, processor=False)
        self.assertIn(PASSWORD, body_only)  # exception.message, exception.stacktrace and extra


@unittest.skipUnless(installed("ecs_logging"), "ecs-logging is not installed")
class EcsLoggingTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        import ecs_logging

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        formatter: logging.Formatter = ecs_logging.StdlibFormatter()
        if redacted:
            formatter = RedactingFormatter.wrap(registry(), formatter)
        handler.setFormatter(formatter)
        log = logging.getLogger("hushfang.compat.ecs")
        log.addHandler(handler)
        log.propagate = False
        try:
            run_job()
        except ConnectionError:
            log.exception("job failed for %s", DSN, extra={"request_id": REQUEST})
        finally:
            log.removeHandler(handler)
        for line in stream.getvalue().splitlines():
            json.loads(line)  # still one valid ECS document per line
        return stream.getvalue()

    def test_stdlib_formatter_message_and_error_stack_trace(self):
        safe = self.capture(redacted=True)
        self.assertLeakThenMasked(self.capture(redacted=False), safe, keep=("stack_trace",))

    @unittest.skipUnless(installed("structlog"), "structlog is not installed")
    def test_structlog_formatter(self):
        import ecs_logging
        import structlog

        from hushfang.structlog import RedactingProcessor

        def render(redacted: bool) -> str:
            processors = [
                structlog.processors.format_exc_info,
                ecs_logging.StructlogFormatter(),
            ]
            if redacted:
                processors.append(RedactingProcessor(registry()))
            out = io.StringIO()
            logger = structlog.wrap_logger(structlog.PrintLogger(out), processors=processors)
            try:
                run_job()
            except ConnectionError:
                logger.error("job failed", dsn=DSN, request_id=REQUEST, exc_info=True)
            return out.getvalue()

        self.assertLeakThenMasked(render(False), render(True))


class _Sink(socketserver.BaseRequestHandler):
    received: list[bytes]

    def handle(self) -> None:
        while chunk := self.request.recv(65536):
            type(self).received.append(chunk)


class _TcpSink:
    """A loopback TCP listener that records everything a Logstash handler sends."""

    def __enter__(self) -> "_TcpSink":
        handler = type("Handler", (_Sink,), {"received": []})
        self.handler = handler
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def text(self, wait_for: Callable[[str], bool], timeout: float = 10) -> str:
        deadline = time.monotonic() + timeout
        while True:
            text = b"".join(self.handler.received).decode("utf-8", "replace")
            if wait_for(text) or time.monotonic() > deadline:
                return text
            time.sleep(0.05)

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


def _emit_failure(handler: logging.Handler, name: str) -> None:
    log = logging.getLogger(name)
    log.addHandler(handler)
    log.propagate = False
    try:
        run_job()
    except ConnectionError:
        log.exception("job failed", extra={"dsn": DSN, "request_id": REQUEST})
    finally:
        log.removeHandler(handler)
        handler.close()


@unittest.skipUnless(installed("logstash"), "python-logstash is not installed")
class PythonLogstashTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        import logstash

        with _TcpSink() as sink:
            handler = logstash.TCPLogstashHandler("127.0.0.1", sink.port, version=1)
            if redacted:
                # The formatter returns bytes, and the handler sends them as they are.
                handler.setFormatter(RedactingFormatter.wrap(registry(), handler.formatter))
            _emit_failure(handler, "hushfang.compat.logstash")
            return sink.text(lambda text: text.endswith("\n"))

    def test_formatting_failure_does_not_dump_credentials_to_stderr(self):
        import logstash

        handler = logstash.TCPLogstashHandler("127.0.0.1", 1, version=1)
        handler.setFormatter(RedactingFormatter.wrap(registry(), handler.formatter))
        record = logging.makeLogRecord({"msg": "%d", "args": (PASSWORD,), "levelno": 40})
        stderr = io.StringIO()
        try:
            with (
                mock.patch("sys.stderr", stderr),
                mock.patch.object(logging, "raiseExceptions", True),
                mock.patch.object(handler, "send") as send,
            ):
                handler.handle(record)
        finally:
            handler.close()
        self.assertNotIn(PASSWORD, stderr.getvalue())
        self.assertNotIn("Logging error", stderr.getvalue())
        send.assert_called_once_with(b"[log record omitted: formatting failed]\n")

    def test_tcp_handler_bytes_stay_json(self):
        safe = self.capture(redacted=True)
        json.loads(safe.splitlines()[0])
        self.assertLeakThenMasked(self.capture(redacted=False), safe, keep=("stack_trace",))


@unittest.skipUnless(installed("logstash_async"), "python-logstash-async is not installed")
class LogstashAsyncTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        from logstash_async.formatter import LogstashFormatter
        from logstash_async.handler import AsynchronousLogstashHandler

        with _TcpSink() as sink:
            handler = AsynchronousLogstashHandler(
                "127.0.0.1", sink.port, database_path=None, event_ttl=30
            )
            formatter: logging.Formatter = LogstashFormatter(extra={"service": "orders"})
            if redacted:
                formatter = RedactingFormatter.wrap(registry(), formatter)
            handler.setFormatter(formatter)
            _emit_failure(handler, "hushfang.compat.logstash_async")
            return sink.text(lambda text: REQUEST in text and text.endswith("\n"))

    def test_asynchronous_handler(self):
        safe = self.capture(redacted=True)
        self.assertLeakThenMasked(self.capture(redacted=False), safe, keep=("orders",))


@unittest.skipUnless(installed("elasticapm"), "elastic-apm is not installed")
class ElasticAPMTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        import elasticapm
        from elasticapm.base import Client
        from elasticapm.transport.base import Transport

        from hushfang.elasticapm import ElasticAPMProcessor, default_processors

        sent: list[str] = []

        class Capture(Transport):
            def queue(self, event_type, data, flush=False):
                processed = self._process_event(event_type, data)
                if processed is not None:
                    sent.append(json.dumps(processed, default=str))

            def send(self, data, forced_flush=False, custom_headers=None):
                pass

        module = sys.modules[__name__]
        setattr(module, "apm_redactor", ElasticAPMProcessor(registry()))  # noqa: B010
        processors = default_processors()
        if redacted:
            processors.append(f"{__name__}.apm_redactor")
        setattr(module, "ApmCapture", Capture)  # noqa: B010
        client = Client(
            service_name="orders",
            server_url="http://127.0.0.1:1",
            transport_class=f"{__name__}.ApmCapture",
            processors=processors,
            collect_local_variables="all",
            capture_body="all",
            central_config=False,
            cloud_provider="none",
            metrics_interval="0ms",
        )
        try:
            client.begin_transaction("request")
            with elasticapm.capture_span(f"SELECT * FROM t WHERE token = '{TOKEN}'", "db"):
                pass
            try:
                run_job()
            except ConnectionError:
                client.capture_exception()
            client.capture_message(f"retry with {TOKEN} request_id={REQUEST}")
            client.end_transaction("POST /sync", "failure")
        finally:
            client.close()
        return "\n".join(sent)

    def test_errors_frames_spans_and_messages(self):
        safe = self.capture(redacted=True)
        self.assertLeakThenMasked(self.capture(redacted=False), safe, keep=("POST /sync",))


@unittest.skipUnless(installed("logfire"), "logfire is not installed")
class LogfireTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        import logfire
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor
        from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

        from hushfang.logfire import scrubbing_options

        exporter = InMemorySpanExporter()
        options: dict = {
            "send_to_logfire": False,
            "console": False,
            "additional_span_processors": [SimpleSpanProcessor(exporter)],
        }
        if redacted:
            options["scrubbing"] = scrubbing_options(registry())
        logfire.configure(**options)
        handler = logfire.LogfireLoggingHandler()
        log = logging.getLogger("hushfang.compat.logfire")
        log.addHandler(handler)
        log.propagate = False
        try:
            with logfire.span("sync {target}", target=DSN, request_id=REQUEST):
                logfire.info(f"retrying with {TOKEN}")
                log.warning("retrying with token %s", TOKEN)
                try:
                    run_job()
                except ConnectionError:
                    logfire.exception("job failed")
            logfire.force_flush()
        finally:
            log.removeHandler(handler)
        return "\n".join(span.to_json() for span in exporter.get_finished_spans())

    def test_span_attributes_logs_and_exceptions(self):
        safe = self.capture(redacted=True)
        self.assertLeakThenMasked(self.capture(redacted=False), safe, keep=("db.internal",))


@unittest.skipUnless(installed("rollbar"), "pyrollbar is not installed")
class RollbarTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        import rollbar

        from hushfang.rollbar import RollbarPayloadHandler

        sent: list[str] = []
        handler = RollbarPayloadHandler(registry())
        rollbar.init(
            "".join(("0" * 16, "access")),
            environment="test",
            handler="blocking",
            allow_logging_basic_config=False,
            suppress_reinit_warning=True,
        )
        if redacted:
            rollbar.events.add_payload_handler(handler)
        try:
            with mock.patch.object(rollbar, "_send_payload", lambda body, token: sent.append(body)):
                try:
                    run_job()
                except ConnectionError:
                    rollbar.report_exc_info(sys.exc_info(), extra_data={"dsn": DSN})
                rollbar.report_message(f"retry with {TOKEN} request_id={REQUEST}", "warning")
        finally:
            rollbar.events.remove_payload_handler(handler)
        return "\n".join(sent)

    def test_exception_locals_and_messages(self):
        raw = self.capture(redacted=False)
        self.assertIn('"locals"', raw)
        self.assertLeakThenMasked(raw, self.capture(redacted=True))


@unittest.skipUnless(installed("bugsnag"), "bugsnag is not installed")
class BugsnagTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        import bugsnag
        from bugsnag.delivery import Delivery

        from hushfang.bugsnag import RedactingDelivery

        sent: list[str] = []

        class Capture(Delivery):
            def deliver(self, config, payload, options=None):
                sent.append(payload)

        delivery: Delivery = Capture()
        if redacted:
            delivery = RedactingDelivery(registry(), delivery)
        client = bugsnag.Client(
            api_key="".join(("0" * 31, "1")),
            delivery=delivery,
            asynchronous=False,
            auto_capture_sessions=False,
            install_sys_hook=False,
        )
        client.leave_breadcrumb(f"retrying with {TOKEN}")
        try:
            run_job()
        except ConnectionError as error:
            client.notify(error, metadata={"job": {"dsn": DSN, "request_id": REQUEST}})
        return "\n".join(sent)

    def test_message_metadata_and_breadcrumbs(self):
        safe = self.capture(redacted=True)
        self.assertIn('"apiKey":"' + "0" * 31 + '1"', safe)
        self.assertLeakThenMasked(self.capture(redacted=False), safe)


@unittest.skipUnless(installed("honeybadger"), "honeybadger is not installed")
class HoneybadgerTests(DestinationCase):
    def capture(self, redacted: bool) -> str:
        from honeybadger.core import Honeybadger
        from honeybadger.utils import StringReprJSONEncoder

        from hushfang.honeybadger import HoneybadgerRedactor

        sent: list[str] = []

        def send_notice(config, notice):
            sent.append(json.dumps(notice.payload, cls=StringReprJSONEncoder))

        options = {
            "api_key": "abc123",
            "environment": "production",
            "force_report_data": True,
            "report_local_variables": True,
        }
        if redacted:
            options = HoneybadgerRedactor(registry()).options(**options)
        client = Honeybadger()
        client.configure(**options)
        with mock.patch("honeybadger.connection.send_notice", send_notice):
            try:
                run_job()
            except ConnectionError as error:
                client.notify(error, context={"dsn": DSN, "request_id": REQUEST})
        return "\n".join(sent)

    def test_notice_message_context_and_local_variables(self):
        raw = self.capture(redacted=False)
        self.assertIn('"local_variables"', raw)
        self.assertLeakThenMasked(raw, self.capture(redacted=True))


@unittest.skipUnless(installed("ddtrace"), "ddtrace is not installed")
class DatadogTests(DestinationCase):
    def capture(self, redacted: bool, *, record_exception: bool = False) -> str:
        os.environ.setdefault("DD_TRACE_AGENT_URL", "http://127.0.0.1:1")
        os.environ.setdefault("DD_INSTRUMENTATION_TELEMETRY_ENABLED", "false")
        from ddtrace.trace import TraceFilter, tracer

        from hushfang.datadog import RedactingTraceFilter

        seen: list[str] = []

        class Peek(TraceFilter):
            def process_trace(self, trace):
                seen.extend(repr((s.name, s.resource, s.get_tags())) for s in trace)
                return None  # nothing reaches the agent writer

        processors: list = [Peek()]
        if redacted:
            processors.insert(0, RedactingTraceFilter(registry()))
        tracer.configure(trace_processors=processors)
        try:
            with tracer.trace("sync", resource=f"GET /v1/reset/{TOKEN}") as span:
                span.set_tag("http.url", f"https://api.invalid/v1?token={TOKEN}&rid={REQUEST}")
                if record_exception:
                    span.record_exception(ConnectionError(PASSWORD))
                run_job()
        except ConnectionError:
            pass
        finally:
            tracer.flush()
            tracer.configure(trace_processors=[])
        return "\n".join(seen)

    def test_resource_tags_and_error_stack(self):
        safe = self.capture(redacted=True)
        self.assertLeakThenMasked(self.capture(redacted=False), safe, keep=("error.stack",))
        self.assertIn("/v1/reset/***", safe)

    def test_trace_with_an_event_holding_a_secret_is_dropped(self):
        with self.assertLogs("hushfang.datadog", "WARNING"):
            self.assertEqual(self.capture(redacted=True, record_exception=True), "")


if __name__ == "__main__":
    unittest.main()
