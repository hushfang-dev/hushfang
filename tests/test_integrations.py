import io
import json
import logging
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry
from hushfang.loguru import RedactingSink
from hushfang.structlog import MaskFields, RedactingProcessor

try:
    import structlog
except ImportError:  # pragma: no cover - optional integration
    structlog = None

try:
    from loguru import logger as loguru_logger
except ImportError:  # pragma: no cover - optional integration
    loguru_logger = None

try:
    from pythonjsonlogger.json import JsonFormatter
except ImportError:  # pragma: no cover - optional integration
    JsonFormatter = None

CANARY = "cedar/47+mint"


def registry() -> SecretRegistry:
    secrets = SecretRegistry()
    secrets.register(SecretStr(CANARY))
    return secrets


def fail(message: str) -> None:
    raise RuntimeError(f"upstream rejected {message}")


class StructlogProcessorTests(unittest.TestCase):
    def test_processor_redacts_text_and_bytes(self):
        processor = RedactingProcessor(registry())
        self.assertEqual(processor(None, "info", f"auth={CANARY} id=r-17"), "auth=*** id=r-17")
        self.assertEqual(processor(None, "info", f"auth={CANARY}".encode()), b"auth=***")
        with self.assertRaisesRegex(TypeError, "after the renderer|follow the renderer"):
            processor(None, "info", {"event": CANARY})
        with self.assertRaises(TypeError):
            RedactingProcessor(object())  # ty: ignore[invalid-argument-type]  # Runtime rejection

    def test_mask_fields_copies_nested_values(self):
        payload = {"user": "r-17", "password": "unregistered-84"}
        event = {"event": "retry", "payload": payload, "password": "top-level-91", "n": 2}
        masked = MaskFields({"Password"})(None, "info", event)
        self.assertEqual(masked["payload"], {"user": "r-17", "password": "***"})
        self.assertEqual(masked["password"], "***")
        self.assertEqual(masked["n"], 2)
        self.assertEqual(payload["password"], "unregistered-84")
        with self.assertRaises(TypeError):
            MaskFields("password")

    @unittest.skipIf(structlog is None, "structlog is not installed")
    def test_json_pipeline_keeps_public_fields_and_masks_traceback(self):
        assert structlog is not None
        stream = io.StringIO()
        log = structlog.wrap_logger(
            structlog.PrintLogger(stream),
            processors=[
                MaskFields({"password"}),
                structlog.processors.format_exc_info,
                structlog.processors.JSONRenderer(),
                RedactingProcessor(registry()),
            ],
        )
        try:
            fail(CANARY)
        except RuntimeError:
            log.exception("retry", request_id="r-17", attempt=2, password="other-77", url=CANARY)
        event = json.loads(stream.getvalue())
        self.assertEqual(event["request_id"], "r-17")
        self.assertEqual(event["attempt"], 2)
        self.assertEqual(event["password"], "***")
        self.assertEqual(event["url"], "***")
        self.assertIn("RuntimeError: upstream rejected ***", event["exception"])
        self.assertNotIn(CANARY, stream.getvalue())
        self.assertNotIn("other-77", stream.getvalue())

    @unittest.skipIf(structlog is None, "structlog is not installed")
    def test_console_renderer_and_stdlib_bridge(self):
        assert structlog is not None
        secrets = registry()
        console = structlog.dev.ConsoleRenderer(colors=False)
        processor = RedactingProcessor(secrets)
        line = processor(None, "info", console(None, "info", {"event": f"auth {CANARY}"}))
        self.assertIn("auth ***", line)

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(
            structlog.stdlib.ProcessorFormatter(
                processors=[
                    structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                    structlog.processors.JSONRenderer(),
                    processor,
                ],
            )
        )
        stdlib_logger = logging.getLogger("hushfang.tests.structlog-bridge")
        stdlib_logger.propagate = False
        stdlib_logger.addHandler(handler)
        try:
            stdlib_logger.warning("request=%s rejected %s", "r-17", CANARY)
        finally:
            stdlib_logger.removeHandler(handler)
        self.assertEqual(json.loads(stream.getvalue())["event"], "request=r-17 rejected ***")


@unittest.skipIf(loguru_logger is None, "loguru is not installed")
class LoguruSinkTests(unittest.TestCase):
    def setUp(self):
        assert loguru_logger is not None
        self.logger = loguru_logger
        # loguru starts with an unredacted stderr handler. Applications must remove it as well.
        self.logger.remove()
        self.stream = io.StringIO()
        self.sink = RedactingSink(registry(), self.stream)

    def add(self, **options):
        handler_id = self.logger.add(self.sink, **options)
        self.addCleanup(self.logger.remove, handler_id)

    def test_text_message_and_diagnose_traceback(self):
        self.add(format="{message} {extra[request_id]}", diagnose=True, backtrace=False)
        secret = CANARY  # noqa: F841 - diagnose prints local values in the traceback
        try:
            fail(CANARY)
        except RuntimeError:
            self.logger.bind(request_id="r-17").exception("retry with {}", CANARY)
        output = self.stream.getvalue()
        self.assertIn("retry with *** r-17", output)
        self.assertIn("RuntimeError: upstream rejected ***", output)
        self.assertNotIn(CANARY, output)

    def test_delivery_failure_does_not_dump_the_original_record(self):
        for operation in ("write", "flush"):
            with self.subTest(operation=operation):
                destination = Mock(spec=["write", "flush"])
                getattr(destination, operation).side_effect = OSError(CANARY)
                errors = io.StringIO()
                handler = self.logger.add(
                    RedactingSink(registry(), destination), format="{message}"
                )
                try:
                    with redirect_stderr(errors):
                        self.logger.info("request=r-17 {}", CANARY)
                finally:
                    self.logger.remove(handler)
                destination.write.assert_called_once_with("request=r-17 ***\n")
                self.assertEqual(errors.getvalue(), "Hushfang: log sink delivery failed\n")

    def test_serialized_record(self):
        self.add(serialize=True)
        self.logger.bind(request_id="r-17").warning("rejected {}", CANARY)
        event = json.loads(self.stream.getvalue())
        self.assertEqual(event["text"].strip().rpartition(" - ")[2], "rejected ***")
        self.assertEqual(event["record"]["extra"], {"request_id": "r-17"})
        self.assertNotIn(CANARY, self.stream.getvalue())

    def test_callable_sink_and_rejection(self):
        lines = []
        sink = RedactingSink(registry(), lines.append)
        sink.write(f"token {CANARY}\n")
        sink.flush()
        self.assertEqual(lines, ["token ***\n"])
        with self.assertRaises(TypeError):
            RedactingSink(registry(), object())  # ty: ignore[invalid-argument-type]  # Runtime rejection


class WrappedFormatterTests(unittest.TestCase):
    @unittest.skipIf(JsonFormatter is None, "python-json-logger is not installed")
    def test_json_formatter(self):
        assert JsonFormatter is not None
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(
            RedactingFormatter.wrap(registry(), JsonFormatter(), mask_extra={"password"})
        )
        logger = logging.getLogger("hushfang.tests.json")
        logger.propagate = False
        logger.addHandler(handler)
        try:
            try:
                fail(CANARY)
            except RuntimeError:
                logger.exception(
                    "rejected %s",
                    CANARY,
                    extra={"request_id": "r-17", "password": "unregistered-84"},
                )
        finally:
            logger.removeHandler(handler)
        event = json.loads(stream.getvalue())
        self.assertEqual(event["message"], "rejected ***")
        self.assertEqual(event["request_id"], "r-17")
        self.assertEqual(event["password"], "***")
        self.assertIn("upstream rejected ***", event["exc_info"])
        self.assertNotIn(CANARY, stream.getvalue())

    def test_wrapped_formatter_does_not_cache_on_the_shared_record(self):
        inner = logging.Formatter("%(message)s")
        formatter = RedactingFormatter.wrap(registry(), inner)
        try:
            fail(CANARY)
        except RuntimeError as exc:
            record = logging.LogRecord(
                "x", logging.ERROR, __file__, 1, "boom", (), (type(exc), exc, None)
            )
        self.assertNotIn(CANARY, formatter.format(record))
        self.assertIsNone(record.exc_text)
        with self.assertRaises(TypeError):
            RedactingFormatter.wrap(registry(), object())  # ty: ignore[invalid-argument-type]  # Runtime rejection


if __name__ == "__main__":
    unittest.main()
