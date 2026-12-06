"""Destination hooks that need no third-party package: the payload shapes are built by hand.

tests/compat/test_destinations.py runs the same hooks inside the real SDKs.
"""

import json
import logging
import unittest
from collections import deque
from unittest.mock import Mock, patch

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry
from hushfang.bugsnag import RedactingDelivery
from hushfang.elasticapm import ElasticAPMProcessor
from hushfang.honeybadger import HoneybadgerRedactor
from hushfang.rollbar import RollbarPayloadHandler
from hushfang.sentry import SentryRedactor

PASSWORD = "cedar/47+mint#Q"
TOKEN = "".join(("tk", "_", "9VfQ2mLx7Rb4Wn8Kc"))
NEEDLES = (PASSWORD, TOKEN, json.dumps(PASSWORD)[1:-1])
# Vendor keys that settings may register too. Built at runtime so secret scanners stay quiet.
VENDOR_KEY = "".join(("0123456789", "abcdef") * 2)


def registry() -> SecretRegistry:
    secrets = SecretRegistry()
    secrets.register(SecretStr(PASSWORD), SecretStr(TOKEN))
    return secrets


def broken_registry() -> SecretRegistry:
    secrets = registry()
    secrets.redact_data = Mock(side_effect=RuntimeError("boom"))
    return secrets


def event() -> dict:
    return {
        "event_id": "4711",
        "exception": {
            "values": [
                {
                    "type": "ConnectionError",
                    "value": f"auth failed for postgresql://app:{PASSWORD}@db request_id=req-4711",
                    "stacktrace": {"frames": [{"vars": {"token": repr(TOKEN), "retries": 3}}]},
                }
            ]
        },
        "breadcrumbs": {"values": [{"message": f"retrying with {TOKEN}", "level": "warning"}]},
        "tags": ("public", TOKEN),
        "extra": {TOKEN: True, "size": 1.5, "flag": None},
    }


class LeakCheck(unittest.TestCase):
    def assertClean(self, value: object) -> None:  # noqa: N802 - unittest naming
        text = json.dumps(value, default=repr)
        for needle in NEEDLES:
            self.assertNotIn(needle, text)
        self.assertIn("req-4711", text)


class RedactDataTests(LeakCheck):
    def test_copies_nested_containers_and_masks_keys(self):
        original = event()
        snapshot = json.dumps(original, default=repr)
        redacted = registry().redact_data(original)
        self.assertClean(redacted)
        self.assertEqual(json.dumps(original, default=repr), snapshot)
        self.assertIsInstance(redacted["tags"], tuple)
        self.assertEqual(redacted["extra"], {"***": True, "size": 1.5, "flag": None})
        self.assertEqual(
            redacted["exception"]["values"][0]["stacktrace"]["frames"][0]["vars"]["retries"], 3
        )

    def test_bytes_sets_deques_and_cycles(self):
        loop: list[object] = [TOKEN.encode(), bytearray(PASSWORD.encode()), {TOKEN}, deque([TOKEN])]
        loop.append(loop)
        redacted = registry().redact_data(loop)
        self.assertEqual(redacted[0], b"***")
        self.assertEqual(redacted[1], bytearray(b"***"))
        self.assertEqual(redacted[2], {"***"})
        self.assertEqual(redacted[3], deque(["***"]))
        self.assertIs(redacted[4], redacted)

    def test_objects_are_kept_or_rendered_with_default(self):
        class Client:
            def __repr__(self) -> str:
                return f"Client(token={TOKEN!r}, request_id='req-4711')"

        client = Client()
        self.assertIs(registry().redact_data({"c": client})["c"], client)
        rendered = registry().redact_data({"c": client}, default=repr)["c"]
        self.assertEqual(rendered, "Client(token='***', request_id='req-4711')")


class SentryTests(LeakCheck):
    def test_every_hook_masks_the_payload(self):
        redactor = SentryRedactor(registry())
        for hook in (
            redactor.before_send,
            redactor.before_send_transaction,
            redactor.before_send_check_in,
            redactor.before_send_log,
            redactor.before_send_metric,
            redactor.before_send_span,
        ):
            self.assertClean(hook(event(), {}))

    def test_failure_drops_events_and_blanks_spans(self):
        redactor = SentryRedactor(broken_registry())
        self.assertIsNone(redactor.before_send(event(), {}))
        self.assertIsNone(redactor.before_send_log(event(), {}))
        self.assertEqual(
            redactor.before_send_span({"name": TOKEN, "attributes": {"a": TOKEN}}, {}),
            {"name": "[span omitted: redaction failed]", "attributes": {}},
        )

    def test_options_chain_user_hooks_first(self):
        defaults = {name: None for name in ("before_send", "before_send_log", "before_send_span")}
        with patch.dict("sys.modules", {"sentry_sdk.consts": Mock(DEFAULT_OPTIONS=defaults)}):
            seen = []

            def mine(payload, hint):
                seen.append(payload)
                payload["extra"]["added"] = f"rotated {TOKEN}"
                return payload

            options = SentryRedactor(registry()).options(
                dsn="https://k@o.invalid/1", before_send=mine
            )
            self.assertEqual(options["dsn"], "https://k@o.invalid/1")
            self.assertEqual(set(options) - {"dsn"}, set(defaults))
            result = options["before_send"](event(), {})
            self.assertEqual(len(seen), 1)
            self.assertClean(result)
            self.assertEqual(result["extra"]["added"], "rotated ***")

            dropped = SentryRedactor(registry()).options(before_send=lambda e, h: None)
            self.assertIsNone(dropped["before_send"](event(), {}))

            with self.assertRaises(TypeError):
                SentryRedactor(registry()).options(before_send_transaction=mine)

    def test_span_hook_redacts_the_original_when_the_user_hook_fails(self):
        defaults = {"before_send": None, "before_send_span": None}
        with patch.dict("sys.modules", {"sentry_sdk.consts": Mock(DEFAULT_OPTIONS=defaults)}):

            def broken(span, hint):
                raise ValueError("user hook")

            for hook in (broken, lambda span, hint: None):
                options = SentryRedactor(registry()).options(before_send_span=hook)
                span = {"name": f"GET /reset/{TOKEN}", "attributes": {"request_id": "req-4711"}}
                self.assertClean(options["before_send_span"](span, {}))

    def test_rejects_other_objects(self):
        with self.assertRaises(TypeError):
            SentryRedactor(Mock())


class ElasticAPMTests(LeakCheck):
    def test_processor_masks_and_drops_on_failure(self):
        self.assertClean(ElasticAPMProcessor(registry())(None, event()))
        self.assertIsNone(ElasticAPMProcessor(broken_registry())(None, event()))


class RollbarTests(LeakCheck):
    def test_keeps_the_access_token_even_if_registered(self):
        secrets = registry()
        secrets.register(SecretStr(VENDOR_KEY))
        payload = {"access_token": VENDOR_KEY, "data": event()}
        result = RollbarPayloadHandler(secrets)(payload)
        self.assertEqual(result["access_token"], VENDOR_KEY)
        self.assertClean(result["data"])
        self.assertFalse(RollbarPayloadHandler(broken_registry())(payload))


class HoneybadgerTests(LeakCheck):
    def test_notice_payload_and_events(self):
        notice = Mock(spec=["payload"])
        notice.payload = event()
        redactor = HoneybadgerRedactor(registry())
        self.assertIs(redactor.before_notify(notice), notice)
        self.assertClean(vars(notice)["payload"])
        self.assertClean(redactor.before_event({"event_type": "retry", "detail": event()}))
        self.assertIsNone(HoneybadgerRedactor(broken_registry()).before_notify(notice))
        self.assertIs(HoneybadgerRedactor(broken_registry()).before_event({}), False)

    def test_event_hook_edited_in_place_is_still_redacted(self):
        def add_request_id(event):
            event["request_id"] = "req-4711"  # edits in place and returns None

        options = HoneybadgerRedactor(registry()).options(before_event=add_request_id)
        sent = options["before_event"]({"detail": f"retrying with {TOKEN}"})
        self.assertEqual(sent, {"detail": "retrying with ***", "request_id": "req-4711"})

    def test_failing_user_hooks_drop_instead_of_sending_the_input(self):
        def broken(item):
            raise ValueError("user hook")

        options = HoneybadgerRedactor(registry()).options(before_notify=broken, before_event=broken)
        self.assertIsNone(options["before_notify"](Mock()))
        self.assertIs(options["before_event"]({"detail": TOKEN}), False)
        dropped = HoneybadgerRedactor(registry()).options(before_notify=lambda notice: None)
        self.assertIsNone(dropped["before_notify"](Mock()))

    def test_options_chain(self):
        options = HoneybadgerRedactor(registry()).options(
            api_key="k", before_event=lambda e: {**e, "note": TOKEN}
        )
        self.assertEqual(options["api_key"], "k")
        self.assertEqual(options["before_event"]({"request_id": "req-4711"})["note"], "***")
        skipped = HoneybadgerRedactor(registry()).options(before_event=lambda e: False)
        self.assertIs(skipped["before_event"]({}), False)


class BugsnagTests(LeakCheck):
    def test_delivery_masks_body_but_not_api_key(self):
        secrets = registry()
        secrets.register(SecretStr(VENDOR_KEY))
        inner = Mock()
        delivery = RedactingDelivery(secrets, inner)
        body = json.dumps({"apiKey": VENDOR_KEY, "events": [event()]})
        delivery.deliver(Mock(), body, {"asynchronous": False})
        sent = json.loads(inner.deliver.call_args.args[1])
        self.assertEqual(sent["apiKey"], VENDOR_KEY)
        self.assertClean(sent["events"])
        delivery.deliver_sessions("config", "sessions", None)
        inner.deliver_sessions.assert_called_once_with("config", "sessions", None)

    def test_failure_skips_delivery_and_releases_the_request(self):
        inner, config, done = Mock(), Mock(), Mock()
        RedactingDelivery(broken_registry(), inner).deliver(
            config, json.dumps({"events": []}), {"post_delivery_callback": done}
        )
        inner.deliver.assert_not_called()
        done.assert_called_once_with()
        config.logger.warning.assert_called_once()


class BinaryFormatterTests(unittest.TestCase):
    def test_bytes_output_is_redacted_and_stays_bytes(self):
        class BytesJson(logging.Formatter):
            def format(self, record):
                return json.dumps({"message": record.getMessage()}).encode()

        record = logging.makeLogRecord(
            {"msg": "retry %s request_id=req-4711", "args": (PASSWORD,), "levelno": 40}
        )
        line = RedactingFormatter.wrap(registry(), BytesJson()).format(record)
        self.assertIsInstance(line, bytes)
        self.assertEqual(json.loads(line), {"message": "retry *** request_id=req-4711"})

    def test_failure_before_the_first_bytes_output_with_binary_option(self):
        class Broken(logging.Formatter):
            def format(self, record):
                raise TypeError("%d format: a real number is required")

        line = RedactingFormatter.wrap(registry(), Broken(), binary=True).format(
            logging.makeLogRecord({})
        )
        self.assertEqual(line, b"[log record omitted: formatting failed]")
        line = RedactingFormatter.wrap(registry(), Broken()).format(logging.makeLogRecord({}))
        self.assertEqual(line, "[log record omitted: formatting failed]")

    def test_failure_keeps_the_output_type(self):
        class BytesJson(logging.Formatter):
            def format(self, record):
                return b"{}"

        secrets = registry()
        secrets.redact = Mock(side_effect=RuntimeError("boom"))
        line = RedactingFormatter.wrap(secrets, BytesJson()).format(logging.makeLogRecord({}))
        self.assertEqual(line, b"[log record omitted: formatting failed]")


if __name__ == "__main__":
    unittest.main()
