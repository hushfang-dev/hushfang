import asyncio
import copy
import inspect
import json
import logging
import os
import pickle
import signal
import threading
import traceback
import unittest
from collections import Counter, OrderedDict, defaultdict, deque, namedtuple

from pydantic import ConfigDict, Field, SecretStr, field_validator

from hushfang import (
    RedactedError,
    RedactedValidationError,
    RedactingFormatter,
    SecretBinary,
    SecretKey,
    SecretMnemonic,
    SecretModel,
    SecretRegistry,
    SecretText,
    SecretURL,
    reveal_structure,
    revealing,
    sanitize_exception,
    validate_model,
)


class CredentialTests(unittest.TestCase):
    def test_wrappers_hide_state_and_reject_implicit_exports(self):
        for value, raw in (
            (SecretText("canary-text"), "canary-text"),
            (SecretKey(b"canary-key"), b"canary-key"),
            (SecretBinary(b"canary-binary"), b"canary-binary"),
            (SecretMnemonic("canary phrase here"), "canary phrase here"),
        ):
            with self.subTest(cls=type(value)):
                self.assertEqual(value.get_secret_value(), raw)
                self.assertEqual(format(value, ">40"), "**********")
                self.assertNotIn("canary", repr([value]))
                self.assertEqual(value, raw)
                self.assertEqual(hash(value), hash(raw))
                self.assertIs(copy.deepcopy(value), value)
                self.assertIs(copy.copy(value), value)
                self.assertIsNone(value.__getstate__())
                self.assertIsNone(object.__getstate__(value))
                with self.assertRaises(AttributeError):
                    object.__getattribute__(value, "_Guarded__payload")
                with self.assertRaises(TypeError):
                    pickle.dumps(value)
                with self.assertRaises(TypeError):
                    vars(value)
                with self.assertRaises(AttributeError):
                    _ = value._secret_value
                with self.assertRaises(AttributeError):
                    value.field = raw
                with self.assertRaises(TypeError):
                    len(value)
        with self.assertRaises(TypeError):
            SecretText("first").__init__("second")
        with self.assertRaisesRegex(ValueError, "valid Unicode"):
            SecretText("canary" + chr(0xD800))

    def test_future_object_serializer_requires_opt_in(self):
        from hushfang.types import _guard_object_protocol

        class ExampleBase:
            def __serialize__(self):
                return "hidden state"

        class Example(ExampleBase):
            pass

        _guard_object_protocol(Example, ExampleBase)
        with self.assertRaises(TypeError):
            Example().__serialize__()

    def test_registered_aliases_are_private_and_survive_rewrapping(self):
        alias = "independent-client-rendering"
        original = SecretKey("synthetic-key", aliases=(alias,))
        self.assertNotIn(alias, repr(inspect.getmembers(original)))
        reg = SecretRegistry()
        reg.register(SecretKey(original))
        self.assertEqual(reg.redact("client=" + alias), "client=***")
        with self.assertRaises(TypeError):
            SecretText("synthetic", aliases="one-alias")
        with self.assertRaises(ValueError):
            with revealing("unsafe" + chr(0xD800)):
                self.fail("Invalid raw value reached the client")

    def test_explicit_disclosure_retains_ordered_mapping_and_counts(self):
        original = OrderedDict(weights=Counter({SecretText("example"): 4}))
        plain = reveal_structure(original)
        self.assertIs(type(plain), OrderedDict)
        self.assertIs(type(plain["weights"]), Counter)
        self.assertEqual(plain["weights"], {"example": 4})
        self.assertIs(type(next(iter(plain["weights"]))), str)

    def test_escaped_phrase_in_json_preserves_parseable_output(self):
        phrase = SecretMnemonic("alpha caf" + chr(233) + " beta delta gamma")
        reg = SecretRegistry()
        reg.register(phrase)
        text = json.dumps({"detail": "caf" + chr(233) + " beta delta"})
        self.assertEqual(json.loads(reg.redact(text)), {"detail": "***"})

    def test_safe_url_origin_and_model_schema(self):
        self.assertEqual(
            str(SecretURL("https://id:private@[::1]:8443/path?token=q")), "https://[::1]:8443"
        )
        self.assertEqual(str(SecretURL("https://id:bad#part@example.test")), "**********")

        class Client(SecretModel):
            key: SecretKey
            phrase: SecretMnemonic
            url: SecretURL

        model = Client.model_validate(
            dict(key="canary", phrase="canary phrase here", url="https://id:canary@example.org/")
        )
        self.assertNotIn("canary", model.model_dump_json())
        self.assertTrue(
            all(field["writeOnly"] for field in Client.model_json_schema()["properties"].values())
        )

    def test_successful_validation_registers_defaults_extras_and_nested_models(self):
        class Inner(SecretModel):
            private: SecretText = Field(default_factory=lambda: SecretText("auto-canary"))

        class Outer(SecretModel):
            model_config = ConfigDict(extra="allow")
            child: Inner = Field(default_factory=Inner)
            optional: SecretBinary | None = None

        reg = SecretRegistry()
        result = validate_model(Outer, dict(other=SecretStr("extra-canary")), reg)
        self.assertIsInstance(result.child.private, SecretText)
        self.assertEqual(reg.redact("auto-canary/extra-canary"), "***/***")
        self.assertIs(validate_model(Outer, result, reg), result)

    def test_sensitive_schema_defaults_and_examples(self):
        class Config(SecretModel):
            secret: SecretText = Field(  # ty: ignore[invalid-assignment]  # Validate the raw schema default.
                default="fixture-default", json_schema_extra={"examples": ["fixture-example"]}
            )
            public: str = "public-default"

        schema = str(Config.model_json_schema())
        self.assertNotIn("fixture-default", schema)
        self.assertNotIn("fixture-example", schema)
        self.assertIn("public-default", schema)
        self.assertIsInstance(Config().secret, SecretText)

    def test_validation_errors_never_forward_input_or_user_paths(self):
        class Credentials(SecretModel):
            port: int
            table: dict[str, int]
            password: SecretText

            @field_validator("port")
            @classmethod
            def reject_port(cls, value):
                raise ValueError("canary from validator")

        reg = SecretRegistry()
        with self.assertRaises(RedactedValidationError) as caught:
            validate_model(
                Credentials,
                dict(port=1, table={"canary-path": "canary-value"}, password="fresh-canary"),
                reg,
            )
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn("canary", repr(caught.exception.problems))
        self.assertIn("port", str(caught.exception))
        self.assertEqual(reg.redact("fresh-canary"), "fresh-canary")

    def test_graph_copy_at_the_explicit_export_boundary(self):
        Point = namedtuple("Point", "value")
        shared = defaultdict(deque, {"value": deque([Point(SecretText("example"))])})
        source = [shared, shared]
        source.append((source,))
        output = reveal_structure(source)
        self.assertIs(output[0], output[1])
        self.assertIs(output[2][0], output)
        self.assertIs(output[0].default_factory, deque)
        self.assertEqual(output[0]["value"][0].value, "example")
        self.assertIsInstance(source[0]["value"][0].value, SecretText)
        deep = SecretText("leaf")
        for _ in range(1500):
            deep = [deep]
        clean = reveal_structure(deep)
        for _ in range(1500):
            clean = clean[0]
        self.assertEqual(clean, "leaf")

    def test_reveal_handles_normal_return_groups_notes_and_control_flow(self):
        token = SecretText("canary-boundary")
        reg = SecretRegistry()
        with revealing(token, registry=reg) as (raw,):
            self.assertEqual(raw, token.get_secret_value())
        with self.assertRaises(ExceptionGroup) as caught:
            with revealing(token) as (raw,):
                exc = RuntimeError("request " + raw)
                exc.add_note("header=" + raw)
                exc.__dict__["details"] = {raw: [raw.encode()]}
                raise ExceptionGroup("retry", [exc])
        child = caught.exception.exceptions[0]
        self.assertEqual(vars(child)["details"], {"***": [b"***"]})
        self.assertNotIn("canary", "".join(traceback.format_exception(caught.exception)))
        for exc in (
            asyncio.CancelledError("canary-boundary"),
            KeyboardInterrupt("canary-boundary"),
            SystemExit(7),
        ):
            with self.assertRaises(type(exc)) as stop:
                with revealing(token):
                    raise exc
            self.assertNotIn("canary", str(stop.exception))
            if isinstance(exc, SystemExit):
                self.assertEqual(exc.code, 7)

    def test_custom_errors_and_hidden_os_fields_fail_closed(self):
        reg = SecretRegistry()
        raw = "canary-hidden"
        reg.register(SecretText(raw))

        class Fixed(Exception):
            def __str__(self):
                return raw

        class Slotted(Exception):
            __slots__ = ("payload",)

        err = Slotted()
        err.payload = {"header": raw}
        self.assertIs(sanitize_exception(err, reg), err)
        self.assertEqual(err.payload, {"header": "***"})
        for source in (
            Fixed(),
            OSError(2, "no file", raw),
            UnicodeDecodeError("utf-8", b"\xff" + raw.encode(), 0, 1, "invalid byte"),
            AttributeError("missing attribute", obj={"hidden": raw}),
        ):
            with self.assertRaises(RedactedError) as caught:
                with revealing(SecretText(raw)):
                    raise source
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)
            self.assertNotIn(raw, str(caught.exception))

    def test_named_fields_do_not_mutate_original_records(self):
        payload = {"password": "unregistered", "keep": []}
        payload["keep"].append(payload)
        record = logging.makeLogRecord({"msg": "body=%s", "args": (payload,)})
        result = RedactingFormatter(SecretRegistry(), mask_extra=["password"]).format(record)
        self.assertIn("'password': '***'", result)
        self.assertNotIn("omitted", result)
        self.assertEqual(payload["password"], "unregistered")

    def test_binary_channel_preserves_invalid_utf8_neighbors(self):
        reg = SecretRegistry()
        reg.register(SecretBinary(b"\xf1\x00\x17"), SecretText("caf\u00e9"))
        self.assertEqual(reg.redact_bytes(b"\xff|\xf1\x00\x17|caf\xe9|\x80"), b"\xff|***|***|\x80")

    @unittest.skipUnless(hasattr(os, "fork"), "requires POSIX fork")
    def test_child_can_register_while_parent_lock_was_held(self):
        reg = SecretRegistry()
        reg.register(SecretStr("old-canary"))
        holding, release = threading.Event(), threading.Event()

        def hold():
            with reg._lock:
                holding.set()
                release.wait(5)

        thread = threading.Thread(target=hold)
        thread.start()
        try:
            self.assertTrue(holding.wait(5))
            child = os.fork()
            if child == 0:
                signal.alarm(3)
                reg.register(SecretStr("new-canary"))
                os._exit(int(reg.redact("old-canary new-canary") != "*** ***"))
            _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        finally:
            release.set()
            thread.join()
