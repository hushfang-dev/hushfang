import json
import logging
import unittest
from unittest.mock import patch

from pydantic import SecretBytes, SecretStr

from hushfang import RedactingFormatter, SecretRegistry


class MaskTests(unittest.TestCase):
    def test_custom_marker_at_each_sink(self):
        marker = 'safe "λ"\\end'
        registry = SecretRegistry(mask=marker)
        registry.register(SecretStr("silk-road-71"), SecretBytes(b"\xff\x83"))
        self.assertEqual(registry.redact("retry silk-road-71"), "retry " + marker)
        self.assertEqual(registry.redact_bytes(b"retry \xff\x83"), b"retry " + marker.encode())
        registry.clear()
        self.assertEqual(registry.mask, marker)
        registry.register(SecretStr("silk-road-71"))
        fmt = RedactingFormatter(registry, mask_extra={"password"})
        event = {"password": 17, "ctx": ["silk-road-71"], "id": "r-09"}
        record = logging.makeLogRecord({"msg": json.dumps(event)})
        expected = {"password": marker, "ctx": [marker], "id": "r-09"}
        self.assertEqual(json.loads(fmt.format(record)), expected)
        alternate = RedactingFormatter(registry, mask_extra={"password"}, mask="")
        self.assertEqual(
            json.loads(alternate.format(record)),
            {**expected, "password": "", "ctx": [""]},
        )

    def test_name_only_retains_no_registry_or_values(self):
        with patch.object(SecretRegistry, "__init__", side_effect=AssertionError):
            fmt = RedactingFormatter(
                fmt="%(message)s | %(password)s",
                mask_extra={"password"},
                mask="<hidden>",
            )
            payload = {"password": "synthetic-only", "attempt": 2}
            for msg, expected in (
                ("retry %s", "retry {'password': '<hidden>', 'attempt': 2}"),
                (json.dumps(payload), '{"password": "<hidden>", "attempt": 2}'),
                ("rejected synthetic-only", "rejected synthetic-only"),
            ):
                record = logging.makeLogRecord(
                    {
                        "msg": msg,
                        "args": (payload,) if "%s" in msg else (),
                        "password": "other",
                    }
                )
                self.assertEqual(fmt.format(record), expected + " | <hidden>")
            self.assertEqual(payload["password"], "synthetic-only")

    def test_exact_compatibility_and_byte_boundaries(self):
        for mode, expected in (("auto", "production ***"), ("exact", "***uction ***")):
            registry = SecretRegistry(token_mode=mode)
            registry.register(SecretStr("prod"))
            self.assertEqual(registry.redact("production prod"), expected)
            self.assertEqual(
                registry.redact_bytes(b"production prod\xff"),
                expected.encode() + b"\xff",
            )
        registry = SecretRegistry()
        registry.register(SecretStr("7391"))
        self.assertEqual(registry.redact("job7391west"), "job***west")

    def test_short_secret_at_serialized_word_boundaries(self):
        registry = SecretRegistry()
        registry.register(SecretStr("prod"))
        for text, expected in (
            (r'{"token":"\nprod"}', r'{"token":"\n***"}'),
            (r'{"token":"\u002fprod\t"}', r'{"token":"\u002f***\t"}'),
            ("path=%2Fprod%2f", "path=%2F***%2f"),
            ("path=%e2%80%94prod", "path=%e2%80%94***"),
            ("path=%61prod prod%75ction", "path=%61prod prod%75ction"),
            (r'{"public":"prod\u0075ction"}', r'{"public":"prod\u0075ction"}'),
            (r'{"public":"\\nprod"}', r'{"public":"\\nprod"}'),
            (r"public=C:\nprod", r"public=C:\nprod"),
        ):
            with self.subTest(text=text):
                self.assertEqual(registry.redact(text), expected)
                self.assertEqual(registry.redact_bytes(text.encode()), expected.encode())

    def test_short_secret_does_not_split_an_escape(self):
        registry = SecretRegistry()
        registry.register(SecretStr("n"))
        self.assertEqual(registry.redact(r'{"value":"\nn"}'), r'{"value":"\n***"}')

    def test_short_secret_in_python_container_repr(self):
        registry = SecretRegistry()
        registry.register(SecretStr("prod"))
        fmt = RedactingFormatter(registry)
        for value, safe in (
            ("\nprod", "\n***"),
            ("\0prod\t", "\0***\t"),
            ("\u2003prod", "\u2003***"),
            (b"\x01prod", b"\x01***"),
            ("'\nprod", "'\n***"),
            (r"\nprod", r"\nprod"),
            ("\nproduction", "\nproduction"),
        ):
            with self.subTest(value=value):
                msg = "can't retry %s"
                record = logging.makeLogRecord({"msg": msg, "args": ({"tokens": [value]},)})
                self.assertEqual(fmt.format(record), msg % {"tokens": [safe]})

    def test_bytes_repr_uses_utf8_neighbors(self):
        registry = SecretRegistry()
        registry.register(SecretBytes(b"prod"))
        formatter = RedactingFormatter(registry)
        for value, expected in (
            ("prod—", "***—"),
            ("—prod—", "—***—"),
            ("'prod—", "'***—"),
            ("éprod", "éprod"),
            ("prodλ", "prodλ"),
            ("prod\u0301", "prod\u0301"),
            (r"prod\xe2", r"***\xe2"),
        ):
            with self.subTest(value=value):
                payload = {"token": value.encode()}
                record = logging.makeLogRecord({"msg": "%s", "args": (payload,)})
                self.assertEqual(formatter.format(record), str({"token": expected.encode()}))
        # A text literal's hex escapes denote separate Unicode characters.
        public = r"{'text':'prod\xe2\x80\x94'}"
        self.assertEqual(registry.redact(public), public)

    def test_json_text_logged_inside_another_container(self):
        registry = SecretRegistry()
        registry.register(SecretStr("prod"))
        formatter = RedactingFormatter(registry)
        for original, safe in (
            ("\nprod", "\n***"),
            (r"\nprod", r"\nprod"),
            ("\nproduction", "\nproduction"),
        ):
            inner = json.dumps({"token": original})
            expected = json.dumps({"token": safe})
            for serialize in (lambda s: s, lambda s: json.dumps([s])):
                payload = {"request": serialize(inner), "id": 17}
                output = str({"request": serialize(expected), "id": 17})
                record = logging.makeLogRecord({"msg": "%s", "args": (payload,)})
                self.assertEqual(formatter.format(record), output)
                self.assertEqual(registry.redact(str(payload)), output)
