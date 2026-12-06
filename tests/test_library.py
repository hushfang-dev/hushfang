import base64
import io
import logging
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from html import escape
from xml.sax.saxutils import quoteattr

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    Secret,
    SecretBytes,
    SecretStr,
    computed_field,
)

from hushfang import RedactingFormatter, SecretRegistry


class LibraryTests(unittest.TestCase):
    def test_registration_is_isolated_and_atomic(self):
        first, second = SecretRegistry(), SecretRegistry()
        with self.assertRaises(TypeError):
            first.register(SecretStr("example"), Secret[int](3))  # ty: ignore[invalid-argument-type]  # Runtime rejection
        self.assertEqual(first.redact("example"), "example")
        first.register(SecretStr("example"))
        self.assertEqual(first.redact("example"), "***")
        self.assertEqual(second.redact("example"), "example")
        first.clear()
        self.assertEqual(first.redact("example"), "example")

    def test_shared_and_overlapping_ranges(self):
        registry = SecretRegistry()
        registry.register(SecretStr("aba"), SecretStr("bab"))
        self.assertEqual(registry.redact("at ababab and aba!"), "at *** and ***!")

    def test_large_registry_matches_the_small_registry_across_rotations(self):
        for mode in ("exact", "delimited"):
            small = SecretRegistry(token_mode=mode)
            large = SecretRegistry(token_mode=mode)
            large.register(*(SecretStr(f"irrelevant-token-{i:06}") for i in range(1000)))
            for secrets in (("aba", "bab", "prod", "北風"), ("x" * 300, "needle")):
                for registry in (small, large):
                    registry.register(*(SecretStr(s) for s in secrets))
                for text in ("ababa prod production 北風", "needle", "x" * 301, "", "OK"):
                    self.assertEqual(large.redact(text), small.redact(text))
                    self.assertEqual(
                        large.redact_bytes(text.encode()), small.redact_bytes(text.encode())
                    )
            large.clear()
            self.assertEqual(large.redact("needle"), "needle")

    def test_binary_unicode_and_empty(self):
        registry = SecretRegistry()
        registry.register(SecretBytes(b"\x00\xfb\xff"), SecretStr("caf\u00e9"), SecretStr(""))
        for form in ("APv/", "APv_", "00fbff", r"caf\u00e9", "caf%C3%A9"):
            with self.subTest(form=form):
                self.assertEqual(registry.redact("v=" + form), "v=***")
        self.assertEqual(registry.redact("ready"), "ready")

    def test_markup_masks_the_complete_value_in_text_and_attributes(self):
        registry = SecretRegistry()
        value = """session<&>"'42"""
        registry.register(SecretStr(value))
        public = "/items?a=1&amp;b=2"
        for form in (
            escape(value, quote=False),
            escape(value),
            quoteattr(value)[1:-1],
            escape(value).replace("&#x27;", "&apos;"),
        ):
            self.assertEqual(
                registry.redact(f"value={form} route={public}"), f"value=*** route={public}"
            )
        self.assertEqual(registry.redact(public), public)

    def test_excluded_extra_and_cycle(self):
        class Settings(BaseModel):
            model_config = ConfigDict(extra="allow")
            password: SecretStr = Field(exclude=True)

            @computed_field
            @property
            def computed(self) -> str:
                raise AssertionError("Computed property was accessed")

        loop = [SecretBytes(b"other-key")]
        loop.append(loop)
        registry = SecretRegistry()
        registry.register_model(Settings(password="some-password", more=loop))
        self.assertEqual(registry.redact("some-password, other-key"), "***, ***")

    def test_url_credentials(self):
        class Settings(BaseModel):
            endpoint: Secret[HttpUrl]

        registry = SecretRegistry()
        registry.register_model(
            Settings.model_validate({"endpoint": "https://demo:caf%C3%A9%20word@example.test/"})
        )
        for encoding in ("utf-8", "latin-1"):
            auth = base64.b64encode("demo:caf\u00e9 word".encode(encoding)).decode()
            self.assertEqual(registry.redact("Basic " + auth), "Basic ***")
        self.assertEqual(registry.redact("example.test: caf\u00e9 word"), "example.test: ***")

    def test_concurrent_registration(self):
        registry = SecretRegistry()
        values = [f"test-secret-{i:04}" for i in range(24)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(registry.register, map(SecretStr, values)))
        self.assertEqual([registry.redact(v) for v in values], ["***"] * len(values))

    def test_formatter_exception_chain_and_extras(self):
        registry = SecretRegistry()
        secret = SecretStr("demo-secret-12")
        registry.register(secret)
        try:
            try:
                raise ValueError(secret.get_secret_value())
            except ValueError as cause:
                raise RuntimeError("client failed") from cause
        except RuntimeError:
            record = logging.LogRecord("test", 40, "", 1, "retry %s", (1,), sys.exc_info())
        record.__dict__["password"] = "private-extra"
        formatter = RedactingFormatter(
            registry, "%(message)s [%(password)s]", mask_extra={"password"}
        )
        output = formatter.format(record)
        self.assertIn("retry 1 [***]", output)
        self.assertIn("ValueError: ***", output)
        self.assertIn("RuntimeError: client failed", output)
        self.assertNotIn(secret.get_secret_value(), output)
        self.assertEqual(record.__dict__["password"], "private-extra")
        self.assertIsNone(record.exc_text)

    def test_format_failure_omits_input(self):
        handler = logging.StreamHandler(io.StringIO())
        handler.setFormatter(RedactingFormatter(SecretRegistry()))
        record = logging.LogRecord("test", 20, "", 1, "port %d", ("sensitive",), None)
        handler.handle(record)
        self.assertEqual(
            handler.stream.getvalue().strip(), "[log record omitted: formatting failed]"
        )

    def test_reserved_extra(self):
        with self.assertRaises(ValueError):
            RedactingFormatter(SecretRegistry(), mask_extra={"msg"})
