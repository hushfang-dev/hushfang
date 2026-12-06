# Test your log output

A test that sends a synthetic credential through your logging configuration catches the regressions that matter:

- a new handler without the redacting formatter,
- a library that starts logging through its own handler,
- a format change that masks too much, such as a request ID.

Compare whole lines. A check that only asserts "the secret is absent" passes when the line is dropped or fully masked.

## unittest

```python
import io
import logging
import unittest

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

TOKEN = "tok_test_Lm4Qx8Vb2Zr7"  # synthetic, used only in tests


def build_handler(registry, stream):
    """In your project, import the function your service uses at startup."""
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter(registry, "%(levelname)s %(name)s %(message)s"))
    return handler


class LogOutputTest(unittest.TestCase):
    def setUp(self):
        self.registry = SecretRegistry()
        self.registry.register(SecretToken(TOKEN))
        self.stream = io.StringIO()
        self.logger = logging.Logger("billing_sdk")
        self.logger.addHandler(build_handler(self.registry, self.stream))

    def test_retry_masks_the_token_and_keeps_the_request_id(self):
        self.logger.warning("request=r-17 retry GET /v1/items?token=%s", TOKEN)
        self.assertEqual(
            self.stream.getvalue(),
            "WARNING billing_sdk request=r-17 retry GET /v1/items?token=***\n",
        )

    def test_traceback_is_kept_and_masked(self):
        try:
            raise ConnectionError(f"rejected {TOKEN}")
        except ConnectionError:
            self.logger.exception("request=r-17 failed")
        output = self.stream.getvalue()
        self.assertIn("Traceback (most recent call last):", output)
        self.assertTrue(output.endswith("ConnectionError: rejected ***\n"))
        self.assertNotIn(TOKEN, output)


unittest.main(argv=["test"], exit=False, verbosity=0)
```

```output
----------------------------------------------------------------------
Ran 2 tests in ...s

OK
```

## pytest

pytest's `caplog` fixture captures records with its own handler, so it does not exercise your formatter. Attach your real handler to a stream instead:

<!-- fragment -->
```python
import io
import logging

import pytest

from hushfang import SecretRegistry, SecretToken
from myapp.logging_setup import build_handler

TOKEN = "tok_test_Lm4Qx8Vb2Zr7"


@pytest.fixture
def log_output():
    registry = SecretRegistry()
    registry.register(SecretToken(TOKEN))
    stream = io.StringIO()
    handler = build_handler(registry, stream)
    root = logging.getLogger()
    root.addHandler(handler)
    yield stream
    root.removeHandler(handler)


def test_sdk_retry_is_masked(log_output):
    logging.getLogger("billing_sdk").warning("request=r-17 retry token=%s", TOKEN)
    assert log_output.getvalue().endswith("request=r-17 retry token=***\n")
```

## Test every destination

If the console and a file use different handlers, assert on both. The [HTTPX example](../../examples/httpx_failure.py) checks a console capture and a log file against the same expectations, including HTTPX's own request line and the traceback.

## Use synthetic credentials

Use values that look real enough to exercise the same spellings (mixed case, digits, separators), and that can never authenticate. Secret scanners such as Gitleaks may flag realistic vendor tokens in test files; assemble them at run time, for example `"_".join(("sk", "live", "…"))`, or add an inline allow comment.

Next: [run these checks on every pull request](ci.md).
