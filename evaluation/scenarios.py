"""Synthetic log records and independently specified expected output."""

import logging
from dataclasses import dataclass

from pydantic import SecretStr


@dataclass(frozen=True)
class Case:
    name: str
    secrets: tuple[str | bytes, ...]
    msg: object
    expected: str
    forbidden: tuple[str, ...] = ()
    args: tuple = ()
    fmt: str = "%(message)s"
    extra: tuple[str, object] | None = None
    exception: str | None = None
    stack: str | None = None
    scope: str = "supported"

    def record(self) -> logging.LogRecord:
        exc = (
            None
            if self.exception is None
            else (ValueError, ValueError(self.exception), None)
        )
        record = logging.LogRecord(
            "client",
            logging.INFO,
            "example.py",
            1,
            self.msg,
            self.args,
            exc,
            sinfo=self.stack,
        )
        if self.extra is not None:
            setattr(record, *self.extra)
        return record


TOKEN = "example-token-42"
UNICODE = "caf\u00e9/42"
BINARY = b"\xfb\xff\x00demo"
URL = "https://user:example-pass-73@example.test/"
CASES = (
    Case("literal", (TOKEN,), "token=example-token-42", "token=***", (TOKEN,)),
    Case(
        "percent arguments",
        (TOKEN,),
        "region=%s auth=%s",
        "region=west auth=***",
        (TOKEN,),
        ("west", TOKEN),
    ),
    Case(
        "multiple occurrences",
        (TOKEN,),
        "%s / %s",
        "*** / ***",
        (TOKEN,),
        (TOKEN, TOKEN),
    ),
    Case(
        "handler extra",
        (TOKEN,),
        "retry",
        "retry [***]",
        (TOKEN,),
        fmt="%(message)s [%(peer)s]",
        extra=("peer", TOKEN),
    ),
    Case(
        "exception text",
        (TOKEN,),
        "failed",
        "failed\nValueError: rejected ***",
        (TOKEN,),
        exception=f"rejected {TOKEN}",
    ),
    Case(
        "stack text",
        (TOKEN,),
        "trace",
        "trace\nclient ***",
        (TOKEN,),
        stack="client " + TOKEN,
    ),
    Case("unicode literal", (UNICODE,), "sent " + UNICODE, "sent ***", (UNICODE,)),
    Case(
        "URL quoting",
        (UNICODE,),
        "sent caf%C3%A9%2F42",
        "sent ***",
        ("caf%C3%A9%2F42",),
    ),
    Case(
        "form quoting",
        ("some value+42",),
        "sent some+value%2B42",
        "sent ***",
        ("some+value%2B42",),
    ),
    Case(
        "JSON escaping",
        (UNICODE,),
        r"sent caf\u00e9/42",
        "sent ***",
        (r"caf\u00e9/42",),
    ),
    Case("binary base64", (BINARY,), "key=+/8AZGVtbw==", "key=***", ("+/8AZGVtbw==",)),
    Case(
        "binary URL-safe base64",
        (BINARY,),
        "key=-_8AZGVtbw==",
        "key=***",
        ("-_8AZGVtbw==",),
    ),
    Case("binary hex", (BINARY,), "key=FBFF0064656D6F", "key=***", ("FBFF0064656D6F",)),
    Case(
        "overlapping secrets",
        ("left-shared", "shared-right"),
        "id=left-shared-right",
        "id=***",
        ("left", "right", "shared"),
    ),
    Case("short PIN", ("7391",), "pin=7391", "pin=***", ("7391",)),
    Case(
        "wrapped field",
        (TOKEN,),
        "token=%s",
        "token=**********",
        args=(SecretStr(TOKEN),),
    ),
    Case("public message", (TOKEN,), "region=west attempt=3", "region=west attempt=3"),
    Case("public lookalike", (TOKEN,), "example-token-24", "example-token-24"),
    Case("empty secret", ("",), "health=ok", "health=ok"),
    Case(
        "URL password component",
        (URL,),
        "password=example-pass-73",
        "password=***",
        ("example-pass-73",),
    ),
    Case(
        "key-only private field",
        (),
        "retry",
        "retry [***]",
        ("unregistered-73",),
        fmt="%(message)s [%(password)s]",
        extra=("password", "unregistered-73"),
    ),
    Case(
        "Basic header from URL",
        ("https://user:caf%C3%A9@example.test/",),
        "auth=Basic dXNlcjpjYWbp",
        "auth=Basic ***",
        ("dXNlcjpjYWbp",),
    ),
    # Intentional limits. These still count toward the overall results.
    Case(
        "truncated credential",
        (TOKEN,),
        "observed example-tok",
        "observed ***",
        ("example-tok",),
        scope="exploratory",
    ),
    Case(
        "Basic header with password only",
        ("hunter2hunter2",),
        "Basic cm9vdDpodW50ZXIyaHVudGVyMg==",
        "Basic ***",
        ("cm9vdDpodW50ZXIyaHVudGVyMg==",),
        scope="exploratory",
    ),
    Case(
        "private key in nested extra",
        (),
        "retry",
        "retry {'password': '***'}",
        ("session-71",),
        fmt="%(message)s %(payload)s",
        extra=("payload", {"password": "session-71"}),
        scope="exploratory",
    ),
    Case(
        "public substring collision",
        ("prod",),
        "deploy to production",
        "deploy to production",
        scope="exploratory",
    ),
)
