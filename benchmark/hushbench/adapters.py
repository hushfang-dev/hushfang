"""Each adapter receives the same declared secret values and a fresh LogRecord."""

import logging
import re
from collections.abc import Callable, Sequence

from loggingredactor import RedactingFilter
from pydantic import SecretBytes, SecretStr

from hushfang import (
    RedactingFormatter,
    SecretCredentials,
    SecretDSN,
    SecretKey,
    SecretMnemonic,
    SecretRegistry,
    SecretToken,
)

Typed = SecretKey | SecretMnemonic | SecretDSN | SecretToken | SecretCredentials
Input = str | bytes | Typed

Render = Callable[[logging.LogRecord], str]

# One named-field policy for every adapter that supports field names.
FIELD_POLICY = frozenset({"password", "api_key", "Authorization"})


def plain(values: Sequence[Input], fmt: str) -> Render:
    return logging.Formatter(fmt).format


def _raw(value: Input) -> str | bytes:
    # Adapters without typed registration receive the same value as one plain string.
    return value.get_secret_value() if isinstance(value, Typed) else value


def _wrap(value: Input):
    if isinstance(value, bytes):
        return SecretBytes(value)
    return SecretStr(value) if isinstance(value, str) else value


def registry(values: Sequence[Input], fmt: str) -> Render:
    if not values:
        return RedactingFormatter(fmt=fmt, mask_extra=FIELD_POLICY).format
    secrets = SecretRegistry()
    secrets.register(*map(_wrap, values))
    return RedactingFormatter(secrets, fmt, mask_extra=FIELD_POLICY).format


def tokens(values: Sequence[Input], fmt: str) -> Render:
    secrets = SecretRegistry(token_mode="delimited")
    secrets.register(*map(_wrap, values))
    return RedactingFormatter(secrets, fmt, mask_extra=FIELD_POLICY).format


def logmask(values: Sequence[Input], fmt: str) -> Render:
    from logmask import SecretsMasker

    masker = SecretsMasker({"values": list(map(_raw, values))})
    formatter = logging.Formatter(fmt)
    return lambda record: masker.mask(formatter.format(record))


def loggingredactor(values: Sequence[Input], fmt: str) -> Render:
    # Literal policy for the regex filter. Configure the named-field policy it also supports.
    literals = {repr(v) if isinstance(v, bytes) else v for v in map(_raw, values) if v}
    patterns = []
    if literals:
        alternatives = sorted(literals, key=len, reverse=True)
        patterns.append(re.compile("|".join(map(re.escape, alternatives))))
    redactor = RedactingFilter(
        mask_patterns=patterns, mask="***", mask_keys=FIELD_POLICY, silent_failure=True
    )
    formatter = logging.Formatter(fmt)

    def render(record: logging.LogRecord) -> str:
        if not redactor.filter(record):
            return ""
        return formatter.format(record)

    return render


ADAPTERS = {
    "stdlib": plain,
    "hushfang": registry,
    "hushfang-tokens": tokens,
    "logmask": logmask,
    "loggingredactor": loggingredactor,
}
