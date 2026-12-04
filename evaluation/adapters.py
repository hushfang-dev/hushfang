"""Each adapter receives the same declared secret values and a fresh LogRecord."""

import logging
import re
from collections.abc import Callable, Sequence

from loggingredactor import RedactingFilter
from logmask import SecretsMasker
from pydantic import SecretBytes, SecretStr

from pydantic_secret_logging import RedactingFormatter, SecretRegistry

Render = Callable[[logging.LogRecord], str]


def plain(values: Sequence[str | bytes], fmt: str) -> Render:
    return logging.Formatter(fmt).format


def registry(values: Sequence[str | bytes], fmt: str) -> Render:
    secrets = SecretRegistry()
    secrets.register(
        *(SecretBytes(v) if isinstance(v, bytes) else SecretStr(v) for v in values)
    )
    return RedactingFormatter(secrets, fmt, mask_extra={"password"}).format


def logmask(values: Sequence[str | bytes], fmt: str) -> Render:
    masker = SecretsMasker({"values": list(values)})
    formatter = logging.Formatter(fmt)
    return lambda record: masker.mask(formatter.format(record))


def loggingredactor(values: Sequence[str | bytes], fmt: str) -> Render:
    # Literal policy for the regex filter. Configure the named-field policy it also supports.
    literals = {repr(v) if isinstance(v, bytes) else v for v in values if v}
    patterns = []
    if literals:
        alternatives = sorted(literals, key=len, reverse=True)
        patterns.append(re.compile("|".join(map(re.escape, alternatives))))
    redactor = RedactingFilter(
        mask_patterns=patterns, mask="***", mask_keys={"password"}, silent_failure=True
    )
    formatter = logging.Formatter(fmt)

    def render(record: logging.LogRecord) -> str:
        if not redactor.filter(record):
            return ""
        return formatter.format(record)

    return render


ADAPTERS = {
    "stdlib": plain,
    "secret-registry": registry,
    "logmask": logmask,
    "loggingredactor": loggingredactor,
}
