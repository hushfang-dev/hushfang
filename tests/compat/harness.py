"""Run a real library call and collect every text that can carry a credential.

The harness records the raw text of each destination and the text that Hushfang would write:

* ``log``: each record that any logger emits at DEBUG, through ``RedactingFormatter``,
  including the traceback that ``logger.exception`` renders.
* ``locals``: the traceback with frame locals, as ``traceback.TracebackException`` renders
  it with ``capture_locals=True`` (the same view that structlog, rich and Sentry give).
* ``structlog``: structlog's dict traceback with ``show_locals=True``, rendered as JSON.
* ``loguru``: loguru's ``diagnose=True`` traceback, which prints variable values inline.
* ``repr``: ``repr()`` of library objects that a test chooses to show.
"""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import io
import json
import logging
import traceback
import unittest
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from hushfang import RedactingFormatter, SecretRegistry

try:
    import structlog
    from structlog.tracebacks import ExceptionDictTransformer
except ImportError:  # pragma: no cover - optional
    structlog = None

try:
    from loguru import logger as _loguru
except ImportError:  # pragma: no cover - optional
    _loguru = None
else:
    try:
        _loguru.remove(0)  # the default stderr sink would print every unredacted traceback
    except ValueError:
        pass

FORMAT = "%(name)s %(levelname)s %(message)s"


def installed(module: str) -> bool:
    """True when an optional library is importable. Its tests skip otherwise."""
    try:
        return importlib.util.find_spec(module) is not None
    except ModuleNotFoundError:
        return False


class _Collect(logging.Handler):
    def __init__(self, registry: SecretRegistry) -> None:
        super().__init__(logging.DEBUG)
        self.raw: list[str] = []
        self.safe: list[str] = []
        self._plain = logging.Formatter(FORMAT)
        self._redacting = RedactingFormatter(registry, FORMAT)

    def emit(self, record: logging.LogRecord) -> None:
        self.raw.append(self._plain.format(record))
        self.safe.append(self._redacting.format(record))


@dataclass
class Observation:
    raw: dict[str, str] = field(default_factory=dict)
    safe: dict[str, str] = field(default_factory=dict)
    error: BaseException | None = None

    def leaked(self, needles: Iterable[str], *, redacted: bool = True) -> dict[str, list[str]]:
        """Map each channel to the needles that appear in its (redacted) text."""
        texts = self.safe if redacted else self.raw
        found: dict[str, list[str]] = {}
        for channel, text in texts.items():
            hits = [n for n in needles if n and n in text]
            if hits:
                found[channel] = hits
        return found

    def text(self, *, redacted: bool = True) -> str:
        texts = self.safe if redacted else self.raw
        return "\n".join(f"--- {k}\n{v}" for k, v in texts.items())


def _library_frames(error: BaseException):
    # Start below observe() so the harness's own variables never count as a library leak.
    tb = error.__traceback__
    return tb.tb_next if tb is not None and tb.tb_frame.f_code is observe.__code__ else tb


def _locals_traceback(error: BaseException) -> str:
    rendered = traceback.TracebackException(
        type(error), error, _library_frames(error), capture_locals=True
    )
    return "".join(rendered.format())


def _structlog_traceback(error: BaseException) -> str:
    transformer = ExceptionDictTransformer(show_locals=True)
    return json.dumps(transformer((type(error), error, _library_frames(error))), default=repr)


def observe(
    registry: SecretRegistry,
    action: Callable[[], object],
    *,
    show: Callable[[], dict[str, object]] | None = None,
    expect_error: bool = True,
) -> Observation:
    """Run ``action`` with DEBUG logging everywhere and collect what each channel would write."""
    result = Observation()
    collector = _Collect(registry)
    root = logging.getLogger()
    level = root.level
    root.addHandler(collector)
    root.setLevel(logging.DEBUG)
    try:
        try:
            outcome = action()
            if inspect.iscoroutine(outcome):
                asyncio.run(outcome)
        except Exception as error:  # noqa: BLE001 - the error is the observation
            result.error = error
            logging.getLogger("hushfang.compat").exception("operation failed")
    finally:
        root.removeHandler(collector)
        root.setLevel(level)
    result.raw["log"] = "\n".join(collector.raw)
    result.safe["log"] = "\n".join(collector.safe)
    if result.error is not None:
        rendered = _locals_traceback(result.error)
        result.raw["locals"] = rendered
        result.safe["locals"] = registry.redact(rendered)
        if structlog is not None:
            rendered = _structlog_traceback(result.error)
            result.raw["structlog"] = rendered
            result.safe["structlog"] = registry.redact(rendered)
        if _loguru is not None:
            result.raw["loguru"], result.safe["loguru"] = _loguru_render(registry, result.error)
    elif expect_error:
        raise AssertionError("the library call was expected to fail")
    if show is not None:
        shown = "\n".join(f"{name}={value!r}" for name, value in show().items())
        result.raw["repr"] = shown
        result.safe["repr"] = registry.redact(shown)
    return result


def _loguru_render(registry: SecretRegistry, error: BaseException) -> tuple[str, str]:
    from hushfang.loguru import RedactingSink

    assert _loguru is not None
    raw, safe = io.StringIO(), io.StringIO()
    ids = [
        _loguru.add(raw, diagnose=True, backtrace=True, colorize=False, format="{message}"),
        _loguru.add(
            RedactingSink(registry, safe),
            diagnose=True,
            backtrace=True,
            colorize=False,
            format="{message}",
        ),
    ]
    try:
        _loguru.opt(exception=(type(error), error, _library_frames(error))).error("failed")
    finally:
        for handler in ids:
            _loguru.remove(handler)
    return raw.getvalue(), safe.getvalue()


class LeakAssertions(unittest.TestCase):
    """Prove the raw leak, then prove the mask."""

    def assertMasked(  # noqa: N802 - unittest naming
        self,
        observation: Observation,
        needles: Iterable[str],
        *,
        keep: Iterable[str] = (),
        channels: Iterable[str] = (),
    ) -> None:
        needles = [n for n in needles if n]
        raw = observation.leaked(needles, redacted=False)
        wanted = set(channels)
        if wanted:
            missing = wanted - raw.keys()
            self.assertFalse(
                missing, f"the library no longer exposes the secret in {sorted(missing)}"
            )
        else:
            self.assertTrue(raw, "the scenario no longer exposes the secret anywhere")
        leaks = observation.leaked(needles)
        lines = [
            f"{channel}: {line.strip()[:300]}"
            for channel, text in observation.safe.items()
            for line in text.splitlines()
            if any(n in line for n in leaks.get(channel, ()))
        ]
        self.assertEqual(leaks, {}, "\n".join(lines[:20]))
        safe = observation.text()
        for context in keep:
            self.assertIn(context, safe, f"context {context!r} was lost")
