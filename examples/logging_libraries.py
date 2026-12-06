# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "hushfang>=0.2.1,<0.4",
#     "loguru>=0.7",
#     "python-json-logger>=3.1",
#     "structlog>=24.1",
# ]
# ///
"""Send one failed retry through stdlib JSON, structlog and loguru with a shared registry."""

import io
import json
import logging

import structlog
from loguru import logger as loguru_logger
from pydantic import BaseModel, SecretStr
from pythonjsonlogger.json import JsonFormatter

from hushfang import RedactingFormatter, SecretRegistry
from hushfang.loguru import RedactingSink
from hushfang.structlog import MaskFields, RedactingProcessor

MARKERS = ("cedar/47+mint", "cedar%2F47%2Bmint", "unregistered-84")


class Settings(BaseModel):
    api_key: SecretStr


def reject(token: str) -> None:
    raise PermissionError(f"upstream rejected credential {token}")


def stdlib_json(registry: SecretRegistry, token: str) -> str:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(
        RedactingFormatter.wrap(registry, JsonFormatter(), mask_extra={"password"})
    )
    log = logging.getLogger("example.stdlib")
    log.propagate = False
    log.addHandler(handler)
    try:
        reject(token)
    except PermissionError:
        log.exception("retry", extra={"request_id": "r-17", "attempt": 2, "password": MARKERS[2]})
    return stream.getvalue()


def structlog_json(registry: SecretRegistry, token: str) -> str:
    stream = io.StringIO()
    log = structlog.wrap_logger(
        structlog.PrintLogger(stream),
        processors=[
            MaskFields({"password"}),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
            RedactingProcessor(registry),
        ],
    )
    try:
        reject(token)
    except PermissionError:
        log.exception("retry", request_id="r-17", attempt=2, password=MARKERS[2], url=MARKERS[1])
    return stream.getvalue()


def loguru_text(registry: SecretRegistry, token: str) -> str:
    stream = io.StringIO()
    loguru_logger.remove()  # The default stderr handler is not redacted.
    sink = loguru_logger.add(
        RedactingSink(registry, stream),
        format="{level} {message} request={extra[request_id]}",
        diagnose=True,
        backtrace=False,
    )
    try:
        reject(token)
    except PermissionError:
        loguru_logger.bind(request_id="r-17").exception("retry with {}", token)
    finally:
        loguru_logger.remove(sink)
    return stream.getvalue()


def main() -> None:
    settings = Settings.model_validate({"api_key": MARKERS[0]})
    registry = SecretRegistry()
    registry.register_model(settings)
    token = settings.api_key.get_secret_value()
    for name, run in (
        ("stdlib + python-json-logger", stdlib_json),
        ("structlog", structlog_json),
        ("loguru", loguru_text),
    ):
        output = run(registry, token)
        leaked = [marker for marker in MARKERS if marker in output]
        if leaked or "r-17" not in output or "PermissionError" not in output:
            raise SystemExit(f"{name}: unexpected output")
        first = output.splitlines()[0]
        if first.startswith("{"):
            event = json.loads(first)
            first = json.dumps({k: event[k] for k in event if k != "exc_info" and k != "exception"})
        print(f"{name}: {first}")
    print("No credential markers in any destination.")


if __name__ == "__main__":
    main()
