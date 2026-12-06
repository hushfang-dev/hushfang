"""Application boundaries for Pydantic validation and deliberate access to raw values."""

import traceback
from asyncio import CancelledError
from collections.abc import Generator
from contextlib import contextmanager
from types import GetSetDescriptorType, MemberDescriptorType
from typing import Any, TypeVar, get_args

from pydantic import (
    BaseModel,
    ConfigDict,
    GetJsonSchemaHandler,
    ValidationError,
)
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import CoreSchema, ErrorType

from .profiles import SupportedSecret
from .registry import SecretRegistry
from .structure import transform
from .types import SecretBinary, SecretText

_Model = TypeVar("_Model", bound=BaseModel)
_ERROR_TYPES = frozenset(get_args(ErrorType))


class SecretModel(BaseModel):
    """Validate defaults using their declared types before registering credentials."""

    model_config = ConfigDict(validate_default=True, hide_input_in_errors=True)

    @classmethod
    def __get_pydantic_json_schema__(
        cls, schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        root = handler.resolve_ref_schema(handler(schema))

        def sensitive(node: Any, ancestors: set[int]) -> bool:
            if isinstance(node, list):
                return any([sensitive(v, ancestors) for v in node])
            if not isinstance(node, dict):
                return False
            if "$ref" in node:
                try:
                    node = handler.resolve_ref_schema(node)
                except LookupError:
                    # A recursive reference may still be under construction.
                    return True
            if id(node) in ancestors:
                return False
            children = ancestors | {id(node)}
            found = node.get("writeOnly") is True or node.get("format") == "password"
            for name, value in tuple(node.items()):
                if name == "properties" and isinstance(value, dict):
                    for prop in value.values():
                        found |= sensitive(prop, children)
                elif name not in {"default", "examples"}:
                    found |= sensitive(value, children)
            if found:
                node.pop("default", None)
                node.pop("examples", None)
            return found

        sensitive(root, set())
        return root


class RedactedError(Exception):
    """A diagnostic whose original exception could not be safely forwarded."""


class RedactedValidationError(ValueError):
    """A validation summary containing only trusted schema field names and error codes."""

    def __init__(self, problems: tuple[tuple[str, str], ...]) -> None:
        self.problems = problems
        super().__init__(", ".join(f"{name} ({code})" for name, code in problems))


def validate_model(model: type[_Model], data: Any, registry: SecretRegistry) -> _Model:
    """Register only a successfully validated model. Invalid input never enters the summary."""
    try:
        result = model.model_validate(data)
    except ValidationError as exc:
        issues = []
        for detail in exc.errors(include_input=False, include_context=False, include_url=False):
            path = detail["loc"]
            first = path[0] if path else None
            name = first if isinstance(first, str) and first in model.model_fields else "model"
            code = detail["type"]
            issues.append((name, code if code in _ERROR_TYPES else "validation_error"))
        failure = RedactedValidationError(tuple(issues))
    except Exception:
        failure = RedactedValidationError((("model", "validation_error"),))
    else:
        registry.register_model(result)
        return result
    raise failure


def _clean(value: Any, registry: SecretRegistry, pending: list[BaseException]) -> Any:
    def redact(item: Any) -> Any:
        if isinstance(item, str):
            return registry.redact(item)
        if isinstance(item, bytes):
            return registry.redact_bytes(item)
        if isinstance(item, BaseException):
            pending.append(item)
            return item
        if item is None or isinstance(item, (int, float, bool)):
            return item
        return "[opaque value]"

    return transform(value, redact)


def _fallback(error: BaseException) -> BaseException:
    if isinstance(error, BaseExceptionGroup):
        # Preserve the distinction between control flow and an ordinary ExceptionGroup.
        children = [_fallback(child) for child in error.exceptions]
        return BaseExceptionGroup("redacted group", children)
    if isinstance(error, SystemExit):
        return SystemExit(error.code if type(error.code) is int else "[redacted]")
    if not isinstance(error, Exception):
        for kind in (CancelledError, GeneratorExit, KeyboardInterrupt):
            if isinstance(error, kind):
                return kind()
        return BaseException("[redacted]")
    return RedactedError("Exception detail omitted")


def sanitize_exception(error: BaseException, registry: SecretRegistry) -> BaseException:
    """Clean args, attributes, notes, chains and groups. Return the exception safe to forward."""
    pending = [error]
    visited = set()
    cleaned = []
    try:
        while pending:
            current = pending.pop()
            if id(current) in visited:
                continue
            visited.add(id(current))
            cleaned.append(current)
            if isinstance(current, ValidationError):
                # Native structured errors can retain input even when their text is already safe.
                return _fallback(error)
            for cls in type(current).__mro__:
                if cls in (BaseException, BaseExceptionGroup):
                    continue
                for name, descriptor in vars(cls).items():
                    if not isinstance(descriptor, (MemberDescriptorType, GetSetDescriptorType)):
                        continue
                    if name.startswith("__") or not hasattr(current, name):
                        continue
                    value = getattr(current, name)
                    safe = _clean(value, registry, pending)
                    if cls.__module__ == "builtins":
                        # Built-in exception fields may retain data outside args and str(error).
                        # Avoid altering diagnostic invariants such as Unicode codec offsets.
                        if type(value) is not type(safe) or value != safe:
                            if isinstance(current, SystemExit) and name == "code":
                                current.code = safe
                            else:
                                return _fallback(error)
                    else:
                        setattr(current, name, safe)
            pending.extend(e for e in (current.__cause__, current.__context__) if e is not None)
            if isinstance(current, BaseExceptionGroup):
                pending.extend(current.exceptions)
            pending.extend(x for x in current.args if isinstance(x, BaseException))
            if not isinstance(current, BaseExceptionGroup):
                current.args = _clean(current.args, registry, pending)
            for name, value in tuple(vars(current).items()):
                clean_name = registry.redact(name)
                if clean_name != name:
                    del vars(current)[name]
                vars(current)[clean_name] = _clean(value, registry, pending)
            if isinstance(current, SystemExit):
                current.code = _clean(current.code, registry, pending)
        for current in cleaned:
            displayed = "\n".join(
                (str(current), repr(current), *traceback.format_exception_only(current))
            )
            if registry.redact(displayed) != displayed:
                return _fallback(error)
        return error
    except Exception:
        return _fallback(error)


@contextmanager
def revealing(
    *values: SupportedSecret | str | bytes, registry: SecretRegistry | None = None
) -> Generator[tuple[Any, ...], None, None]:
    """Reveal each credential to one operation and sanitize exceptions leaving the block."""
    active = registry if registry is not None else SecretRegistry()
    wrapped = [
        SecretText(v) if isinstance(v, str) else SecretBinary(v) if isinstance(v, bytes) else v
        for v in values
    ]
    active.register(*wrapped)
    try:
        yield tuple(v.get_secret_value() for v in wrapped)
    except BaseException as original:
        cleaned = sanitize_exception(original, active)
        if cleaned is original:
            raise
    else:
        return
    # The with machinery may attach the active exception when a replacement is raised.
    try:
        raise cleaned
    except BaseException as replacement:
        replacement.__context__ = None
        replacement.__cause__ = None
        replacement.__suppress_context__ = True
        raise
