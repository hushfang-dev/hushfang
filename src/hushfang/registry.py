import copy
import logging
import os
import weakref
from collections import deque
from collections.abc import Collection, Iterator, Mapping
from threading import RLock
from typing import Literal

from pydantic import BaseModel, Secret, SecretBytes, SecretStr

from .json_fields import json_value_spans
from .matching import Matcher, Registration, SupportedSecret, add_secret
from .structure import transform


def _model_secrets(
    model: BaseModel,
) -> Iterator[SupportedSecret]:
    pending: list[object] = [model]
    visited: set[int] = set()
    while pending:
        item = pending.pop()
        if isinstance(item, (SecretStr, SecretBytes, Secret)):
            yield item
        elif id(item) not in visited:
            if isinstance(item, BaseModel):
                visited.add(id(item))
                fields = vars(item)
                pending.extend(fields[k] for k in type(item).model_fields if k in fields)
                if item.model_extra:
                    pending.append(item.model_extra)
            elif isinstance(item, Mapping):
                visited.add(id(item))
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, (list, tuple, set, frozenset, deque)):
                visited.add(id(item))
                pending.extend(item)


class SecretRegistry:
    """An application-owned set of exact spellings. Registration is atomic."""

    def __init__(self, *, token_mode: Literal["exact", "delimited"] = "exact") -> None:
        if token_mode not in ("exact", "delimited"):
            raise ValueError("Unknown token matching mode")
        self._delimited = token_mode == "delimited"
        self._matcher = Matcher()
        self._lock = RLock()
        if hasattr(os, "register_at_fork"):
            _registries.add(self)

    def register(self, *secrets: SupportedSecret) -> None:
        batch = Registration()
        for secret in secrets:
            add_secret(secret, batch)
        with self._lock:
            self._matcher = self._matcher.extend(batch, self._delimited)

    def register_model(self, model: BaseModel) -> None:
        self.register(*_model_secrets(model))

    def clear(self) -> None:
        with self._lock:
            self._matcher = Matcher()

    def redact(self, text: str) -> str:
        """Replace the union of matching ranges, including overlapping occurrences."""
        return self._redact_text(text)

    def _redact_text(self, text: str, json_values: frozenset[tuple[int, int]] = frozenset()) -> str:
        if not isinstance(text, str):
            raise TypeError("Expected text. Use redact_bytes for binary output.")
        spans = list(self._matcher.spans(text, self._delimited))
        spans.extend(json_values)
        if not spans:
            return text
        parts = []
        cursor = 0
        spans.sort()
        for start, end in _merged(spans):
            mask = '"***"' if (start, end) in json_values else "***"
            parts.extend((text[cursor:start], mask))
            cursor = end
        parts.append(text[cursor:])
        return "".join(parts)

    def redact_bytes(self, value: bytes) -> bytes:
        if not isinstance(value, bytes):
            raise TypeError("Expected bytes")
        matcher = self._matcher
        text = value.decode("utf-8", "surrogateescape")
        rendered = list(matcher.spans(text, self._delimited))
        spans = []
        if rendered:
            offsets = [0]
            for char in text:
                offsets.append(offsets[-1] + len(char.encode("utf-8", "surrogateescape")))
            spans.extend((offsets[left], offsets[right]) for left, right in rendered)
        for raw in matcher.passwords:
            pos = value.find(raw)
            while pos >= 0:
                spans.append((pos, pos + len(raw)))
                pos = value.find(raw, pos + 1)
        if not spans:
            return value
        cursor = 0
        parts = []
        for start, end in _merged(sorted(spans)):
            parts.extend((value[cursor:start], b"***"))
            cursor = end
        parts.append(value[cursor:])
        return b"".join(parts)


def _merged(spans: list[tuple[int, int]]) -> Iterator[tuple[int, int]]:
    left, right = spans[0]
    for start, end in spans[1:]:
        if start > right:
            yield left, right
            left = start
        right = max(right, end)
    yield left, right


_registries: weakref.WeakSet[SecretRegistry] = weakref.WeakSet()


def _after_fork() -> None:
    for registry in _registries:
        registry._lock = RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _mask_fields(value: object, names: frozenset[str]) -> object:
    if isinstance(value, (Mapping, list, tuple, deque)):
        return transform(value, lambda v: v, names)
    return value


_STANDARD_FIELDS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


class RedactingFormatter(logging.Formatter):
    """Redact a text handler's entire output after interpolation and traceback rendering."""

    def __init__(
        self,
        registry: SecretRegistry,
        fmt: str | None = None,
        datefmt: str | None = None,
        *,
        mask_extra: Collection[str] = (),
    ) -> None:
        super().__init__(fmt, datefmt)
        self._registry = registry
        if isinstance(mask_extra, str):
            raise TypeError("Pass a collection of extra field names")
        if _STANDARD_FIELDS.intersection(mask_extra):
            raise ValueError("mask_extra only accepts custom LogRecord fields")
        self._mask_extra = frozenset(mask_extra)

    def format(self, record: logging.LogRecord) -> str:
        try:
            # Formatter caches the unredacted exception text on the record it receives.
            local_record = copy.copy(record)
            if self._mask_extra:
                for name, value in vars(local_record).items():
                    if name in self._mask_extra:
                        vars(local_record)[name] = "***"
                    elif name in {"msg", "args"} or name not in _STANDARD_FIELDS:
                        vars(local_record)[name] = _mask_fields(value, self._mask_extra)
            rendered = super().format(local_record)
            if (
                self._mask_extra
                and "{" in rendered
                and (fields := frozenset(json_value_spans(rendered, self._mask_extra)))
            ):
                # Match both policies against the original text. Editing a JSON value first
                # could otherwise hide a larger registered match from the registry.
                return self._registry._redact_text(rendered, fields)
            return self._registry.redact(rendered)
        except Exception:  # noqa: BLE001 - omit the entire record on a formatting failure
            # StreamHandler.handleError can otherwise echo the original message and args.
            return "[log record omitted: formatting failed]"
