import copy
import json
import logging
import os
import weakref
from collections import deque
from collections.abc import Callable, Collection, Iterator, Mapping
from threading import RLock
from typing import Any

from pydantic import BaseModel, Secret, SecretBytes, SecretStr

from .json_fields import json_string_spans, json_value_spans
from .matching import Matcher, Registration, TokenMode, merged_spans
from .profiles import SupportedSecret, add_secret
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


class _Replacement:
    def __init__(self, text: str) -> None:
        if not isinstance(text, str):
            raise TypeError("mask must be a string")
        self.text = text
        self.binary = text.encode("utf-8")
        self.quoted = json.dumps(text, ensure_ascii=False)

    def render(
        self, text: str, spans: list[tuple[int, int]], json_values: frozenset[tuple[int, int]]
    ) -> str:
        spans.extend(json_values)
        if not spans:
            return text
        parts = []
        cursor = 0
        escaped = self.quoted[1:-1]
        strings = iter(json_string_spans(text)) if self.text != escaped else iter(())
        string = next(strings, None)
        for start, end in merged_spans(spans):
            while string and string[1] <= start:
                string = next(strings, None)
            mask = self.text
            if (start, end) in json_values:
                mask = self.quoted
            elif string and string[0] <= start and end <= string[1]:
                mask = escaped
            parts.extend((text[cursor:start], mask))
            cursor = end
        parts.append(text[cursor:])
        return "".join(parts)


# Where a stream may cut a long line: after a space or tab, which no word or token contains.
_CUTS = (" ", "\t", "\x0b", "\x0c")


class SecretRegistry:
    """An application-owned registry of sensitive spellings. Registration is atomic."""

    def __init__(self, *, token_mode: TokenMode = "auto", mask: str = "***") -> None:
        if token_mode not in ("auto", "exact", "delimited"):
            raise ValueError("Unknown token matching mode")
        self._replacement = _Replacement(mask)
        self._mode = token_mode
        self._matcher = Matcher()
        self._lock = RLock()
        if hasattr(os, "register_at_fork"):
            _registries.add(self)

    @property
    def mask(self) -> str:
        return self._replacement.text

    def register(self, *secrets: SupportedSecret) -> None:
        batch = Registration()
        for secret in secrets:
            add_secret(secret, batch)
        with self._lock:
            self._matcher = self._matcher.extend(batch, self._mode)

    def register_model(self, model: BaseModel) -> None:
        self.register(*_model_secrets(model))

    def clear(self) -> None:
        with self._lock:
            self._matcher = Matcher()

    def redact(self, text: str) -> str:
        """Replace the union of matching ranges, including overlapping occurrences."""
        return self._redact_text(text)

    def _redact_text(
        self,
        text: str,
        json_values: frozenset[tuple[int, int]] = frozenset(),
        replacement: _Replacement | None = None,
    ) -> str:
        if not isinstance(text, str):
            raise TypeError("Expected text. Use redact_bytes for binary output.")
        spans = list(self._matcher.spans(text, self._mode))
        return (replacement or self._replacement).render(text, spans, json_values)

    def _redact_head(self, text: str, hold: int) -> tuple[str, int]:
        """Redact the start of `text` that a stream can write before the rest arrives.

        The cut follows a space or tab, so the rest starts a word in the same context as in
        the whole text, and a value without such a break, such as a JWT, is never cut. It
        leaves at least `hold` characters, or the longest literal spelling if that is longer,
        so a value with a space that the next write completes is still held whole, and no
        match spans it. Returns the redacted head and the index where the held rest starts,
        0 when there is no such cut.
        """
        matcher = self._matcher
        longest = matcher.form_lengths[-1] if matcher.form_lengths else 0
        limit = len(text) - max(hold, longest)
        merged: list[tuple[int, int]] | None = None
        spans: list[tuple[int, int]] = []
        while limit > 0:
            cut = max(text.rfind(space, 0, limit) for space in _CUTS) + 1
            if not cut:
                break
            if merged is None:
                spans = list(matcher.spans(text, self._mode))
                merged = list(merged_spans(spans[:]))
            crossing = next((start for start, end in merged if start < cut < end), None)
            if crossing is None:
                head = [(start, end) for start, end in spans if end <= cut]
                return self._replacement.render(text[:cut], head, frozenset()), cut
            limit = crossing
        return "", 0

    def redact_data(self, value: Any, *, default: Callable[[Any], Any] | None = None) -> Any:
        """Copy a JSON-like structure and redact every string, bytes value and string key.

        Mappings, lists, tuples, sets and deques are copied, never mutated, and cycles survive.
        Numbers, booleans and ``None`` are kept. Any other object is kept as it is, unless
        ``default`` is given: then the object is replaced by ``default(obj)``, redacted if it is
        text. Pass the function that the destination's JSON encoder will call, such as ``repr``,
        so that the registry sees the text that will be sent.
        """

        def leaf(item: Any) -> Any:
            if isinstance(item, str):
                return self._redact_text(item)
            if isinstance(item, bytes):
                return self.redact_bytes(item)
            if isinstance(item, bytearray):
                return bytearray(self.redact_bytes(bytes(item)))
            if item is None or isinstance(item, (bool, int, float)) or default is None:
                return item
            converted = default(item)
            if isinstance(converted, str):
                return self._redact_text(converted)
            if isinstance(converted, bytes):
                return self.redact_bytes(converted)
            return converted

        return transform(value, leaf)

    def redact_bytes(self, value: bytes) -> bytes:
        if not isinstance(value, bytes):
            raise TypeError("Expected bytes")
        matcher = self._matcher
        text = value.decode("utf-8", "surrogateescape")
        rendered = list(matcher.spans(text, self._mode))
        spans = []
        if rendered:
            offsets = [0]
            for char in text:
                offsets.append(offsets[-1] + len(char.encode("utf-8", "surrogateescape")))
            spans.extend((offsets[left], offsets[right]) for left, right in rendered)
        for raw in matcher.passwords:
            # Valid UTF-8 secrets are already matched in the text pass with word boundaries.
            if self._mode != "exact":
                try:
                    decoded = raw.decode("utf-8")
                except UnicodeDecodeError:
                    pass
                else:
                    if len(decoded) <= 4 and decoded.isalpha():
                        continue
            pos = value.find(raw)
            while pos >= 0:
                spans.append((pos, pos + len(raw)))
                pos = value.find(raw, pos + 1)
        if not spans:
            return value
        cursor = 0
        parts = []
        for start, end in merged_spans(spans):
            parts.extend((value[cursor:start], self._replacement.binary))
            cursor = end
        parts.append(value[cursor:])
        return b"".join(parts)


_registries: weakref.WeakSet[SecretRegistry] = weakref.WeakSet()


def _after_fork() -> None:
    for registry in _registries:
        registry._lock = RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _mask_fields(value: object, names: frozenset[str], mask: str) -> object:
    if isinstance(value, (Mapping, list, tuple, deque)):
        return transform(value, lambda v: v, names, mask)
    return value


_STANDARD_FIELDS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}
_STANDARD_FOLDED = frozenset(name.casefold() for name in _STANDARD_FIELDS)


class RedactingFormatter(logging.Formatter):
    """Redact a text handler's entire output after interpolation and traceback rendering."""

    def __init__(
        self,
        registry: SecretRegistry | None = None,
        fmt: str | None = None,
        datefmt: str | None = None,
        *,
        mask_extra: Collection[str] = (),
        mask: str | None = None,
    ) -> None:
        super().__init__(fmt, datefmt)
        self._registry = registry
        if mask is None and registry is not None:
            self._replacement = registry._replacement
        else:
            self._replacement = _Replacement("***" if mask is None else mask)
        if isinstance(mask_extra, str):
            raise TypeError("Pass a collection of extra field names")
        names = frozenset(name.casefold() for name in mask_extra)
        if _STANDARD_FOLDED.intersection(names):
            raise ValueError("mask_extra only accepts custom LogRecord fields")
        # Field names match regardless of case, like HTTP header names.
        self._mask_extra = names
        self._inner: logging.Formatter | None = None
        self._binary = False

    @classmethod
    def wrap(
        cls,
        registry: SecretRegistry | None,
        formatter: logging.Formatter,
        *,
        mask_extra: Collection[str] = (),
        mask: str | None = None,
        binary: bool | None = None,
    ) -> "RedactingFormatter":
        """Redact the output of another formatter, such as a JSON or structlog formatter.

        The wrapped formatter renders a copy of each record, so its cached exception text
        never reaches the record that other handlers see.

        A formatter that returns bytes, such as python-logstash's, gets bytes back, including
        the fixed line that replaces a record that failed to format. Its handler would raise on
        a ``str`` and print the original record to stderr. ``binary=None`` detects
        python-logstash formatters; pass ``binary=True`` for another formatter that returns bytes.
        """
        if not isinstance(formatter, logging.Formatter):
            raise TypeError("Expected a logging.Formatter")
        wrapper = cls(registry, mask_extra=mask_extra, mask=mask)
        wrapper._inner = formatter
        if binary is None:
            binary = type(formatter).__module__.split(".")[0] == "logstash"
        wrapper._binary = bool(binary)
        return wrapper

    def format(self, record: logging.LogRecord) -> str:
        try:
            # Formatter caches the unredacted exception text on the record it receives.
            local_record = copy.copy(record)
            if self._mask_extra:
                for name, value in vars(local_record).items():
                    if name.casefold() in self._mask_extra:
                        vars(local_record)[name] = self._replacement.text
                    elif name in {"msg", "args"} or name not in _STANDARD_FIELDS:
                        vars(local_record)[name] = _mask_fields(
                            value, self._mask_extra, self._replacement.text
                        )
            if self._inner is None:
                rendered = super().format(local_record)
            else:
                rendered = self._inner.format(local_record)
            if isinstance(rendered, (bytes, bytearray)):
                # python-logstash formatters return UTF-8 JSON bytes, which the handler sends as is.
                self._binary = True
                text = bytes(rendered).decode("utf-8", "surrogateescape")
                return self._redact_rendered(text).encode("utf-8", "surrogateescape")  # ty: ignore[invalid-explicit-return]
            return self._redact_rendered(rendered)
        except Exception:  # noqa: BLE001 - omit the entire record on a formatting failure
            # StreamHandler.handleError can otherwise echo the original message and args.
            if self._binary:
                return b"[log record omitted: formatting failed]"  # ty: ignore[invalid-explicit-return]
            return "[log record omitted: formatting failed]"

    def _redact_rendered(self, rendered: str) -> str:
        fields = (
            frozenset(json_value_spans(rendered, self._mask_extra))
            if self._mask_extra and "{" in rendered
            else frozenset()
        )
        if self._registry is None:
            return self._replacement.render(rendered, [], fields) if fields else rendered
        if not fields and self._replacement is self._registry._replacement:
            return self._registry.redact(rendered)
        return self._registry._redact_text(rendered, fields, self._replacement)
