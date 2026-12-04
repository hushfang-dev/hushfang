import base64
import copy
import json
import logging
from collections.abc import Collection, Iterator
from threading import RLock
from urllib.parse import quote_from_bytes, unquote_to_bytes, urlsplit

from pydantic import AnyUrl, BaseModel, Secret, SecretBytes, SecretStr


def _spellings(data: bytes, text: str | None) -> set[str]:
    if not data:
        return set()
    escaped = quote_from_bytes(data, safe="")
    forms = {
        repr(data),
        data.hex(),
        data.hex().upper(),
        base64.b64encode(data).decode("ascii"),
        base64.urlsafe_b64encode(data).decode("ascii"),
        escaped,
        escaped.replace("%20", "+"),
        quote_from_bytes(data),
    }
    if text is not None:
        forms.update(
            (
                text,
                repr(text)[1:-1],
                json.dumps(text)[1:-1],
                json.dumps(text, ensure_ascii=False)[1:-1],
            )
        )
    return forms


def _byte_spellings(data: bytes) -> set[str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    return _spellings(data, text)


def _representations(secret: SecretStr | SecretBytes | Secret[AnyUrl]) -> set[str]:
    if not isinstance(secret, (SecretStr, SecretBytes, Secret)):
        raise TypeError("Expected a Pydantic secret wrapper")
    value = secret.get_secret_value()
    if isinstance(value, AnyUrl):
        value = str(value)
    if isinstance(value, bytes):
        return _byte_spellings(value)
    if not isinstance(value, str):
        raise TypeError(
            "Register an explicit text or bytes representation for this secret"
        )

    forms = _spellings(value.encode("utf-8", errors="surrogatepass"), value)
    if not value.lower().startswith(("http://", "https://")):
        return forms
    try:
        url = urlsplit(value)
        if not url.hostname or not url.password:
            return forms
    except ValueError:
        return forms
    password = unquote_to_bytes(url.password)
    forms.update(_byte_spellings(password))
    credentials = unquote_to_bytes(url.username or "") + b":" + password
    forms.add(base64.b64encode(credentials).decode("ascii"))
    try:
        latin1 = credentials.decode("utf-8").encode("latin-1")
    except UnicodeError:
        return forms
    forms.add(base64.b64encode(latin1).decode("ascii"))
    return forms


def _model_secrets(
    model: BaseModel,
) -> Iterator[SecretStr | SecretBytes | Secret[AnyUrl]]:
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
                pending.extend(
                    fields[k] for k in type(item).model_fields if k in fields
                )
                if item.model_extra:
                    pending.append(item.model_extra)
            elif isinstance(item, dict):
                visited.add(id(item))
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, (list, tuple, set, frozenset)):
                visited.add(id(item))
                pending.extend(item)


class SecretRegistry:
    """An application-owned set of exact spellings. Registration is atomic."""

    def __init__(self) -> None:
        self._forms: frozenset[str] = frozenset()
        self._lock = RLock()

    def register(self, *secrets: SecretStr | SecretBytes | Secret[AnyUrl]) -> None:
        forms: set[str] = set()
        for secret in secrets:
            forms.update(_representations(secret))
        with self._lock:
            self._forms = self._forms.union(forms)

    def register_model(self, model: BaseModel) -> None:
        self.register(*_model_secrets(model))

    def clear(self) -> None:
        with self._lock:
            self._forms = frozenset()

    def redact(self, text: str) -> str:
        """Replace the union of matching ranges, including overlapping occurrences."""
        with self._lock:
            forms = self._forms
        spans = []
        for form in forms:
            start = text.find(form)
            while start != -1:
                spans.append((start, start + len(form)))
                start = text.find(form, start + 1)
        if not spans:
            return text

        spans.sort()
        start, end = spans[0]
        parts = [text[:start], "***"]
        for start, stop in spans[1:]:
            if start > end:
                parts.extend((text[end:start], "***"))
            end = max(end, stop)
        parts.append(text[end:])
        return "".join(parts)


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
        reserved = logging.makeLogRecord({}).__dict__.keys() | {"message", "asctime"}
        if reserved.intersection(mask_extra):
            raise ValueError("mask_extra only accepts custom LogRecord fields")
        self._mask_extra = frozenset(mask_extra)

    def format(self, record: logging.LogRecord) -> str:
        try:
            # Formatter caches the unredacted exception text on the record it receives.
            local_record = copy.copy(record)
            for name in self._mask_extra:
                if name in local_record.__dict__:
                    local_record.__dict__[name] = "***"
            rendered = super().format(local_record)
            return self._registry.redact(rendered)
        except Exception:  # noqa: BLE001 - omit the entire record on a formatting failure
            # StreamHandler.handleError can otherwise echo the original message and args.
            return "[log record omitted: formatting failed]"
