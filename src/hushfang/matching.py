"""Build representations once per registration and match them on the rendered event."""

import base64
import binascii
import json
import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
from html import escape
from urllib.parse import parse_qsl, quote_from_bytes, unquote_to_bytes, urlsplit

from pydantic import AnyUrl, Secret, SecretBytes, SecretStr

from .crypto import (
    Triple,
    key_anchors,
    key_encodings,
    key_material,
    key_spans,
    phrase_spans,
    phrase_triples,
)
from .types import SecretKey, SecretMnemonic, SecretSeed, _aliases, _Guarded

SupportedSecret = SecretStr | SecretBytes | Secret[AnyUrl] | SecretKey

_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
_BASIC = re.compile(
    r"(?<![\w-])Basic[ \t]+([A-Za-z0-9+/]+={0,2})(?![\w+/=_-])", re.ASCII | re.IGNORECASE
)
_ESCAPE = re.compile(r"%[0-9A-F]{2}")
_SECRET_PARAMETER = re.compile(r"key|token|secret|pass|auth|sig", re.IGNORECASE)
_URL_SCHEME = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
_MIN_FRAGMENT = 10


def _encoded(data: bytes) -> set[str]:
    if not data:
        return set()
    encoded = base64.b64encode(data).decode("ascii")
    urlsafe = base64.urlsafe_b64encode(data).decode("ascii")
    escaped = quote_from_bytes(data, safe="")
    urls = {escaped, escaped.replace("%20", "+"), quote_from_bytes(data)}
    return {
        repr(data),
        data.hex(),
        data.hex().upper(),
        encoded,
        urlsafe,
        encoded.rstrip("="),
        urlsafe.rstrip("="),
        base64.b32encode(data).decode("ascii"),
        *urls,
        *(_ESCAPE.sub(lambda m: m[0].lower(), url) for url in urls),
        data.decode("utf-8", errors="surrogateescape"),
    }


def _add_text(text: str, forms: set[str], passwords: set[bytes], tokens: set[str]) -> None:
    if not text:
        return
    if len(text) > _MIN_FRAGMENT and not any(char.isspace() for char in text):
        tokens.add(text)
    for value in {unicodedata.normalize(mode, text) for mode in ("NFC", "NFD", "NFKC", "NFKD")} | {
        text
    }:
        forms.update(
            (
                value,
                repr(value)[1:-1],
                json.dumps(value)[1:-1],
                json.dumps(value, ensure_ascii=False)[1:-1],
            )
        )
        markup = escape(value, quote=False)
        if markup != value or '"' in value or "'" in value:
            # Text nodes leave quotes alone. Attribute serializers can escape either or both.
            html_attr = escape(value)
            forms.update(
                (
                    markup,
                    markup.replace('"', "&quot;"),
                    markup.replace("'", "&apos;"),
                    html_attr,
                    html_attr.replace("&#x27;", "&apos;"),
                )
            )
        encodings = {value.encode("utf-8", errors="surrogatepass")}
        if all(ord(char) <= 255 for char in value):
            encodings.add(value.encode("latin-1"))
        for data in encodings:
            forms.update(_encoded(data))
        passwords.update(encodings)


def _add_bytes(data: bytes, forms: set[str], passwords: set[bytes], tokens: set[str]) -> None:
    if not data:
        return
    passwords.add(data)
    forms.update(_encoded(data))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return
    _add_text(text, forms, passwords, tokens)


@dataclass(repr=False)
class Registration:
    forms: set[str] = field(default_factory=set)
    passwords: set[bytes] = field(default_factory=set)
    tokens: set[str] = field(default_factory=set)
    key_forms: set[str] = field(default_factory=set)
    phrases: set[Triple] = field(default_factory=set)
    han: bool = False


def _looks_like_token(text: str) -> bool:
    return (
        len(text) >= 12
        and bool(_TOKEN.fullmatch(text))
        and any(c.isdigit() for c in text)
        and any(c.isalpha() for c in text)
    )


def add_secret(secret: SupportedSecret, batch: Registration) -> None:
    forms, passwords, tokens = batch.forms, batch.passwords, batch.tokens
    if not isinstance(secret, (SecretStr, SecretBytes, Secret)):
        raise TypeError("Expected a Pydantic secret wrapper")
    if isinstance(secret, _Guarded):
        forms.update(alias for alias in _aliases(secret) if alias)
    value = secret.get_secret_value()
    if isinstance(secret, SecretMnemonic):
        phrases, han = phrase_triples(secret.get_secret_value())
        batch.phrases.update(phrases)
        batch.han |= han
    if isinstance(secret, SecretKey):
        # Generic suffix matching would classify the public half of an Ed25519 keypair as private.
        tokens = set()
        original = secret.get_secret_value()
        raw = key_material(original)
        if raw:
            passwords.add(raw)
            # A 64-byte keypair may include a public half. Learn the complete envelope
            # and the private half, but only index private bytes for partial matching.
            key_forms = key_encodings(raw) | _encoded(raw)
            forms.update(key_forms)
            if len(raw) == 64 and not isinstance(secret, SecretSeed):
                passwords.add(raw[:32])
                key_forms = key_encodings(raw[:32]) | _encoded(raw[:32])
                forms.update(key_forms)
            if len(raw) <= 256:
                batch.key_forms.update(key_forms)
        if isinstance(original, str) and raw and len(raw) != 64 and len(original) <= 512:
            batch.key_forms.add(original)
    if isinstance(value, AnyUrl):
        value = str(value)
    if isinstance(value, bytes):
        if not isinstance(secret, SecretKey):
            try:
                value.decode("utf-8")
            except UnicodeDecodeError:
                encodings = key_encodings(value)
                forms.update(encodings)
                if len(value) <= 256:
                    batch.key_forms.update(encodings)
        _add_bytes(value, forms, passwords, tokens)
        return
    if not isinstance(value, str):
        raise TypeError("Register an explicit text or bytes representation for this secret")
    _add_text(value, forms, passwords, tokens)
    stripped = value.strip()
    if stripped and stripped != value:
        _add_text(stripped, forms, passwords, tokens)
    for part in stripped.split():
        if part != stripped and _looks_like_token(part):
            _add_text(part, forms, passwords, tokens)
    if not _URL_SCHEME.match(value):
        return
    rest = value.partition("://")[2]
    authority = re.split(r"[/#?]", rest, maxsplit=1)[0]
    candidates: set[str] = set()
    if "@" in authority:
        candidates.add(authority.rpartition("@")[0])
    elif ":" in authority and "@" in rest:
        # A raw delimiter can split a malformed password across URL components.
        candidates.add(rest.rpartition("@")[0])
    try:
        url = urlsplit(value)
        if not url.hostname:
            return
    except ValueError:
        if "@" in rest:
            candidates.add(rest.rpartition("@")[0])
        url = urlsplit("https://example.invalid" + rest[len(authority) :])
    for candidate in candidates:
        _add_userinfo(candidate, forms, passwords, tokens)
    for segment in url.path.split("/"):
        decoded = unquote_to_bytes(segment)
        if _looks_like_token(decoded.decode("ascii", "ignore")):
            _add_bytes(decoded, forms, passwords, tokens)
    for key, component in parse_qsl(url.query, errors="surrogateescape"):
        if (
            _SECRET_PARAMETER.search(key)
            or (len(component) >= 16 and not any(c.isspace() for c in component))
            or _looks_like_token(component)
        ):
            _add_bytes(
                component.encode("utf-8", errors="surrogateescape"), forms, passwords, tokens
            )


def _add_userinfo(userinfo: str, forms: set[str], passwords: set[bytes], tokens: set[str]) -> None:
    raw_user, _, raw_password = userinfo.partition(":")
    user = unquote_to_bytes(raw_user)
    password = unquote_to_bytes(raw_password)
    _add_bytes(password or user, forms, passwords, tokens)
    if password and _looks_like_token(user.decode("ascii", "ignore")):
        _add_bytes(user, forms, passwords, tokens)
    if raw_password:
        forms.add(raw_password)
    pair = user + b":" + password
    for data in {
        pair,
        unquote_to_bytes(userinfo),
        (raw_user + ":" + raw_password).encode("utf-8", errors="surrogatepass"),
        userinfo.encode("utf-8", errors="surrogatepass"),
    }:
        forms.add(base64.b64encode(data).decode("ascii"))
    try:
        latin1 = pair.decode("utf-8").encode("latin-1")
    except UnicodeError:
        return
    forms.add(base64.b64encode(latin1).decode("ascii"))


def _has_prefix(values: tuple[str, ...], prefix: str) -> bool:
    pos = bisect_left(values, prefix)
    return pos < len(values) and values[pos].startswith(prefix)


@dataclass(frozen=True, slots=True, repr=False)
class Matcher:
    forms: frozenset[str] = frozenset()
    passwords: frozenset[bytes] = frozenset()
    prefixes: tuple[str, ...] = ()
    suffixes: tuple[str, ...] = ()

    anchors: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    phrases: frozenset[Triple] = frozenset()
    han: bool = False

    form_lengths: tuple[int, ...] = ()

    def extend(self, batch: Registration, delimited: bool) -> "Matcher":
        prefixes = tuple(sorted(set(self.prefixes).union(batch.tokens))) if delimited else ()
        anchors = self.anchors.copy()
        additions = key_anchors(batch.key_forms)
        if delimited:
            for anchor, positions in key_anchors(batch.tokens).items():
                if (
                    sum(
                        any(test(c) for c in anchor)
                        for test in (str.islower, str.isupper, str.isdigit)
                    )
                    >= 2
                ):
                    additions.setdefault(anchor, []).extend(positions)
        for key, positions in additions.items():
            anchors[key] = list(dict.fromkeys([*anchors.get(key, ()), *positions]))
        return Matcher(
            self.forms.union(batch.forms),
            self.passwords.union(batch.passwords),
            prefixes,
            tuple(sorted(value[::-1] for value in prefixes)),
            anchors,
            self.phrases.union(batch.phrases),
            self.han or batch.han,
            tuple(sorted(set(self.form_lengths).union(map(len, batch.forms)))),
        )

    def _literal_spans(self, text: str) -> Iterator[tuple[int, int]]:
        size = len(text)
        if not self.form_lengths or size < self.form_lengths[0]:
            return
        # Compare candidate lookups with full scans. A long form that cannot fit in this
        # record should never send a large registry back to scanning every spelling.
        if len(self.forms) >= size:
            stop = bisect_right(self.form_lengths, size)
            widest = self.form_lengths[stop - 1]
            # Hashing a substring also costs bytes. Favor native find on wide, varied inputs.
            if size * stop * (1 + widest // 64) <= len(self.forms):
                for width in self.form_lengths[:stop]:
                    for start in range(size - width + 1):
                        if text[start : start + width] in self.forms:
                            yield start, start + width
                return
        for form in self.forms:
            pos = text.find(form)
            while pos != -1:
                yield pos, pos + len(form)
                pos = text.find(form, pos + 1)

    def spans(self, text: str, delimited: bool) -> Iterator[tuple[int, int]]:
        for start, end in self._literal_spans(text):
            if delimited and end - start <= 4 and text[start:end].isalpha():
                if (start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_")) or (
                    end < len(text) and (text[end].isalnum() or text[end] == "_")
                ):
                    continue
            yield start, end
        if self.prefixes:
            for token in _TOKEN.finditer(text):
                value = token[0]
                if value.isalpha() and (value.islower() or value.istitle() or value.isupper()):
                    continue
                if len(value) >= _MIN_FRAGMENT and (
                    _has_prefix(self.prefixes, value) or _has_prefix(self.suffixes, value[::-1])
                ):
                    yield token.span()
        if self.anchors:
            yield from key_spans(text, self.anchors)
        if self.phrases:
            yield from phrase_spans(text, self.phrases, self.han)
        if self.passwords:
            for header in _BASIC.finditer(text):
                try:
                    decoded = base64.b64decode(header[1], validate=True)
                except (ValueError, binascii.Error):
                    continue
                _, colon, password = decoded.partition(b":")
                if colon and password in self.passwords:
                    yield header.span(1)
