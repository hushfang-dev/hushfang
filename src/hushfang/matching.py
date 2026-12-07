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
from operator import itemgetter
from typing import Literal
from urllib.parse import quote_from_bytes, unquote_to_bytes

from .crypto import Triple, key_anchors, key_spans, phrase_spans
from .signatures import MAX_SIGNING_KEYS, jwt_spans

TokenMode = Literal["auto", "exact", "delimited"]

_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
_BASIC = re.compile(
    r"(?<![\w-])Basic[ \t]+([A-Za-z0-9+/]+={0,2})(?![\w+/=_-])",
    re.ASCII | re.IGNORECASE,
)
_ESCAPE = re.compile(r"%[0-9A-F]{2}")
_URL_OCTETS = re.compile(r"(?:%[0-9a-fA-F]{2})+")
_QUOTED = re.compile(
    r'(?:(?<!\w)b)?"(?:[^"\\\x00-\x1f]++|\\.)*+"'
    r"|(?<!\w)b?'(?:[^'\\\x00-\x1f]++|\\.)*+'"
)
_QUOTED_ESCAPE = re.compile(
    r"\\u[dD][89aAbB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}"
    r"""|\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|\\x[0-9a-fA-F]{2}|\\['"\\/bfnrt]"""
)
_BYTES_ESCAPE = re.compile(r"""(?:\\x[0-9a-fA-F]{2})+|\\['"\\bfnrt]""")
_MIN_FRAGMENT = 10
_BASE64ISH = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_URL_DELIMITERS = re.compile(r"[/?#@:]")
_MIN_PIECE = 6
# A shorter piece matches only as a whole word, such as a port or host in a parser error.
_MIN_SHORT_PIECE = 4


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
        if _BASE64ISH.fullmatch(text):
            # Base64 keys (cloud account keys, AWS secret keys) contain + / and padding, which
            # end a token. Learn the unpadded value and its long runs for truncated output.
            trimmed = text.rstrip("=")
            tokens.add(trimmed)
            tokens.update(run for run in re.split(r"[+/]", trimmed) if len(run) > _MIN_FRAGMENT)
    if "'" in text or "\\" in text:
        # libpq conninfo strings (psycopg make_conninfo, conn.info.dsn) escape both characters.
        conninfo = text.replace("\\", "\\\\").replace("'", "\\'")
        forms.update((conninfo, repr(conninfo)[1:-1], json.dumps(conninfo)[1:-1]))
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
    edges: dict[str, tuple[int, int]] = field(default_factory=dict)
    # Spellings in which any run of 15 or more characters identifies the secret, unless the
    # registry matches exact values only.
    fragment_forms: set[str] = field(default_factory=set)
    bounded_forms: set[str] = field(default_factory=set)
    # Keys that can sign a JWT: HMAC secrets in registration order, and RSA moduli and
    # public exponents of registered private keys.
    signing_keys: list[bytes] = field(default_factory=list)
    rsa_keys: set[tuple[int, int]] = field(default_factory=set)


def _random_piece(text: str, minimum: int = _MIN_PIECE) -> bool:
    return (
        len(text) >= minimum
        and any(c.isdigit() for c in text)
        and any(c.isalpha() for c in text)
        and (
            (any(c.islower() for c in text) and any(c.isupper() for c in text))
            or not text.isalnum()
        )
        and not any(c.isspace() for c in text)
    )


def _delimited_pieces(password: str, minimum: int = _MIN_PIECE) -> set[str]:
    """Pieces that a URL parser reports as a host, port or path when a password is not escaped.

    redis-py puts the text after an unescaped slash into a port error, and SQLAlchemy and
    pymongo report the text after an unescaped # or @ as the host, which urlsplit lower-cases.
    """
    cuts = [m.start() for m in _URL_DELIMITERS.finditer(password)]
    if not cuts:
        return set()
    bounds = [-1, *cuts, len(password)]
    # Each run between delimiters, and each prefix or suffix ending at a delimiter.
    parts = {password[left + 1 : right] for left, right in zip(bounds, bounds[1:], strict=False)}
    parts.update(password[:cut] for cut in cuts)
    parts.update(password[cut + 1 :] for cut in cuts)
    return {form for part in parts if _random_piece(part, minimum) for form in (part, part.lower())}


def add_pieces(password: str, batch: "Registration") -> None:
    """Pieces of six or more characters match anywhere; shorter ones only as whole words."""
    pieces = _delimited_pieces(password)
    batch.forms.update(pieces)
    batch.bounded_forms.update(_delimited_pieces(password, _MIN_SHORT_PIECE) - pieces)


def random_base64(text: str) -> bool:
    """A Base64 value with `+` or `/`, such as a cloud account key or an AWS secret key.

    Every run of it is random, so a cut that keeps only short runs between `+` and `/` still
    identifies it. A hyphenated label or a path is not Base64 of this shape."""
    trimmed = text.rstrip("=")
    return (
        20 <= len(trimmed) <= 128
        and bool(re.fullmatch(r"[A-Za-z0-9+/]+", trimmed))
        and ("+" in trimmed or "/" in trimmed)
        and any(c.isdigit() for c in trimmed)
        and any(c.islower() for c in trimmed)
        and any(c.isupper() for c in trimmed)
    )


def _looks_like_token(text: str) -> bool:
    return (
        len(text) >= 12
        and bool(_TOKEN.fullmatch(text))
        and any(c.isdigit() for c in text)
        and any(c.isalpha() for c in text)
    )


def _has_prefix(values: tuple[str, ...], prefix: str) -> bool:
    pos = bisect_left(values, prefix)
    return pos < len(values) and values[pos].startswith(prefix)


def merged_spans(spans: list[tuple[int, int]]) -> Iterator[tuple[int, int]]:
    if not spans:
        return
    spans.sort()
    left, right = spans[0]
    for start, end in spans[1:]:
        if start > right:
            yield left, right
            left = start
        right = max(right, end)
    yield left, right


# Every position that no word character precedes. `\w` is `str.isalnum()` plus `_`, so this
# is a superset of the starts that `_bounded` accepts: it also counts a combining mark as a
# break, and `_bounded` then rejects the match.
_WORD_STARTS = re.compile(r"(?<!\w)(?=.)", re.DOTALL)


def _word_char(char: str) -> bool:
    return char.isalnum() or char == "_" or unicodedata.category(char).startswith("M")


def _bounded(text: str, start: int, end: int) -> bool:
    return (not start or not _word_char(text[start - 1])) and (
        end == len(text) or not _word_char(text[end])
    )


def _nested_json_units(
    text: str, start: int, end: int, units: list[tuple[int, int, str]]
) -> Iterator[tuple[int, int, str]]:
    # Another decoding layer is meaningful only inside an actual serialized document.
    # A regular string containing a literal backslash followed by n stays literal.
    if not units or not text[start:end].strip().startswith(("{", "[")):
        return
    pieces = []
    offsets = [start]
    cursor = start
    for left, right, decoded in units:
        pieces.extend((text[cursor:left], decoded))
        offsets.extend(range(cursor + 1, left + 1))
        offsets.append(right)
        cursor = right
    pieces.append(text[cursor:end])
    offsets.extend(range(cursor + 1, end + 1))
    inner = "".join(pieces)
    try:
        json.loads(inner, parse_int=str)
    except (ValueError, RecursionError):
        return
    for left, right, decoded in _escaped_units(inner):
        yield offsets[left], offsets[right], decoded


def _escaped_units(text: str) -> Iterator[tuple[int, int, str]]:
    for match in _URL_OCTETS.finditer(text):
        yield (
            match.start(),
            match.end(),
            unquote_to_bytes(match[0]).decode("utf-8", "surrogateescape"),
        )
    if "\\" in text:
        for quoted in _QUOTED.finditer(text):
            is_bytes = text[quoted.start()] == "b"
            escapes = _BYTES_ESCAPE if is_bytes else _QUOTED_ESCAPE
            start = quoted.start() + (2 if is_bytes else 1)
            end = quoted.end() - 1
            units = []
            for match in escapes.finditer(text, start, end):
                unit = match[0]
                if is_bytes and unit[1] == "x":
                    octets = bytes.fromhex(unit.replace("\\x", ""))
                    cursor = match.start()
                    for char in octets.decode("utf-8", "surrogateescape"):
                        next_cursor = cursor + 4 * len(char.encode("utf-8", "surrogateescape"))
                        units.append((cursor, next_cursor, char))
                        cursor = next_cursor
                    continue
                elif unit[1] in ("x", "U"):
                    ordinal = int(unit[2:], 16)
                    if ordinal > 0x10FFFF:
                        continue
                    decoded = chr(ordinal)
                elif unit == "\\'":
                    decoded = "'"
                else:
                    decoded = json.loads('"' + unit + '"')
                units.append((match.start(), match.end(), decoded))
            yield from _nested_json_units(text, start, end, units)
            yield from units


def _word_neighbor(
    text: str, offset: int, *, left: bool, units: list[tuple[int, int, str]]
) -> bool:
    if offset < 0 or offset >= len(text):
        return False
    i = bisect_right(units, offset, key=itemgetter(0)) - 1
    if i >= 0:
        _, end, decoded = units[i]
        if offset < end:
            return _word_char(decoded[-1] if left else decoded[0])
    return _word_char(text[offset])


def _short_word_spans(
    text: str, short: list[tuple[int, int]], *, join: bool
) -> Iterator[tuple[int, int]]:
    if not short:
        return
    units: list[tuple[int, int, str]] = []
    if "%" in text or "\\" in text:
        # Keep the entire serialized spelling of a composed escape. Its inner
        # backslash spelling can occupy part of the same source range.
        for unit in sorted(_escaped_units(text), key=lambda u: (u[0], -u[1])):
            if not units or unit[0] >= units[-1][1]:
                units.append(unit)
    if units:
        # Escape syntax can contain a registered letter (e.g. n in a JSON newline).
        # Exclude it before joining adjacent literal credentials.
        literals = []
        for start, end in short:
            i = bisect_left(units, end, key=itemgetter(0))
            if i == 0 or units[i - 1][1] <= start:
                literals.append((start, end))
        short = literals
    for start, end in merged_spans(short) if join else short:
        if not units:
            if _bounded(text, start, end):
                yield start, end
        elif not _word_neighbor(text, start - 1, left=True, units=units) and not _word_neighbor(
            text, end, left=False, units=units
        ):
            yield start, end


def _cut_word(values: tuple[str, ...], prefix: str) -> bool:
    # A hyphenated public label may be an entire component of a longer credential.
    # Only accept a word-like edge when the client cut through a component.
    for first, last in (("A", "Z"), ("a", "z")):
        i = bisect_left(values, prefix + first)
        if i < len(values) and values[i].startswith(prefix) and values[i][len(prefix)] <= last:
            return True
    return False


@dataclass(frozen=True, slots=True, repr=False)
class Matcher:
    forms: frozenset[str] = frozenset()
    passwords: frozenset[bytes] = frozenset()
    prefixes: tuple[str, ...] = ()
    suffixes: tuple[str, ...] = ()

    anchors: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    token_anchors: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    phrases: frozenset[Triple] = frozenset()
    han: bool = False
    edges: dict[str, tuple[int, int]] = field(default_factory=dict)
    bounded_forms: frozenset[str] = frozenset()
    signing_keys: tuple[bytes, ...] = ()
    rsa_keys: frozenset[tuple[int, int]] = frozenset()

    form_lengths: tuple[int, ...] = ()
    bounded_lengths: tuple[int, ...] = ()
    jwt_cache: dict[str, bool] = field(default_factory=dict)

    def extend(self, batch: Registration, mode: TokenMode) -> "Matcher":
        tokens = batch.tokens
        if mode == "auto":
            tokens = {t for t in tokens if _looks_like_token(t)}
        prefixes = tuple(sorted(set(self.prefixes).union(tokens))) if mode != "exact" else ()
        token_anchors = self.token_anchors.copy()
        anchors = self.anchors.copy()
        additions = key_anchors(batch.key_forms)
        if mode != "exact":
            for anchor, positions in key_anchors(batch.fragment_forms).items():
                additions.setdefault(anchor, []).extend(positions)
            for anchor, positions in key_anchors(tokens).items():
                if (
                    sum(
                        any(test(c) for c in anchor)
                        for test in (str.islower, str.isupper, str.isdigit)
                    )
                    >= 2
                ):
                    if mode == "auto":
                        token_anchors[anchor] = list(
                            dict.fromkeys([*token_anchors.get(anchor, ()), *positions])
                        )
                    else:
                        additions.setdefault(anchor, []).extend(positions)
        for key, positions in additions.items():
            anchors[key] = list(dict.fromkeys([*anchors.get(key, ()), *positions]))
        return Matcher(
            self.forms.union(batch.forms),
            self.passwords.union(batch.passwords),
            prefixes,
            tuple(sorted(value[::-1] for value in prefixes)),
            anchors,
            token_anchors,
            self.phrases.union(batch.phrases),
            self.han or batch.han,
            {**self.edges, **batch.edges},
            self.bounded_forms.union(batch.bounded_forms),
            tuple(dict.fromkeys((*self.signing_keys, *batch.signing_keys)))[:MAX_SIGNING_KEYS],
            self.rsa_keys.union(batch.rsa_keys),
            tuple(sorted(set(self.form_lengths).union(map(len, batch.forms)))),
            tuple(sorted(set(self.bounded_lengths).union(map(len, batch.bounded_forms)))),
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

    def _bounded_spans(self, text: str) -> Iterator[tuple[int, int]]:
        """Short pieces that stand as whole words."""
        lengths = self.bounded_lengths
        size = len(text)
        if len(self.bounded_forms) * 8 < size * len(lengths):
            for form in self.bounded_forms:
                pos = text.find(form)
                while pos != -1:
                    if _bounded(text, pos, pos + len(form)):
                        yield pos, pos + len(form)
                    pos = text.find(form, pos + 1)
            return
        # A large registry: look up the words of the record instead of finding each piece.
        # A whole word starts where no word character precedes it.
        for start in _WORD_STARTS.finditer(text):
            begin = start.start()
            for width in lengths:
                end = begin + width
                if end > size:
                    break
                if text[begin:end] in self.bounded_forms and _bounded(text, begin, end):
                    yield begin, end

    def spans(self, text: str, mode: TokenMode) -> Iterator[tuple[int, int]]:
        short = []
        for start, end in self._literal_spans(text):
            if mode != "exact" and end - start <= 4 and text[start:end].isalpha():
                short.append((start, end))
                continue
            yield start, end
        # Two overlapping short credentials can cover an entire identifier together.
        yield from _short_word_spans(text, short, join=mode == "auto")
        if self.bounded_forms:
            yield from self._bounded_spans(text)
        if self.prefixes:
            for token in _TOKEN.finditer(text):
                value = token[0]
                if len(value) < _MIN_FRAGMENT:
                    continue
                if value.isalpha() and (value.islower() or value.istitle() or value.isupper()):
                    continue
                if mode == "auto" and (
                    not _bounded(text, *token.span()) or not any(c.isalpha() for c in value)
                ):
                    continue
                edge = _has_prefix
                if mode == "auto" and not any(c.isdigit() for c in value):
                    if value.isalpha():
                        continue
                    edge = _cut_word
                if edge(self.prefixes, value) or edge(self.suffixes, value[::-1]):
                    yield token.span()
                elif self.token_anchors and len(value) >= 15 and any(c.isalpha() for c in value):
                    if any(
                        start == 0 and end == len(value)
                        for start, end in key_spans(value, self.token_anchors)
                    ):
                        yield token.span()
        if self.anchors:
            yield from key_spans(text, self.anchors, self.edges)
        if self.signing_keys or self.rsa_keys:
            yield from jwt_spans(text, self.signing_keys, self.rsa_keys, self.jwt_cache)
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
