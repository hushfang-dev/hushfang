"""Mask configured object members while retaining the surrounding log text verbatim."""

import re
from collections.abc import Iterator
from json import JSONDecodeError, JSONDecoder

# raw_decode supplies character offsets. Keeping number tokens as text avoids Python's
# integer conversion limit and preserves the spelling of public numbers.
_DECODER = JSONDecoder(parse_int=str, parse_float=str)
_OBJECT = re.compile(r'\{[ \t\r\n]*"')
_SEPARATOR = re.compile(r"[ \t\r\n]*:[ \t\r\n]*")


def json_value_spans(text: str, names: frozenset[str]) -> Iterator[tuple[int, int]]:
    """Yield value spans for members whose casefolded key is in ``names``."""
    cursor = 0
    while candidate := _OBJECT.search(text, cursor):
        try:
            _, end = _DECODER.raw_decode(text, candidate.start())
        except JSONDecodeError as error:
            # Logs also contain ordinary braces. Resume at the first invalid token.
            cursor = max(candidate.end(), error.pos)
            continue

        # Walk string tokens inside this validated object, including nested objects
        # and repeated keys. A quoted example inside a string is one token.
        cursor = candidate.start() + 1
        while (quote := text.find('"', cursor, end)) != -1:
            token, cursor = _DECODER.raw_decode(text, quote)
            if token.casefold() in names and (colon := _SEPARATOR.match(text, cursor)):
                _, cursor = _DECODER.raw_decode(text, colon.end())
                yield colon.end(), cursor
        cursor = end


def json_string_spans(text: str) -> Iterator[tuple[int, int]]:
    """Locate string interiors when a replacement needs JSON escaping."""
    cursor = 0
    for candidate in re.finditer(r"[\[{]", text):
        if candidate.start() < cursor:
            continue
        try:
            _, end = _DECODER.raw_decode(text, candidate.start())
        except (JSONDecodeError, RecursionError):
            continue
        cursor = candidate.start() + 1
        while (quote := text.find('"', cursor, end)) != -1:
            _, cursor = _DECODER.raw_decode(text, quote)
            yield quote + 1, cursor - 1
        cursor = end
