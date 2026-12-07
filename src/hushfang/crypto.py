"""Recognition of explicitly registered private material, and the seed and master keys that
wallets derive from a recovery phrase. No signing."""

import base64
import binascii
import hashlib
import hmac
import json
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_WIF = {0x80, 0xEF, 0xB0, 0x9E, 0xCC, 0xF1}
_PRIVATE_VERSIONS = {bytes.fromhex(v) for v in ("0488ade4", "04358394")}
_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_HEX = re.compile(r"(?:0[xX])?((?:[0-9a-fA-F]{2})+)")
_MIN_CHUNK = 15
# Bound expensive base conversions to key-sized inputs. Exact masking still applies above this size.
_MAX_BASE_CONVERSION = 1785


def _base58(raw: bytes) -> str:
    leading = len(raw) - len(raw.lstrip(b"\x00"))
    number = int.from_bytes(raw)
    digits = []
    while number:
        number, digit = divmod(number, 58)
        digits.append(_ALPHABET[digit])
    return "1" * leading + "".join(reversed(digits))


def _checksum(payload: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]


def _scalar(raw: bytes) -> bool:
    return len(raw) == 32 and 0 < int.from_bytes(raw) < _ORDER


def _key_bytes(text: str) -> bytes | None:
    if text.startswith("-----BEGIN "):
        lines = text.strip().splitlines()
        label = lines[0].removeprefix("-----BEGIN ").removesuffix("-----")
        if (
            label
            in {
                "PRIVATE KEY",
                "ENCRYPTED PRIVATE KEY",
                "RSA PRIVATE KEY",
                "EC PRIVATE KEY",
                "OPENSSH PRIVATE KEY",
            }
            and len(lines) >= 3
            and lines[-1] == f"-----END {label}-----"
        ):
            try:
                return base64.b64decode("".join(lines[1:-1]), validate=True)
            except (ValueError, binascii.Error):
                return None
    if m := _HEX.fullmatch(text):
        return bytes.fromhex(m[1])
    if text.startswith("[") and len(text) <= 2048:
        try:
            seq = json.loads(text)
        except (ValueError, RecursionError):
            return None
        if (
            isinstance(seq, list)
            and len(seq) in (32, 64)
            and all(type(n) is int and 0 <= n <= 255 for n in seq)
        ):
            return bytes(seq)
        return None
    if not 32 <= len(text) <= 120:
        return None
    n = 0
    for char in text:
        digit = _ALPHABET.find(char)
        if digit < 0:
            return None
        n = 58 * n + digit
    raw = b"\x00" * (len(text) - len(text.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8)
    if len(raw) in (32, 64):
        return raw
    payload = raw[:-4]
    if raw[-4:] != _checksum(payload):
        return None
    if len(payload) in (33, 34) and payload[0] in _WIF:
        private = payload[1:33]
        if _scalar(private) and payload[33:] in (b"", b"\x01"):
            return private
    if (
        len(payload) == 78
        and payload[:4] in _PRIVATE_VERSIONS
        and payload[45] == 0
        and (payload[4] != 0 or payload[5:13] == bytes(8))
        and _scalar(payload[46:])
    ):
        return payload[46:]
    return None


def key_material(value: str | bytes) -> bytes | None:
    """Unknown or malformed textual keys keep their literal mask."""
    if isinstance(value, bytes):
        return value
    return _key_bytes(value.strip())


# BIP-39 phrases have 12 to 24 words in steps of three.
_MNEMONIC_LENGTHS = frozenset({12, 15, 18, 21, 24})
# BIP32 and SLIP-10 master key derivation: HMAC-SHA512 keys and the curve orders that a
# valid master key must stay below. Ed25519 accepts any 32-byte value.
_MASTER_CURVES = (
    (b"Bitcoin seed", _ORDER),
    (b"Nist256p1 seed", 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551),
    (b"ed25519 seed", None),
)


# Every depth-0 xprv or tprv starts with the same 16 Base58 characters, set by the version
# and the zero depth, fingerprint and child number. They identify no key.
MASTER_HEADER_CHARS = 16


def mnemonic_secrets(phrase: str) -> tuple[bytes | None, list[bytes], list[str]]:
    """The BIP-39 seed of a recovery phrase without a passphrase, its BIP32 and SLIP-10
    master private keys, and the extended private keys (xprv, tprv) that print the BIP32 one.

    A phrase of another length returns nothing. The checksum is not checked: wallets derive
    the seed from the words as typed, and a leak of the seed does not depend on it.
    """
    words = unicodedata.normalize("NFKD", phrase).split()
    if len(words) not in _MNEMONIC_LENGTHS:
        return None, [], []
    sentence = " ".join(words).encode("utf-8")
    seed = hashlib.pbkdf2_hmac("sha512", sentence, b"mnemonic", 2048)
    keys, extended = [], []
    for label, order in _MASTER_CURVES:
        digest = hmac.digest(label, seed, "sha512")
        # SLIP-10 retries with the digest until the key is valid; it fails with odds of 2^-127.
        while order and not 0 < int.from_bytes(digest[:32]) < order:
            digest = hmac.digest(label, digest, "sha512")
        key, chain = digest[:32], digest[32:]
        keys.append(key)
        if label == b"Bitcoin seed":
            for version in _PRIVATE_VERSIONS:
                payload = version + bytes(9) + chain + b"\x00" + key
                extended.append(_base58(payload + _checksum(payload)))
    return seed, keys, extended


# Group orders of the curves whose scalars code negates or reduces: secp256k1 (BIP340 negates
# a key whose point has an odd y), NIST P-256 and Ed25519 (little-endian scalars).
_CURVE_ORDERS = (
    _ORDER,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    2**252 + 27742317777372353535851937790883648493,
)


def _integer_renderings(number: int) -> set[str]:
    """Digits grouped by format specs, the float that `float(n)` prints, and the negated scalar
    `order - n` with its signed form `n - order`. Each keeps enough digits to identify a key."""
    forms = {
        f"{number:,}",
        f"{number:_}",
        f"{number:_x}",
        f"{number:_X}",
        f"{number:_b}",
        f"{number:_o}",
        f"{number:#_x}",
    }
    if number < 2**1023:
        value = float(number)
        # repr keeps up to 17 significant digits, enough to identify a key. The shorter `%e`
        # and `%g` spellings would match unrelated numbers.
        if len(re.sub(r"\D", "", repr(value).partition("e")[0])) >= 15:
            forms.update((repr(value), repr(value).replace("e+", "E+"), f"{value:.17g}"))
    for order in _CURVE_ORDERS:
        if 0 < number < order:
            negated = order - number
            forms.update(
                (
                    str(negated),
                    str(-negated),
                    f"{negated:064x}",
                    f"{negated:064X}",
                    f"0x{negated:064x}",
                    hex(negated),
                    "-" + hex(negated),
                )
            )
    return forms


def key_encodings(raw: bytes) -> set[str]:
    if not raw:
        return set()
    decimal_list = ",".join(str(n) for n in raw)
    forms = {
        raw.hex(" "),
        raw.hex(":"),
        raw.hex(" ").upper(),
        raw.hex(":").upper(),
        repr(raw)[2:-1],
        decimal_list,
        decimal_list.replace(",", ", "),
        "[" + decimal_list + "]",
        "[" + decimal_list.replace(",", ", ") + "]",
    }
    for prefix in ("0x", "0X"):
        forms.update((prefix + raw.hex(), prefix + raw.hex().upper()))
    if len(raw) <= _MAX_BASE_CONVERSION:
        forms.add(_base58(raw))
        try:
            decimal = str(int.from_bytes(raw))
        except ValueError:
            decimal = ""  # A process can lower the interpreter decimal-digit limit.
        if len(decimal) >= 10:
            forms.add(decimal)
    if len(raw) <= 256:
        # PEM and OpenSSH envelopes place the key after a header of any length, so its Base64
        # spelling starts at any of three alignments. Keep only the characters that encode
        # key bytes alone: SEC1 "EC PRIVATE KEY", Ed25519 PKCS#8 and OpenSSH keys.
        for shift in range(3):
            data = bytes(shift) + raw
            inner = base64.b64encode(data).decode("ascii")[4 if shift else 0 : len(data) // 3 * 4]
            if len(inner) >= 16:
                forms.add(inner)
    if len(raw) <= 64:
        # Ed25519, X25519, Monero and Cardano code reads scalars in little-endian order.
        reverse = raw[::-1]
        forms.update((reverse.hex(), reverse.hex().upper(), "0x" + reverse.hex()))
        little = str(int.from_bytes(raw, "little"))
        if len(little) >= 10:
            forms.add(little)
        # Bit strings appear where code derives checksums or entropy bits from a key.
        number = int.from_bytes(raw)
        if number.bit_length() >= 64:
            forms.update((bin(number), bin(number)[2:], format(number, f"0{8 * len(raw)}b")))
            forms.update((oct(number), oct(number)[2:]))
            forms.update(_integer_renderings(number))
            forms.update(_integer_renderings(int.from_bytes(raw, "little")))
    if _scalar(raw):
        for version in _WIF:
            for flag in (b"", b"\x01"):
                payload = bytes([version]) + raw + flag
                forms.add(_base58(payload + _checksum(payload)))
    return {form for form in forms if form}


def key_anchors(forms: set[str]) -> dict[str, list[tuple[str, int]]]:
    """Index overlapping anchors. Any span of at least 15 characters contains an indexed 8-gram."""
    anchors: dict[str, list[tuple[str, int]]] = {}
    for form in forms:
        for offset in range(0, len(form) - 7, 8):
            anchor = form[offset : offset + 8]
            if len(set(anchor)) >= 3:
                anchors.setdefault(anchor, []).append((form, offset))
    return anchors


# Line breaks that PEM bodies, JSON service-account files and reprs put inside a Base64 key.
_BREAKS = ("\\r\\n", "\\n", "\r\n", "\n")
_BASE64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


def _break_at(text: str, pos: int) -> int:
    for brk in _BREAKS:
        if text.startswith(brk, pos):
            return len(brk)
    return 0


def _break_before(text: str, pos: int) -> int:
    for brk in _BREAKS:
        if pos >= len(brk) and text.startswith(brk, pos - len(brk)):
            return len(brk)
    return 0


def _edge(text: str, pos: int, count: int, step: int) -> int:
    """Move over up to `count` Base64 characters from `pos`, across line breaks."""
    while count:
        if step < 0:
            probe = pos - _break_before(text, pos)
            if not probe or text[probe - 1] not in _BASE64_CHARS:
                break
        else:
            probe = pos + _break_at(text, pos)
            if probe >= len(text) or text[probe] not in _BASE64_CHARS:
                break
        pos = probe + step
        count -= 1
    return pos


def envelope_edges(raw: bytes) -> dict[str, tuple[int, int]]:
    """Base64 spellings of a key inside an envelope, with the characters next to each one
    that encode key bits together with header bits.

    A header of any length puts the key at one of three alignments. The characters that
    encode only key bytes are fixed, and the neighbouring 4-character group at each edge
    mixes key and envelope bits: two or three characters on each side carry key bits.
    """
    edges: dict[str, tuple[int, int]] = {}
    if not 16 <= len(raw) <= 256:
        return edges
    for shift in range(3):
        data = bytes(shift) + raw
        inner = base64.b64encode(data).decode("ascii")[4 if shift else 0 : len(data) // 3 * 4]
        left = (4 - shift) if shift else 0
        rest = len(data) % 3
        edges[inner] = (left, rest + 1 if rest else 0)
    return edges


def key_spans(
    text: str,
    anchors: dict[str, list[tuple[str, int]]],
    edges: dict[str, tuple[int, int]] | None = None,
) -> Iterator[tuple[int, int]]:
    # Find a maximal match once, even when a long representation contains many anchors.
    # A match continues across a line break when the form goes on after it, as a PEM key
    # or a service-account JSON file splits one Base64 body into lines.
    covered: dict[tuple[str, int], int] = {}
    for pos in range(len(text) - 7):
        for form, offset in anchors.get(text[pos : pos + 8], ()):
            diagonal = (form, pos - offset)
            if pos < covered.get(diagonal, 0):
                continue
            start, first = pos, offset
            while first:
                brk = _break_before(text, start)
                if brk and start > brk and text[start - brk - 1] == form[first - 1]:
                    start -= brk
                elif start and text[start - 1] == form[first - 1]:
                    start -= 1
                    first -= 1
                else:
                    break
            end, last = pos + 8, offset + 8
            diagonals = [diagonal]
            while last < len(form):
                if end < len(text) and text[end] == form[last]:
                    end += 1
                    last += 1
                elif (
                    (brk := _break_at(text, end))
                    and end + brk < len(text)
                    and text[end + brk] == form[last]
                ):
                    end += brk
                    diagonals.append((form, end - last))
                else:
                    break
            for seen in diagonals:
                covered[seen] = end
            if end - start >= _MIN_CHUNK:
                if edges and (edge := edges.get(form)):
                    if first == 0:
                        start = _edge(text, start, edge[0], -1)
                    if last == len(form):
                        end = _edge(text, end, edge[1], 1)
                yield start, end


_ESCAPED = re.compile(r"(?:%[0-9a-fA-F]{2})+|\\u([0-9a-fA-F]{4})|\\[nrt]")
_LABEL = re.compile(r"(?i)\bword\s*\d{1,2}\s*[:=]\s*")
Triple = tuple[str, str, str]


def _decoded_chars(text: str) -> Iterator[tuple[str, int, int]]:
    last = 0
    for match in _ESCAPED.finditer(text):
        for i in range(last, match.start()):
            yield text[i], i, i + 1
        if match[0][0] == "%":
            pos = match.start()
            for char in unquote_to_bytes(match[0]).decode("utf-8", "surrogateescape"):
                stop = pos + 3 * len(char.encode("utf-8", "surrogateescape"))
                yield char, pos, stop
                pos = stop
        else:
            yield chr(int(match[1], 16)) if match[1] else " ", match.start(), match.end()
        last = match.end()
    for i in range(last, len(text)):
        yield text[i], i, i + 1


@dataclass(frozen=True, slots=True)
class Word:
    folded: str
    start: int
    end: int


def _fold(word: str) -> str:
    return "".join(
        c for c in unicodedata.normalize("NFKD", word.casefold()) if not unicodedata.combining(c)
    )


def _words(text: str, split_han: bool) -> Iterator[Word]:
    # Preserve original offsets across JSON escapes, percent escapes and decomposed accents.
    text = _LABEL.sub(lambda m: " " * len(m[0]), text)
    word: list[str] = []
    start = end = 0
    for char, left, right in _decoded_chars(text):
        han = split_han and "\u3400" <= char <= "\u9fff"
        if word and (han or not (char.isalpha() or unicodedata.category(char).startswith("M"))):
            yield Word(_fold("".join(word)), start, end)
            word.clear()
        if han:
            yield Word(char, left, right)
        elif char.isalpha() or (word and unicodedata.category(char).startswith("M")):
            if not word:
                start = left
            word.append(char)
            end = right
    if word:
        yield Word(_fold("".join(word)), start, end)


def phrase_triples(phrase: str) -> tuple[set[Triple], bool]:
    words = [t.folded for t in _words(phrase, False)]
    han = bool(words) and all(len(w) == 1 and "\u3400" <= w <= "\u9fff" for w in words)
    return set(zip(words, words[1:], words[2:], strict=False)), han


def phrase_spans(text: str, triples: frozenset[Triple], han: bool) -> Iterator[tuple[int, int]]:
    # Scan in both modes when mixed scripts are registered. Japanese words stay whole in normal mode.
    for split_han in (False, True) if han else (False,):
        previous: tuple[Word, ...] = ()
        for word in _words(text, split_han):
            if (
                len(previous) == 2
                and (previous[0].folded, previous[1].folded, word.folded) in triples
            ):
                yield previous[0].start, word.end
            previous = (*previous[-1:], word)
