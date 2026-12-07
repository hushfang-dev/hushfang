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


_HARDENED = 0x80000000
# Version bytes of the extended private keys that wallets export: xprv and tprv, and the
# yprv and zprv that BIP49 and BIP84 accounts print.
_ACCOUNT_VERSIONS = {
    44: bytes.fromhex("0488ade4"),
    49: bytes.fromhex("049d7878"),
    84: bytes.fromhex("04b2430c"),
    86: bytes.fromhex("0488ade4"),
}
_ACCOUNTS = ((44, 0), (49, 0), (84, 0), (86, 0), (44, 60))
_ADDRESSES = 5
# Child keys derived by default: the first five receive and change keys of the Bitcoin
# BIP44, BIP49, BIP84 and BIP86 accounts, the first five Ethereum keys under the BIP44
# account and under Ledger Live accounts, and the first five Solana accounts.
_SECP256K1_PATHS = (
    *(
        (purpose | _HARDENED, _HARDENED, _HARDENED, change, index)
        for purpose in (44, 49, 84, 86)
        for change in (0, 1)
        for index in range(_ADDRESSES)
    ),
    *((44 | _HARDENED, 60 | _HARDENED, _HARDENED, 0, index) for index in range(_ADDRESSES)),
    *((44 | _HARDENED, 60 | _HARDENED, account | _HARDENED, 0, 0) for account in range(1, 5)),
)
_ED25519_PATHS = tuple(
    path
    for account in range(_ADDRESSES)
    for path in (
        (44 | _HARDENED, 501 | _HARDENED, account | _HARDENED),
        (44 | _HARDENED, 501 | _HARDENED, account | _HARDENED, _HARDENED),
    )
)
_PATH = re.compile(r"m((?:/\d{1,10}['hH]?)+)")

# secp256k1 field and generator, for the public key a non-hardened BIP32 child commits to.
_FIELD = 2**256 - 2**32 - 977
_GENERATOR = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
# Ed25519 field, curve constant, base point and group order (RFC 8032).
_ED_FIELD = 2**255 - 19
_ED_D = -121665 * pow(121666, -1, _ED_FIELD) % _ED_FIELD
_ED_BASE = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)


# RIPEMD-160 (for the parent fingerprint of an extended key). OpenSSL 3 can leave it out of
# hashlib, so it is computed here when hashlib lacks it.
_RMD_ORDER = (
    tuple(range(16)),
    (7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8),
    (3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12),
    (1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2),
    (4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13),
)
_RMD_ORDER_RIGHT = (
    (5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12),
    (6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2),
    (15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13),
    (8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14),
    (12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11),
)
_RMD_SHIFT = (
    (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),
    (7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12),
    (11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5),
    (11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12),
    (9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6),
)
_RMD_SHIFT_RIGHT = (
    (8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6),
    (9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11),
    (9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5),
    (15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8),
    (8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11),
)
_RMD_K = (0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RMD_K_RIGHT = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0)


def _rmd_f(round_: int, x: int, y: int, z: int) -> int:
    mask = 0xFFFFFFFF
    if round_ == 0:
        return x ^ y ^ z
    if round_ == 1:
        return (x & y) | (~x & mask & z)
    if round_ == 2:
        return (x | (~y & mask)) ^ z
    if round_ == 3:
        return (x & z) | (y & ~z & mask)
    return x ^ (y | (~z & mask))


def _ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        pass
    mask = 0xFFFFFFFF

    def rotate(value: int, count: int) -> int:
        return ((value << count) | (value >> (32 - count))) & mask

    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    message = data + b"\x80" + bytes(-(len(data) + 9) % 64) + (8 * len(data)).to_bytes(8, "little")
    for block in range(0, len(message), 64):
        words = [
            int.from_bytes(message[block + 4 * i : block + 4 * i + 4], "little") for i in range(16)
        ]
        al, bl, cl, dl, el = state
        ar, br, cr, dr, er = state
        for round_ in range(5):
            for j in range(16):
                t = al + _rmd_f(round_, bl, cl, dl) + words[_RMD_ORDER[round_][j]] + _RMD_K[round_]
                t = (rotate(t & mask, _RMD_SHIFT[round_][j]) + el) & mask
                al, el, dl, cl, bl = el, dl, rotate(cl, 10), bl, t
                t = ar + _rmd_f(4 - round_, br, cr, dr) + words[_RMD_ORDER_RIGHT[round_][j]]
                t = (
                    rotate((t + _RMD_K_RIGHT[round_]) & mask, _RMD_SHIFT_RIGHT[round_][j]) + er
                ) & mask
                ar, er, dr, cr, br = er, dr, rotate(cr, 10), br, t
        t = (state[1] + cl + dr) & mask
        state[1] = (state[2] + dl + er) & mask
        state[2] = (state[3] + el + ar) & mask
        state[3] = (state[4] + al + br) & mask
        state[4] = (state[0] + bl + cr) & mask
        state[0] = t
    return b"".join(value.to_bytes(4, "little") for value in state)


def parse_path(text: str) -> tuple[int, ...]:
    """Child indexes of a derivation path such as `m/44'/60'/0'/0/0`."""
    match = _PATH.fullmatch(text.strip())
    if not match:
        raise ValueError("A derivation path looks like m/44'/60'/0'/0/0")
    indexes = []
    for part in match[1].strip("/").split("/"):
        hardened = part[-1] in "'hH"
        number = int(part.rstrip("'hH"))
        if number >= _HARDENED:
            raise ValueError("A derivation path index must be below 2**31")
        indexes.append(number | _HARDENED if hardened else number)
    return tuple(indexes)


def _secp256k1_public(scalar: int) -> bytes:
    """The compressed SEC1 public key of a secp256k1 scalar."""
    # Jacobian coordinates: one field inversion at the end instead of one per step.
    result: tuple[int, int, int] | None = None
    addend = (*_GENERATOR, 1)
    while scalar:
        if scalar & 1:
            result = addend if result is None else _jacobian_add(result, addend)
        addend = _jacobian_double(addend)
        scalar >>= 1
    if result is None:
        raise ValueError("zero scalar")
    x, y, z = result
    inverse = pow(z, -1, _FIELD)
    x, y = x * inverse * inverse % _FIELD, y * inverse * inverse * inverse % _FIELD
    return bytes([2 + (y & 1)]) + x.to_bytes(32)


def _jacobian_double(point: tuple[int, int, int]) -> tuple[int, int, int]:
    x, y, z = point
    s = 4 * x * y * y % _FIELD
    m = 3 * x * x % _FIELD
    nx = (m * m - 2 * s) % _FIELD
    return nx, (m * (s - nx) - 8 * y**4) % _FIELD, 2 * y * z % _FIELD


def _jacobian_add(left: tuple[int, int, int], right: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = left
    x2, y2, z2 = right
    u1, u2 = x1 * z2 * z2 % _FIELD, x2 * z1 * z1 % _FIELD
    s1, s2 = y1 * z2**3 % _FIELD, y2 * z1**3 % _FIELD
    if u1 == u2:
        if s1 != s2:
            raise ValueError("point at infinity")
        return _jacobian_double(left)
    h, r = u2 - u1, s2 - s1
    h2 = h * h % _FIELD
    h3 = h * h2 % _FIELD
    nx = (r * r - h3 - 2 * u1 * h2) % _FIELD
    return nx, (r * (u1 * h2 - nx) - s1 * h3) % _FIELD, h * z1 * z2 % _FIELD


def ed25519_public(seed: bytes) -> bytes:
    """The Ed25519 public key of a 32-byte seed (RFC 8032), to recognize a key pair."""
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    point, addend = (0, 1, 1, 0), (*_ED_BASE, 1, _ED_BASE[0] * _ED_BASE[1] % _ED_FIELD)
    while scalar:
        if scalar & 1:
            point = _edwards_add(point, addend)
        addend = _edwards_add(addend, addend)
        scalar >>= 1
    x, y, z, _ = point
    inverse = pow(z, -1, _ED_FIELD)
    x, y = x * inverse % _ED_FIELD, y * inverse % _ED_FIELD
    return (y | (x & 1) << 255).to_bytes(32, "little")


def _edwards_add(
    left: tuple[int, int, int, int], right: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    # Extended twisted Edwards coordinates (RFC 8032, section 5.1.4).
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % _ED_FIELD
    b = (y1 + x1) * (y2 + x2) % _ED_FIELD
    c = 2 * t1 * t2 * _ED_D % _ED_FIELD
    d = 2 * z1 * z2 % _ED_FIELD
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _ED_FIELD, g * h % _ED_FIELD, f * g % _ED_FIELD, e * h % _ED_FIELD


def x25519_secrets(seed: bytes) -> list[bytes]:
    """The X25519 private key that libsodium converts from an Ed25519 seed, and the nonce
    half of the expanded Ed25519 key. Both are SHA-512 of the seed."""
    digest = bytearray(hashlib.sha512(seed).digest())
    digest[0] &= 248
    digest[31] = digest[31] & 127 | 64
    return [bytes(digest[:32]), bytes(digest[32:])]


def bip39_seed(phrase: str, passphrase: str | None = None) -> bytes | None:
    """The BIP-39 seed of a phrase of 12 to 24 words. The checksum is not checked: wallets
    derive the seed from the words as typed, and a leak of the seed does not depend on it."""
    words = unicodedata.normalize("NFKD", phrase).split()
    if len(words) not in _MNEMONIC_LENGTHS:
        return None
    sentence = " ".join(words).encode("utf-8")
    salt = ("mnemonic" + unicodedata.normalize("NFKD", passphrase or "")).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", sentence, salt, 2048)


def mnemonic_entropy(phrase: str) -> tuple[str, bytes] | None:
    """The bits of an English BIP-39 phrase, checksum included, and the entropy they hold.
    Decoders such as bip-utils keep both in variables a traceback prints."""
    from ._bip39_english import WORDS

    words = unicodedata.normalize("NFKD", phrase).lower().split()
    if len(words) not in _MNEMONIC_LENGTHS:
        return None
    index: dict[str, int] = {word: i for i, word in enumerate(WORDS)}
    if not all(word in index for word in words):
        return None
    bits = "".join(f"{index[word]:011b}" for word in words)
    size = len(bits) * 32 // 33
    return bits, int(bits[:size], 2).to_bytes(size // 8)


@dataclass(frozen=True, slots=True)
class SeedSecrets:
    """Private material a wallet derives from a seed: raw keys, extended private keys and
    the 64-byte Ed25519 key pairs that Solana wallets print."""

    keys: list[bytes]
    extended: list[str]
    pairs: list[bytes]


def seed_secrets(seed: bytes, paths: tuple[tuple[int, ...], ...] = ()) -> SeedSecrets:
    """BIP32 and SLIP-10 master keys of a seed, the master xprv and tprv, and the child keys
    on the default paths and on `paths`. A path with only hardened steps is also derived
    on Ed25519."""
    secrets = SeedSecrets([], [], [])
    masters = {}
    for label, order in _MASTER_CURVES:
        digest = hmac.digest(label, seed, "sha512")
        # SLIP-10 retries with the digest until the key is valid; it fails with odds of 2^-127.
        while order and not 0 < int.from_bytes(digest[:32]) < order:
            digest = hmac.digest(label, digest, "sha512")
        masters[label] = digest[:32], digest[32:]
        secrets.keys.append(digest[:32])
    key, chain = masters[b"Bitcoin seed"]
    for version in _PRIVATE_VERSIONS:
        payload = version + bytes(9) + chain + b"\x00" + key
        secrets.extended.append(_base58(payload + _checksum(payload)))
    nodes: dict[tuple[int, ...], tuple[bytes, bytes]] = {(): masters[b"Bitcoin seed"]}
    publics: dict[tuple[int, ...], bytes] = {}

    def public(path: tuple[int, ...]) -> bytes:
        if path not in publics:
            publics[path] = _secp256k1_public(int.from_bytes(node(path)[0]))
        return publics[path]

    def node(path: tuple[int, ...]) -> tuple[bytes, bytes]:
        if path not in nodes:
            key, chain = node(path[:-1])
            index = path[-1]
            data = (b"\x00" + key if index & _HARDENED else public(path[:-1])) + index.to_bytes(4)
            digest = hmac.digest(chain, data, "sha512")
            child = (int.from_bytes(digest[:32]) + int.from_bytes(key)) % _ORDER
            if int.from_bytes(digest[:32]) >= _ORDER or not child:
                raise ValueError("invalid child")  # odds of 2^-127; skip the path
            nodes[path] = child.to_bytes(32), digest[32:]
        return nodes[path]

    for path in (*_SECP256K1_PATHS, *paths):
        try:
            secrets.keys.append(node(path)[0])
        except ValueError:
            continue
    for purpose, coin in _ACCOUNTS:
        account = (purpose | _HARDENED, coin | _HARDENED, _HARDENED)
        version = _ACCOUNT_VERSIONS[purpose]
        try:
            key, chain = node(account)
            parent = _ripemd160(hashlib.sha256(public(account[:-1])).digest())
        except ValueError:
            continue
        payload = version + b"\x03" + parent[:4] + account[-1].to_bytes(4)
        payload += chain + b"\x00" + key
        secrets.extended.append(_base58(payload + _checksum(payload)))
    edwards = {(): masters[b"ed25519 seed"]}
    for path in (*_ED25519_PATHS, *(p for p in paths if all(i & _HARDENED for i in p))):
        for depth in range(1, len(path) + 1):
            if path[:depth] not in edwards:
                key, chain = edwards[path[: depth - 1]]
                data = b"\x00" + key + path[depth - 1].to_bytes(4)
                digest = hmac.digest(chain, data, "sha512")
                edwards[path[:depth]] = digest[:32], digest[32:]
        key = edwards[path][0]
        secrets.keys.append(key)
        secrets.pairs.append(key + ed25519_public(key))
    return secrets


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


def anchored(form: str) -> bool:
    """True when `key_anchors` indexes the form, so `key_spans` finds every occurrence."""
    return len(form) >= _MIN_CHUNK and any(
        len(set(form[offset : offset + 8])) >= 3 for offset in range(0, len(form) - 7, 8)
    )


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
