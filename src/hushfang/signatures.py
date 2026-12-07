"""Recognize a JWT by its signature: one that a registered secret or RSA key signed.

A JWT minted with a registered signing secret is a new value, so no spelling of the secret
matches it. Its signature does: the HMAC of the header and claims under the secret, or the
RSA signature that the registered private key's public half verifies. A JWT that no
registered key signed stays as it was.
"""

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Iterator

# Header, claims and signature in Base64url. A compact header starts eyJ, but JSON allows
# whitespace around the object and its members (RFC 7515, section 3), which changes the first
# characters, so any three segments are a candidate: decoding and verification decide.
_JWT = re.compile(r"(?<![\w-])[A-Za-z0-9_-]{4,}\.([A-Za-z0-9_-]{2,})\.([A-Za-z0-9_-]{16,})")
_HASHES = {"256": "sha256", "384": "sha384", "512": "sha512"}
# DER DigestInfo prefixes of EMSA-PKCS1-v1_5 (RFC 8017, section 9.2).
_DIGEST_INFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
# A registry with many values checks the first ones: signing secrets load at startup.
MAX_SIGNING_KEYS = 1024
_MIN_SIGNING_KEY = 8
_MAX_SIGNING_KEY = 1024
_CACHE = 512


def signing_key(raw: bytes) -> bool:
    return _MIN_SIGNING_KEY <= len(raw) <= _MAX_SIGNING_KEY


def _decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _signed(token: str, secrets: tuple[bytes, ...], rsa_keys: frozenset[tuple[int, int]]) -> bool:
    header_text, _, rest = token.partition(".")
    claims, _, signature_text = rest.partition(".")
    try:
        raw = _decode(header_text)
        if not raw.lstrip(b" \t\r\n").startswith(b"{"):
            return False
        header = json.loads(raw)
        signature = _decode(signature_text)
    except (ValueError, binascii.Error, RecursionError):
        return False
    algorithm = header.get("alg") if isinstance(header, dict) else None
    if not isinstance(algorithm, str) or algorithm[2:] not in _HASHES:
        return False
    digest = _HASHES[algorithm[2:]]
    message = f"{header_text}.{claims}".encode("ascii")
    if algorithm.startswith("HS"):
        return any(
            hmac.compare_digest(hmac.digest(secret, message, digest), signature)
            for secret in secrets
        )
    if algorithm.startswith("RS"):
        hashed = _DIGEST_INFO[digest] + hashlib.new(digest, message).digest()
        number = int.from_bytes(signature)
        for modulus, exponent in rsa_keys:
            size = (modulus.bit_length() + 7) // 8
            if len(signature) != size or number >= modulus:
                continue
            padding = b"\x00\x01" + b"\xff" * (size - len(hashed) - 3) + b"\x00"
            if pow(number, exponent, modulus).to_bytes(size) == padding + hashed:
                return True
    return False


def jwt_spans(
    text: str,
    secrets: tuple[bytes, ...],
    rsa_keys: frozenset[tuple[int, int]],
    cache: dict[str, bool],
) -> Iterator[tuple[int, int]]:
    """The claims and signature of each JWT in `text` that a registered key signed. The
    header is shared by every token from the same issuer and stays visible."""
    if "." not in text:
        return
    for match in _JWT.finditer(text):
        token = match[0]
        verdict = cache.get(token)
        if verdict is None:
            verdict = _signed(token, secrets, rsa_keys)
            if len(cache) >= _CACHE:
                try:
                    cache.pop(next(iter(cache)), None)
                except (RuntimeError, StopIteration):  # another thread changed the cache
                    pass
            cache[token] = verdict
        if verdict:
            yield match.start(1), match.end(2)
