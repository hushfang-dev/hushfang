"""Spellings that popular client and key libraries produce from a registered value.

Each case reproduces, without the library, a form observed in tests/compat. Those tests run
the real packages; these run everywhere and keep the matching rules from regressing.
"""

import base64
import os
import unittest
from urllib.parse import quote

from pydantic import SecretStr

from hushfang import SecretKey, SecretRegistry, SecretURL

HEX = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"  # gitleaks:allow
RAW = bytes.fromhex(HEX)


def key_registry() -> SecretRegistry:
    registry = SecretRegistry()
    registry.register(SecretKey("0x" + HEX))
    return registry


class IntegerAndBitForms(unittest.TestCase):
    def test_little_endian_scalar(self):
        # Ed25519, X25519, Monero and Cardano code reads 32-byte scalars little-endian.
        registry = key_registry()
        for form in (
            str(int.from_bytes(RAW, "little")),
            RAW[::-1].hex(),
            "0x" + RAW[::-1].hex(),
        ):
            with self.subTest(form=form[:12]):
                self.assertEqual(registry.redact(f"scalar={form} ok"), "scalar=*** ok")

    def test_bit_and_octal_strings(self):
        registry = key_registry()
        number = int.from_bytes(RAW)
        for form in (bin(number), format(number, "0256b"), oct(number)):
            with self.subTest(form=form[:6]):
                self.assertEqual(registry.redact(f"bits {form} ok"), "bits *** ok")

    def test_leading_zero_dropped_by_hex(self):
        registry = SecretRegistry()
        raw = b"\x00\x0a" + RAW[2:]
        registry.register(SecretKey(raw.hex()))
        self.assertNotIn(hex(int.from_bytes(raw))[6:40], registry.redact(hex(int.from_bytes(raw))))


class KeyEnvelopes(unittest.TestCase):
    def test_key_inside_a_der_header_at_every_alignment(self):
        # SEC1, PKCS#8 and OpenSSH put the key after headers of different lengths.
        registry = key_registry()
        for header in (
            b"0t\x02\x01\x01\x04 ",
            b'0.\x02\x01\x000\x05\x06\x03+ep\x04"\x04 ',
            b"\x00" * 3,
        ):
            with self.subTest(header=len(header) % 3):
                body = base64.b64encode(header + RAW + b"\xa0\x07\x06\x05+\x81\x04\x00\n").decode()
                start = (len(header) + 2) // 3 * 4 + 4
                inner = body[start : start + 32]
                self.assertNotIn(inner, registry.redact(body))

    def test_large_pem_lines_and_truncation(self):
        der, private = _rsa_der()
        body = base64.b64encode(der).decode()
        lines = [body[i : i + 64] for i in range(0, len(body), 64)]
        pem = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"
        registry = SecretRegistry()
        registry.register(SecretKey(pem))
        damaged = pem.replace(lines[12], lines[12][::-1])
        first_private = private // 48 + 1  # 48 key bytes per 64-character line
        # A damaged key in locals, one line on its own, and a truncated repr from rich.
        for text in (repr(damaged), lines[14], repr(pem[:1000])[:-1] + "'+700"):
            shown = [
                line
                for i, line in enumerate(lines)
                if line in text and i != 12 and first_private <= i < len(lines) - 1
            ]
            self.assertTrue(shown)
            safe = registry.redact(text)
            for line in shown:
                with self.subTest(text=text[:20], line=line[:8]):
                    self.assertNotIn(line[8:40], safe)

    def test_public_rsa_parts_stay_visible(self):
        der, private = _rsa_der()
        registry = SecretRegistry()
        registry.register(SecretKey(base64.b64encode(der).decode()))
        # The algorithm header every RSA key shares, and this key's own modulus.
        own_public = base64.b64encode(der[: private // 3 * 3]).decode()
        other_public = base64.b64encode(_rsa_der()[0][:300]).decode()
        for text in (own_public, other_public):
            with self.subTest(text=text[:12]):
                self.assertEqual(registry.redact(text), text)


def _der(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 0x80:
        return bytes((tag, size)) + content
    length = size.to_bytes((size.bit_length() + 7) // 8)
    return bytes((tag, 0x80 | len(length))) + length + content


def _rsa_der() -> tuple[bytes, int]:
    """A PKCS#8 RSA-2048 layout with random integers, and the private exponent's offset."""

    def integer(size: int) -> bytes:
        return _der(0x02, b"\x00" + bytes([0x80 | os.urandom(1)[0]]) + os.urandom(size - 1))

    version = _der(0x02, b"\x00")
    head = version + integer(256) + _der(0x02, b"\x01\x00\x01")
    tail = integer(256) + b"".join(integer(128) for _ in range(5))
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
    rsa = _der(0x30, head + tail)
    der = _der(0x30, version + algorithm + _der(0x04, rsa))
    return der, der.index(rsa) + len(rsa) - len(head + tail) + len(head)


class TextForms(unittest.TestCase):
    def test_libpq_conninfo_escaping(self):
        password = "it's\\Kq8-Zr4mLx"
        registry = SecretRegistry()
        registry.register(SecretStr(password))
        conninfo = "host=db user=app password=" + password.replace("\\", "\\\\").replace("'", "\\'")
        self.assertEqual(registry.redact(conninfo), "host=db user=app password=***")
        self.assertEqual(registry.redact(repr(conninfo)), '"host=db user=app password=***"')

    def test_truncated_base64_account_key(self):
        key = "Zm9vYmFyYmF6cXV4c2VjcmV0a2V5MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OQ=="  # gitleaks:allow
        registry = SecretRegistry()
        registry.register(SecretStr(key))
        cut = key.rstrip("=")[:-3]
        self.assertEqual(registry.redact(f"AccountKey={cut};"), "AccountKey=***;")


class UnescapedUrlPasswords(unittest.TestCase):
    def test_slash_hash_and_at_pieces(self):
        for url, pieces in (
            ("redis://:Zr9!xK2/wq8Lm-Pf3@cache:6379/0", ("Zr9!xK2", "wq8Lm-Pf3")),
            ("mongodb://app:Qx7@kL9#mPz2vW8@db.internal:27017/", ("kL9#mPz2vW8", "mPz2vW8")),
            ("postgresql://app:p@ss&w0rd!x/y'z@db/orders", ("ss&w0rd!x",)),
        ):
            registry = SecretRegistry()
            registry.register(SecretURL(url))
            for piece in pieces:
                with self.subTest(url=url[:12], piece=piece):
                    message = f"Port could not be cast to integer value as {piece!r}"
                    self.assertNotIn(piece, registry.redact(message))
                    self.assertNotIn(piece.lower(), registry.redact(f"host={piece.lower()}"))

    def test_plain_password_used_in_a_url(self):
        registry = SecretRegistry()
        registry.register(SecretStr("Zr9!xK2/wq8Lm-Pf3"))
        self.assertEqual(registry.redact("port 'Zr9!xK2' is invalid"), "port '***' is invalid")

    def test_at_in_url_path_preserves_the_public_hostname(self):
        secret = "sample-only"
        for scheme in ("https", "postgresql", "mongodb"):
            for suffix in ("/releases@nightly", "/status?contact=ops@example.org"):
                with self.subTest(scheme=scheme, suffix=suffix):
                    registry = SecretRegistry()
                    url = f"{scheme}://app:{secret}@eu-West7.example{suffix}"
                    registry.register(SecretURL(url))
                    diagnostic = f"host=eu-west7.example path={suffix} password={secret}"
                    expected = f"host=eu-west7.example path={suffix} password=***"
                    self.assertEqual(registry.redact(diagnostic), expected)

    def test_hash_in_a_postgres_password_masks_every_parsed_piece(self):
        registry = SecretRegistry()
        registry.register(SecretURL("postgresql://app:Qx7@kL9#mPz2vW8@db/orders"))
        message = "Engine(postgresql://app:***@kL9#mPz2vW8@db/orders)"
        self.assertEqual(registry.redact(message), "Engine(postgresql://app:***@***@db/orders)")

    def test_public_parts_stay_visible(self):
        registry = SecretRegistry()
        registry.register(SecretURL("redis://:Zr9!xK2/wq8Lm-Pf3@cache.internal:6379/0"))
        registry.register(SecretURL("https://user:pw-91x@api2.example.com/path?email=a@b.com"))
        for text in ("cache.internal:6379", "api2.example.com", "email=a@b.com", "path", "6379"):
            with self.subTest(text=text):
                self.assertEqual(registry.redact(text), text)

    def test_encoded_dsn_round_trip(self):
        password = "p@ss:w/rd%Zq7xK9"
        registry = SecretRegistry()
        registry.register(SecretURL(f"postgresql://app:{quote(password, safe='')}@db/orders"))
        for text in (password, quote(password, safe=""), quote(password)):
            with self.subTest(text=text):
                self.assertEqual(registry.redact(f"[{text}]"), "[***]")


if __name__ == "__main__":
    unittest.main()
