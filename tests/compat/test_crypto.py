"""Signing and key libraries: key objects, derived spellings, parse errors and mnemonics.

The private key is the example key from the eth-account documentation, and the mnemonic is a
public BIP-39 test vector (python-mnemonic vectors.json). Neither protects any funds.
"""

import base64
import hashlib
import hmac
import unittest

from pydantic import SecretStr

from hushfang import SecretKey, SecretMnemonic, SecretRegistry, SecretURL

from .harness import LeakAssertions, installed, observe
from .servers import CLOSED_PORT

HEX = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"  # gitleaks:allow
RAW = bytes.fromhex(HEX)
SCALAR = int(HEX, 16)
MNEMONIC = "legal winner thank year wave sausage worth useful legal winner thank yellow"
WORD_RUNS = ("legal winner thank", "wave sausage worth", "useful legal winner")
JWT_SECRET = "jwt-signing-S3cret-2026-Qx7Lm9"  # gitleaks:allow
KEY_FORMS = (HEX, HEX.upper(), str(SCALAR), repr(RAW)[2:-1])


def registry() -> SecretRegistry:
    secrets = SecretRegistry()
    secrets.register(SecretKey("0x" + HEX), SecretMnemonic(MNEMONIC), SecretStr(JWT_SECRET))
    return secrets


def nothing() -> None:
    return None


@unittest.skipUnless(installed("eth_account"), "eth-account is not installed")
class EthAccountTests(LeakAssertions):
    def test_key_objects_print_the_key(self):
        from eth_account import Account
        from eth_keys import keys

        seen = observe(
            registry(),
            nothing,
            expect_error=False,
            show=lambda: {
                "private_key": keys.PrivateKey(RAW),  # repr and str are the 0x hex key
                "local_account_key": Account.from_key(RAW).key,  # HexBytes('0x...')
            },
        )
        self.assertMasked(seen, KEY_FORMS, channels=("repr",))

    def test_mnemonic_errors_quote_the_phrase(self):
        from eth_account import Account

        Account.enable_unaudited_hdwallet_features()
        for broken in (MNEMONIC.replace("yellow", "yelow"), MNEMONIC.replace("yellow", "year")):
            with self.subTest(broken=broken[-12:]):
                # "Provided words: '...', are not a valid BIP39 mnemonic phrase!"
                seen = observe(registry(), lambda broken=broken: Account.from_mnemonic(broken))
                self.assertMasked(seen, WORD_RUNS, channels=("log", "locals"))

    def test_signing_failure_keeps_the_key_in_locals(self):
        from eth_account import Account

        transaction = {"to": "0xnot-an-address", "value": 1, "gas": 21000, "gasPrice": 1}
        seen = observe(
            registry(), lambda: Account.sign_transaction(dict(transaction, nonce=0), HEX)
        )
        self.assertMasked(seen, KEY_FORMS, keep=("invalid fields",), channels=("locals",))

    def test_wrong_length_key(self):
        from eth_account import Account

        seen = observe(registry(), lambda: Account.from_key(HEX[:-2]))
        self.assertMasked(seen, (HEX[:-2],), keep=("exactly 32 bytes",), channels=("locals",))


@unittest.skipUnless(installed("web3"), "web3 is not installed")
class Web3Tests(LeakAssertions):
    def test_provider_url_with_project_id(self):
        from web3 import HTTPProvider, Web3

        project = "9aa3d95b3bc440fa88ea12eaa4456161"  # gitleaks:allow
        endpoint = f"http://127.0.0.1:{CLOSED_PORT}/v3/{project}"
        secrets = registry()
        secrets.register(SecretURL(f"https://mainnet.infura.io/v3/{project}"))

        def call():
            return Web3(HTTPProvider(endpoint, request_kwargs={"timeout": 1})).eth.block_number

        seen = observe(secrets, call)
        self.assertMasked(
            seen, (project,), keep=("Making request HTTP", "/v3/***"), channels=("log", "locals")
        )


@unittest.skipUnless(installed("coincurve"), "coincurve is not installed")
class CoincurveTests(LeakAssertions):
    def test_integer_hex_der_and_pem(self):
        import coincurve

        key = coincurve.PrivateKey(RAW)
        seen = observe(
            registry(),
            nothing,
            expect_error=False,
            show=lambda: {
                "int": key.to_int(),
                "hex": key.to_hex(),
                "der": key.to_der(),
                "pem": key.to_pem(),
            },
        )
        self.assertMasked(seen, KEY_FORMS, channels=("repr",))
        self.assertNotIn("TAiDppECk31iMUcbXbti", seen.safe["repr"])


@unittest.skipUnless(installed("ecdsa"), "ecdsa is not installed")
class EcdsaTests(LeakAssertions):
    def test_secret_exponent_and_sec1_pem(self):
        import ecdsa

        key = ecdsa.SigningKey.from_string(RAW, curve=ecdsa.SECP256k1)
        pem = key.to_pem().decode()
        seen = observe(
            registry(),
            nothing,
            expect_error=False,
            show=lambda: {"secexp": key.privkey.secret_multiplier, "pem": pem, "der": key.to_der()},
        )
        # SEC1 puts the scalar 7 bytes into the DER, so its Base64 is shifted by one byte.
        inner = pem.splitlines()[1][12:52]
        self.assertMasked(seen, (*KEY_FORMS, inner), channels=("repr",))


@unittest.skipUnless(installed("cryptography"), "cryptography is not installed")
class CryptographyTests(LeakAssertions):
    def test_private_numbers_and_envelopes(self):
        from cryptography.hazmat.primitives import serialization as s
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519

        key = ec.derive_private_key(SCALAR, ec.SECP256K1())
        edwards = ed25519.Ed25519PrivateKey.from_private_bytes(RAW)
        none = s.NoEncryption()
        forms = {
            "private_value": key.private_numbers().private_value,
            "sec1": key.private_bytes(s.Encoding.PEM, s.PrivateFormat.TraditionalOpenSSL, none),
            "pkcs8": key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, none),
            "ed25519_raw": edwards.private_bytes_raw(),
            "ed25519_pkcs8": edwards.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, none),
            "openssh": edwards.private_bytes(s.Encoding.PEM, s.PrivateFormat.OpenSSH, none),
        }
        seen = observe(registry(), nothing, expect_error=False, show=lambda: forms)
        envelope = forms["ed25519_pkcs8"].decode().splitlines()[1]
        self.assertMasked(seen, (*KEY_FORMS, envelope[20:56]), channels=("repr",))

    def test_wrong_length_ed25519(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519

        seen = observe(
            registry(), lambda: ed25519.Ed25519PrivateKey.from_private_bytes(RAW + b"\x01")
        )
        self.assertMasked(seen, KEY_FORMS, keep=("32 bytes long",), channels=("locals",))


@unittest.skipUnless(installed("nacl"), "PyNaCl is not installed")
class PynaclTests(LeakAssertions):
    def test_seed_keypair_and_encoders(self):
        import nacl.encoding
        import nacl.signing

        key = nacl.signing.SigningKey(RAW)
        seen = observe(
            registry(),
            nothing,
            expect_error=False,
            show=lambda: {
                "seed": bytes(key),
                "keypair": key._signing_key,  # seed || public key, as libsodium stores it
                "hex": key.encode(nacl.encoding.HexEncoder),
                "base64": key.encode(nacl.encoding.Base64Encoder),
            },
        )
        self.assertMasked(seen, KEY_FORMS, channels=("repr",))

    def test_curve25519_conversion(self):
        import nacl.encoding
        import nacl.signing

        converted = nacl.signing.SigningKey(RAW).to_curve25519_private_key()
        forms = (bytes(converted).hex(), converted.encode(nacl.encoding.Base64Encoder).decode())
        seen = observe(registry(), nothing, expect_error=False, show=lambda: {"x25519": forms})
        self.assertMasked(seen, forms, channels=("repr",))

    def test_bad_hex_seed(self):
        import nacl.encoding
        import nacl.signing

        typo = HEX[:-1] + "g"
        seen = observe(
            registry(), lambda: nacl.signing.SigningKey(typo, encoder=nacl.encoding.HexEncoder)
        )
        self.assertMasked(seen, (HEX[:-1],), keep=("Non-hexadecimal",), channels=("locals",))


@unittest.skipUnless(installed("bip_utils"), "bip-utils is not installed")
class BipUtilsTests(LeakAssertions):
    def test_checksum_and_word_errors(self):
        from bip_utils import Bip39SeedGenerator

        for broken in (MNEMONIC.replace("yellow", "year"), MNEMONIC.replace("yellow", "yelow")):
            with self.subTest(broken=broken[-12:]):
                seen = observe(
                    registry(), lambda broken=broken: Bip39SeedGenerator(broken).Generate()
                )
                self.assertMasked(seen, WORD_RUNS, channels=("locals",))

    def test_wif_of_a_registered_key(self):
        from bip_utils import WifEncoder

        wif = WifEncoder.Encode(RAW)
        seen = observe(registry(), nothing, expect_error=False, show=lambda: {"wif": wif})
        self.assertMasked(seen, (wif,), channels=("repr",))

    def test_seed_and_master_keys_derived_from_a_registered_phrase(self):
        from bip_utils import (
            Bip32Slip10Ed25519,
            Bip32Slip10Nist256p1,
            Bip32Slip10Secp256k1,
            Bip39SeedGenerator,
        )

        # bip-utils lowercases the words, so an upper- or mixed-case phrase gives the same seed.
        for phrase in (MNEMONIC, MNEMONIC.upper(), MNEMONIC.title()):
            with self.subTest(phrase=phrase[:12]):
                seed = Bip39SeedGenerator(phrase).Generate()
                bip32 = Bip32Slip10Secp256k1.FromSeed(seed)
                derived = {
                    "seed": seed.hex(),
                    "bip32": bip32.PrivateKey().Raw().ToHex(),
                    "xprv": bip32.PrivateKey().ToExtended(),
                    "p256": Bip32Slip10Nist256p1.FromSeed(seed).PrivateKey().Raw().ToHex(),
                    "ed25519": Bip32Slip10Ed25519.FromSeed(seed).PrivateKey().Raw().ToHex(),
                    "xpub": bip32.PublicKey().ToExtended(),
                }
                secrets = SecretRegistry()
                secrets.register(SecretMnemonic(phrase))
                seen = observe(secrets, nothing, expect_error=False, show=lambda d=derived: d)
                private = tuple(value for name, value in derived.items() if name != "xpub")
                self.assertMasked(seen, private, keep=(derived["xpub"],), channels=("repr",))

    def test_child_keys_on_common_paths(self):
        from bip_utils import (
            Bip39SeedGenerator,
            Bip44,
            Bip44Changes,
            Bip44Coins,
            Bip84,
            Bip84Coins,
        )

        seed = Bip39SeedGenerator(MNEMONIC).Generate()
        ethereum = Bip44.FromSeed(seed, Bip44Coins.ETHEREUM).Purpose().Coin().Account(0)
        bitcoin = Bip84.FromSeed(seed, Bip84Coins.BITCOIN).Purpose().Coin().Account(0)
        solana = Bip44.FromSeed(seed, Bip44Coins.SOLANA).Purpose().Coin().Account(2)
        change = Bip44Changes.CHAIN_INT
        derived = {
            "ethereum": ethereum.Change(Bip44Changes.CHAIN_EXT).AddressIndex(0),
            "bitcoin": bitcoin.Change(change).AddressIndex(3),
            "solana": solana.Change(Bip44Changes.CHAIN_EXT),
        }
        shown = {name: node.PrivateKey().Raw().ToHex() for name, node in derived.items()}
        shown["wif"] = derived["bitcoin"].PrivateKey().ToWif()
        shown["zprv"] = bitcoin.PrivateKey().ToExtended()
        public = {
            "zpub": bitcoin.PublicKey().ToExtended(),
            "address": derived["ethereum"].PublicKey().ToAddress(),
        }
        seen = observe(registry(), nothing, expect_error=False, show=lambda: {**shown, **public})
        self.assertMasked(
            seen, tuple(shown.values()), keep=tuple(public.values()), channels=("repr",)
        )

    def test_other_paths_and_passphrases_need_their_own_registration(self):
        from bip_utils import (
            Bip32Slip10Secp256k1,
            Bip39SeedGenerator,
            Bip44,
            Bip44Changes,
            Bip44Coins,
        )

        seed = Bip39SeedGenerator(MNEMONIC).Generate()
        far = Bip44.FromSeed(seed, Bip44Coins.ETHEREUM).Purpose().Coin().Account(0)
        far_key = far.Change(Bip44Changes.CHAIN_EXT).AddressIndex(50).PrivateKey().Raw().ToHex()
        protected = Bip39SeedGenerator(MNEMONIC).Generate("TREZOR")
        shown = {
            "far": far_key,
            "seed": protected.hex(),
            "master": Bip32Slip10Secp256k1.FromSeed(protected).PrivateKey().Raw().ToHex(),
        }
        plain = observe(registry(), nothing, expect_error=False, show=lambda: shown)
        self.assertEqual(plain.leaked(shown.values()), plain.leaked(shown.values(), redacted=False))
        secrets = SecretRegistry()
        secrets.register(SecretMnemonic(MNEMONIC, passphrase="TREZOR", paths=["m/44'/60'/0'/0/50"]))
        seen = observe(secrets, nothing, expect_error=False, show=lambda: shown)
        self.assertMasked(seen, tuple(shown.values()), channels=("repr",))

    def test_entropy_bits_in_decoder_locals(self):
        from bip_utils import Bip39MnemonicDecoder

        entropy = bytes(Bip39MnemonicDecoder().Decode(MNEMONIC))
        seen = observe(registry(), nothing, expect_error=False, show=lambda: {"e": entropy.hex()})
        self.assertMasked(seen, (entropy.hex(),), channels=("repr",))
        # A phrase with a bad checksum, registered as loaded: the decoder keeps its bits.
        typo = MNEMONIC.replace("yellow", "year")
        secrets = SecretRegistry()
        secrets.register(SecretMnemonic(typo))
        seen = observe(secrets, lambda: Bip39MnemonicDecoder().Decode(typo))
        bits = f"{int.from_bytes(entropy):0128b}"
        self.assertMasked(seen, (bits[:96],), keep=("Invalid checksum",), channels=("locals",))


@unittest.skipUnless(installed("jwt"), "PyJWT is not installed")
class PyjwtAndHmacTests(LeakAssertions):
    def test_key_errors_keep_the_secret_in_locals(self):
        import jwt

        for name, action in {
            "unsupported algorithm": lambda: jwt.encode(
                {"sub": "1"}, JWT_SECRET, algorithm="HS999"
            ),
            "HMAC secret as RSA key": lambda: jwt.encode(
                {"sub": "1"}, JWT_SECRET, algorithm="RS256"
            ),
            "text key in hmac": lambda: hmac.new(JWT_SECRET, b"m", hashlib.sha256),  # ty: ignore[invalid-argument-type]
        }.items():
            with self.subTest(name):
                seen = observe(registry(), action)
                self.assertMasked(seen, (JWT_SECRET,), channels=("locals",))

    def test_tokens_signed_with_a_registered_key(self):
        import jwt
        from cryptography.hazmat.primitives import serialization as s
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
        secrets = registry()
        secrets.register(SecretKey(pem.decode()))
        claims = {"sub": "1", "iat": 1767225600}
        tokens = {
            "hs256": jwt.encode(claims, JWT_SECRET + "-pad", algorithm="HS256"),
            "hs512": jwt.encode(claims, JWT_SECRET, algorithm="HS512"),
            "rs256": jwt.encode(claims, pem, algorithm="RS256"),
        }
        secrets.register(SecretStr(JWT_SECRET + "-pad"))
        other = jwt.encode(claims, "an-unregistered-secret-of-32-bytes!", algorithm="HS256")
        seen = observe(
            secrets, nothing, expect_error=False, show=lambda: {**tokens, "other": other}
        )
        signed = tuple(token.partition(".")[2] for token in tokens.values())
        self.assertMasked(seen, signed, keep=(other,), channels=("repr",))

    def test_rs256_tokens_with_whitespace_in_the_header(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives import serialization as s
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        def encode(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).decode().rstrip("=")

        def sign(key: rsa.RSAPrivateKey, header: str) -> str:
            message = encode(header.encode()) + "." + encode(b'{"sub":"1"}')
            signature = key.sign(message.encode(), padding.PKCS1v15(), hashes.SHA256())
            return message + "." + encode(signature)

        key, unregistered = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2)
        )
        pem = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
        secrets = registry()
        secrets.register(SecretKey(pem.decode()))
        headers = ('{ "alg":"RS256","typ":"JWT"}', '{\n"alg":"RS256"}', ' {"alg":"RS256"}')
        tokens = {f"rs256-{i}": sign(key, header) for i, header in enumerate(headers)}
        others = tuple(sign(unregistered, header) for header in headers)
        seen = observe(
            secrets, nothing, expect_error=False, show=lambda: {**tokens, "others": others}
        )
        signed = tuple(token.partition(".")[2] for token in tokens.values())
        self.assertMasked(seen, signed, keep=others, channels=("repr",))


if __name__ == "__main__":
    unittest.main()
