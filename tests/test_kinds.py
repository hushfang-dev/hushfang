import base64
import hmac
import unittest

from pydantic import BaseModel, SecretStr

from hushfang import (
    SecretCredentials,
    SecretDSN,
    SecretKey,
    SecretMnemonic,
    SecretRegistry,
    SecretSeed,
    SecretText,
    SecretToken,
    SecretURL,
)
from hushfang.crypto import bip39_seed, seed_secrets
from hushfang.matching import Registration
from hushfang.profiles import CREDENTIALS, DSN, GENERIC, KEY, SEED, TOKEN, add_secret, profile_for

MODES = ("auto", "delimited", "exact")
# Synthetic credentials are assembled at runtime so repository secret scanners skip them.
ACCOUNT_KEY = base64.b64encode(b"foobarbazqux1234567890").decode()
VENDOR_TOKEN = "_".join(("sk", "live", "51Hq8xY2mPw7Lk3Rt9Vb4Nz6Hc1"))
# Synthetic values. The JWT is the public jwt.io sample.
JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIiwiaWF0IjoxNTE2MjM5MDIyfQ"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)


def registry(secret, mode="auto"):
    result = SecretRegistry(token_mode=mode)
    result.register(secret)
    return result


class ProfileTests(unittest.TestCase):
    def test_the_most_specific_kind_selects_the_profile(self):
        class TeamToken(SecretToken):
            __slots__ = ()

        self.assertIs(profile_for(SecretStr("x")), GENERIC)
        self.assertIs(profile_for(SecretURL("https://h")), GENERIC)
        self.assertIs(profile_for(SecretKey("00" * 32)), KEY)
        self.assertIs(profile_for(SecretSeed("00" * 64)), SEED)
        self.assertIs(profile_for(SecretDSN("host=h password=p")), DSN)
        self.assertIs(profile_for(TeamToken("t")), TOKEN)
        self.assertIs(profile_for(SecretCredentials("u:p")), CREDENTIALS)

    def test_key_profiles_do_not_index_generic_fragments(self):
        batch = Registration()
        add_secret(SecretKey("aB3" * 20), batch)
        self.assertEqual(batch.tokens, set())


class ConnectionStringTests(unittest.TestCase):
    def test_unquoted_libpq_escapes_match_the_client_value(self):
        raw = r"sky\ meadow\\west"
        decoded = r"sky meadow\west"
        public = "host=localhost user=app"
        pair = base64.b64encode(f"app:{decoded}".encode()).decode()
        for mode in MODES:
            with self.subTest(mode=mode):
                masks = registry(SecretDSN(f"{public} password={raw}"), mode)
                for spelling in (raw, decoded, pair):
                    self.assertEqual(
                        masks.redact(f"{public} value={spelling}"), f"{public} value=***"
                    )

    def test_libpq_properties_mask_the_password_and_keep_the_host(self):
        dsn = SecretDSN(
            "host=db.internal port=5432 dbname=orders user=app "
            r"password='p a\'ss;w0rd' sslmode=require"
        )
        pair = base64.b64encode(b"app:p a'ss;w0rd").decode()
        for mode in MODES:
            with self.subTest(mode=mode):
                secrets = registry(dsn, mode)
                self.assertEqual(secrets.redact("password=p a'ss;w0rd"), "password=***")
                self.assertEqual(secrets.redact(r"value p a\'ss;w0rd"), "value ***")
                self.assertEqual(secrets.redact(f"auth={pair}"), "auth=***")
                public = "host=db.internal port=5432 user=app dbname=orders"
                self.assertEqual(secrets.redact(public), public)

    def test_odbc_braces_and_azure_account_keys(self):
        odbc = SecretDSN(
            "Driver={ODBC Driver 18};Server=tcp:sql.example.net,1433;"
            "Database=sales;Uid=report;Pwd={x;y}}z9Q};Encrypt=yes"
        )
        azure = SecretDSN(
            "DefaultEndpointsProtocol=https;AccountName=acme;"
            f"AccountKey={ACCOUNT_KEY};EndpointSuffix=core.windows.net"
        )
        secrets = SecretRegistry()
        secrets.register(odbc, azure)
        self.assertEqual(secrets.redact("login failed: x;y}z9Q"), "login failed: ***")
        self.assertEqual(secrets.redact("Pwd={x;y}}z9Q}"), "Pwd=***")
        self.assertEqual(secrets.redact(f"key {ACCOUNT_KEY} rejected"), "key *** rejected")
        public = "Server=tcp:sql.example.net,1433;Uid=report AccountName=acme"
        self.assertEqual(secrets.redact(public), public)

    def test_public_endpoints_of_a_connection_string_stay_visible(self):
        azure = SecretDSN(
            "DefaultEndpointsProtocol=http;AccountName=devacct;"
            f"AccountKey={ACCOUNT_KEY};BlobEndpoint=http://127.0.0.1:10000/devacct;"
        )
        postgres = SecretDSN("postgresql://app:Tr0ub4dor-x9Q@db.internal:5432/orders")
        for mode in ("auto", "exact", "delimited"):
            with self.subTest(mode=mode):
                secrets = SecretRegistry(token_mode=mode)
                secrets.register(azure, postgres)
                for public in (
                    "GET http://127.0.0.1:10000/devacct/orders?restype=container failed",
                    "could not connect to db.internal:5432/orders",
                ):
                    self.assertEqual(secrets.redact(public), public)
                self.assertEqual(secrets.redact(f"key {ACCOUNT_KEY}"), "key ***")
                self.assertEqual(secrets.redact("auth Tr0ub4dor-x9Q"), "auth ***")

    def test_semicolon_values_keep_spaces_and_quotes(self):
        dsn = SecretDSN('Server=tcp:x;User ID=report;Password=two words;Token="q;""r";')
        secrets = registry(dsn)
        self.assertEqual(secrets.redact("rejected two words"), "rejected ***")
        self.assertEqual(secrets.redact('token q;"r expired'), "token *** expired")
        self.assertEqual(secrets.redact("User ID=report"), "User ID=report")

    def test_property_scans_stay_linear(self):
        for value in ("a " * 20000, " " * 40000 + "x", "a={;" * 10000):
            with self.subTest(value=value[:8]):
                batch = Registration()
                add_secret(SecretDSN(value), batch)

    def test_jdbc_urls_and_property_lists(self):
        secrets = SecretRegistry()
        secrets.register(
            SecretDSN("jdbc:postgresql://db.internal:5432/orders?user=app&password=Tr0ub4dor%263"),
            SecretDSN("jdbc:sqlserver://sql.internal:1433;databaseName=sales;user=r;password=S3c!"),
        )
        self.assertEqual(secrets.redact("password=Tr0ub4dor&3"), "password=***")
        self.assertEqual(secrets.redact("password=Tr0ub4dor%263"), "password=***")
        self.assertEqual(secrets.redact("password=S3c! rejected"), "password=*** rejected")
        public = "jdbc:postgresql://db.internal:5432/orders databaseName=sales;user=r"
        self.assertEqual(secrets.redact(public), public)

    def test_property_names_that_hold_paths_or_names_stay_public(self):
        dsn = SecretDSN("host=h sslkey=/etc/ssl/client.key passfile=/home/app/.pgpass password=pw9")
        secrets = registry(dsn)
        public = "sslkey=/etc/ssl/client.key passfile=/home/app/.pgpass"
        self.assertEqual(secrets.redact(public), public)

    def test_display_keeps_the_url_rule(self):
        self.assertEqual(str(SecretDSN("postgresql://u:p@db:5432/x")), "postgresql://db:5432")
        self.assertEqual(str(SecretDSN("host=db password=p")), "**********")


class TokenTests(unittest.TestCase):
    def test_a_jwt_is_masked_by_claims_and_signature_not_by_its_header(self):
        header, claims, signature = JWT.split(".")
        for mode in MODES:
            with self.subTest(mode=mode):
                secrets = registry(SecretToken(JWT), mode)
                self.assertEqual(secrets.redact(f"Bearer {JWT}"), "Bearer ***")
                self.assertEqual(secrets.redact(f"sig={signature}"), "sig=***")
                self.assertEqual(secrets.redact(f"rest={claims}.{signature}"), "rest=***")
                self.assertEqual(secrets.redact(f"header={header}"), f"header={header}")

    def test_case_changes_of_a_long_token_are_masked(self):
        token = VENDOR_TOKEN
        secrets = registry(SecretToken(token))
        self.assertEqual(secrets.redact(token.lower()), "***")
        self.assertEqual(secrets.redact(token.upper()), "***")
        self.assertEqual(secrets.redact(token[:20] + "..."), "***...")
        self.assertEqual(secrets.redact("prefix sk_live_ only"), "prefix sk_live_ only")

    def test_passwords_of_connection_strings_and_pairs_match_in_any_case(self):
        secrets = SecretRegistry()
        secrets.register(
            SecretDSN("host=db.internal user=app password=Hunter2Moon"),
            SecretDSN("postgresql://app:Kelp%2177Fig@db.internal/orders"),
            SecretDSN("jdbc:postgresql://db.internal/orders?user=app&password=Moss9Lark4"),
            SecretCredentials.from_pair("svc-reporter", "Plum88Rivet"),
        )
        for value in ("Hunter2Moon", "Kelp!77Fig", "Moss9Lark4", "Plum88Rivet"):
            for spelling in (value.upper(), value.lower()):
                with self.subTest(spelling=spelling):
                    self.assertEqual(secrets.redact(f"auth {spelling}"), "auth ***")
        public = "HOST=DB.INTERNAL USER=APP svc-reporter"
        self.assertEqual(secrets.redact(public), public)

    def test_encoded_case_variants_of_passwords_are_masked(self):
        secrets = SecretRegistry()
        secrets.register(
            SecretDSN("host=db.internal user=app password=Hunter2Moon"),
            SecretDSN("postgresql://app:Kelp%2177Fig@db.internal/orders"),
            SecretCredentials.from_pair("svc-reporter", "Plum88Rivet"),
        )
        for value in ("Hunter2Moon", "Kelp!77Fig", "Plum88Rivet"):
            for spelling in (value.upper(), value.lower()):
                for user in ("app", "svc-reporter", "someone-else"):
                    basic = base64.b64encode(f"{user}:{spelling}".encode()).decode()
                    with self.subTest(spelling=spelling, user=user):
                        self.assertEqual(secrets.redact(f"Basic {basic}"), "Basic ***")
                encoded = base64.b64encode(spelling.encode()).decode()
                with self.subTest(spelling=spelling, form="base64"):
                    self.assertEqual(secrets.redact(f"pw={encoded}"), "pw=***")

    def test_case_variants_are_limited_to_tokens(self):
        for secret in (SecretText("Cedar47Mint99Plum"), SecretToken("Short1Tok3n")):
            with self.subTest(secret=type(secret).__name__):
                value = secret.get_secret_value()
                self.assertEqual(registry(secret).redact(value.lower()), value.lower())


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.aws = SecretCredentials.from_pair(
            "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        )

    def test_the_identifier_stays_visible_and_the_secret_is_masked(self):
        line = "access_key=AKIAIOSFODNN7EXAMPLE secret=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        for mode in MODES:
            with self.subTest(mode=mode):
                self.assertEqual(
                    registry(self.aws, mode).redact(line),
                    "access_key=AKIAIOSFODNN7EXAMPLE secret=***",
                )

    def test_joined_forms_are_masked(self):
        user = SecretCredentials.from_pair("app", "cedar/47+mint")
        secrets = registry(user)
        basic = base64.b64encode(b"app:cedar/47+mint").decode()
        self.assertEqual(
            secrets.redact(f"Authorization: Basic {basic}"), "Authorization: Basic ***"
        )
        self.assertEqual(secrets.redact(f"token={basic}"), "token=***")
        self.assertEqual(secrets.redact("https://app:cedar%2F47%2Bmint@h/"), "https://***@h/")
        self.assertEqual(secrets.redact("user app failed"), "user app failed")

    def test_display_shows_only_the_identifier(self):
        self.assertEqual(str(self.aws), "AKIAIOSFODNN7EXAMPLE:**********")
        self.assertEqual(repr(self.aws), "SecretCredentials('AKIAIOSFODNN7EXAMPLE:**********')")
        self.assertEqual(self.aws.identifier, "AKIAIOSFODNN7EXAMPLE")

    def test_construction_requires_both_halves(self):
        for value in ("no-separator", "user:"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                SecretCredentials(value)
        with self.assertRaises(ValueError):
            SecretCredentials.from_pair("a:b", "secret")
        self.assertEqual(
            SecretCredentials.from_pair("u", SecretText("p")).get_secret_value(), "u:p"
        )

    def test_models_serialize_a_fixed_mask(self):
        class Settings(BaseModel):
            creds: SecretCredentials
            token: SecretToken
            dsn: SecretDSN

        settings = Settings(creds="u:p", token="t0k3n", dsn="host=x password=y")
        self.assertIsInstance(settings.creds, SecretCredentials)
        self.assertEqual(
            settings.model_dump(mode="json"),
            {"creds": "**********", "token": "**********", "dsn": "**********"},
        )


class MnemonicDerivationTests(unittest.TestCase):
    # The BIP-39 test phrase. Its seed and xprv are the published test vectors.
    PHRASE = "abandon " * 11 + "about"
    SEED = (
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
        "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
    )
    MASTER_KEYS = (
        "1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67",  # BIP32 secp256k1
        "8e78e451bfb137afc6ab230725d621f0880801989328d970073288856d7ab996",  # SLIP-10 P-256
        "560f9f3c94558b6551928bb781cf6092c6b8800b4fc544af2c9444ed126d51aa",  # SLIP-10 Ed25519
    )
    XPRV = "".join(
        (
            "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1ku",
            "HnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu",
        )
    )
    XPUB = "".join(
        (
            "xpub661MyMwAqRbcFkPHucMnrGNzDwb6teAX1RbKQmqtEF8kK3Z7LZ59",
            "qafCjB9eCRLiTVG3uxBxgKvRgbubRhqSKXnGGb1aoaqLrpMBDrVxga8",
        )
    )

    def test_vectors(self):
        seed = bip39_seed("  " + self.PHRASE.replace(" ", "   ") + "\n")
        assert seed is not None
        self.assertEqual(seed.hex(), self.SEED)
        derived = seed_secrets(seed)
        self.assertEqual([key.hex() for key in derived.keys[:3]], list(self.MASTER_KEYS))
        self.assertIn(self.XPRV, derived.extended)
        self.assertIsNone(bip39_seed("only three words"))

    def test_derived_secrets_are_masked_and_public_keys_stay(self):
        secrets = registry(SecretMnemonic(self.PHRASE))
        seed = bytes.fromhex(self.SEED)
        for leak in (
            f"seed={self.SEED}",
            f"seed={self.SEED[:40]}",
            f"seed={base64.b64encode(seed).decode()}",
            *(f"master={key}" for key in self.MASTER_KEYS),
            f"root={self.XPRV}",
        ):
            with self.subTest(leak=leak[:16]):
                self.assertEqual(secrets.redact(leak), leak.partition("=")[0] + "=***")
        public = f"root={self.XPUB}"
        self.assertEqual(secrets.redact(public), public)

    def test_a_phrase_in_another_case_covers_the_lowercase_derivation(self):
        for phrase in (self.PHRASE.upper(), self.PHRASE.title()):
            secrets = registry(SecretMnemonic(phrase))
            with self.subTest(phrase=phrase[:12]):
                self.assertEqual(secrets.redact(f"seed={self.SEED}"), "seed=***")
                self.assertEqual(secrets.redact(f"root={self.XPRV}"), "root=***")
                self.assertEqual(secrets.redact(f"master={self.MASTER_KEYS[0]}"), "master=***")
                self.assertEqual(secrets.redact(f"root={self.XPUB}"), f"root={self.XPUB}")

    def test_a_truncated_xprv_is_masked_after_the_shared_header(self):
        secrets = registry(SecretMnemonic(self.PHRASE))
        self.assertEqual(secrets.redact(f"root={self.XPRV[:40]}"), f"root={self.XPRV[:16]}***")
        # Another wallet's master xprv shares only the header and stays as it was.
        other_seed = bip39_seed("zoo " * 11 + "wrong")
        assert other_seed is not None
        other = seed_secrets(other_seed).extended[0]
        self.assertEqual(secrets.redact(f"root={other}"), f"root={other}")


def _hs256(
    secret: bytes,
    claims: str = '{"sub":"42","iat":1767225600}',
    header: str = '{"alg":"HS256","typ":"JWT"}',
) -> str:
    def encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    message = encode(header.encode()) + "." + encode(claims.encode())
    return message + "." + encode(hmac.digest(secret, message.encode(), "sha256"))


class SignedJwtTests(unittest.TestCase):
    SECRET = "jwt-signing-S3cret-2026-Qx7Lm9"  # gitleaks:allow

    def test_a_jwt_signed_with_a_registered_secret(self):
        token = _hs256(self.SECRET.encode())
        header = token.partition(".")[0]
        for secret in (SecretStr(self.SECRET), SecretToken(self.SECRET), SecretKey(self.SECRET)):
            secrets = registry(secret)
            with self.subTest(kind=type(secret).__name__):
                self.assertEqual(
                    secrets.redact(f"Bearer {token} request_id=r-7"),
                    f"Bearer {header}.*** request_id=r-7",
                )

    def test_a_jwt_signed_with_another_secret_stays(self):
        secrets = registry(SecretStr(self.SECRET))
        for token in (JWT, _hs256(b"another-signing-secret-77")):
            with self.subTest(token=token[-8:]):
                self.assertEqual(secrets.redact(f"Bearer {token}"), f"Bearer {token}")

    def test_a_header_with_whitespace(self):
        # JSON allows whitespace around the object and its members, so the header need not
        # start eyJ.
        secrets = registry(SecretStr(self.SECRET))
        for header in (
            '{ "alg":"HS256","typ":"JWT"}',
            '{\n"alg":"HS256"}',
            ' {"alg":"HS256"}',
            '\r\n\t{"alg" : "HS256"}',
        ):
            token = _hs256(self.SECRET.encode(), header=header)
            other = _hs256(b"another-signing-secret-77", header=header)
            with self.subTest(header=header):
                self.assertFalse(token.startswith("eyJ"))
                prefix = token.partition(".")[0]
                self.assertEqual(secrets.redact(f"jwt={token}"), f"jwt={prefix}.***")
                self.assertEqual(secrets.redact(f"jwt={other}"), f"jwt={other}")

    def test_dotted_names_stay(self):
        secrets = registry(SecretStr(self.SECRET))
        for text in (
            "host=api.internal.example-service-name.io",
            "module=hushfang.signatures.jwt_spans_for_text",
            "version=1234.5678.abcdefghijklmnopqrstuvwxyz",
        ):
            self.assertEqual(secrets.redact(text), text)

    def test_a_forged_signature_stays(self):
        header, claims, _ = _hs256(self.SECRET.encode()).split(".")
        forged = f"{header}.{claims}." + base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")
        secrets = registry(SecretStr(self.SECRET))
        self.assertEqual(secrets.redact(forged), forged)


class WalletDerivationTests(unittest.TestCase):
    """Child keys and conversions, checked against the BIP-84 test vectors and keys that
    bip-utils and PyNaCl derive for the same public phrase and seed."""

    PHRASE = "abandon " * 11 + "about"
    ETHEREUM = (
        "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727"  # m/44'/60'/0'/0/0
    )
    WIF = "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d"  # m/84'/0'/0'/0/0
    ZPRV = "".join(
        (
            "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfv",
            "qWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE",
        )
    )
    ZPUB = "".join(
        (
            "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1",
            "ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs",
        )
    )
    SOLANA_PAIR = "".join(  # m/44'/501'/0'/0', seed and public key in Base58
        (
            "27npWoNE4HfmLeQo1TyWcW7NEA28qnsnDK7kcttDQEWrCWnro83HMJ97rMmpvYYZ",
            "RwDAvG4KRuB7hTBacvwD7bgi",
        )
    )
    SOLANA_PUBLIC = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
    ADDRESS = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"

    def test_child_keys_on_common_paths(self):
        secrets = registry(SecretMnemonic(self.PHRASE))
        for leak in (self.ETHEREUM, "0x" + self.ETHEREUM, self.WIF, self.ZPRV, self.SOLANA_PAIR):
            with self.subTest(leak=leak[:12]):
                self.assertEqual(secrets.redact(f"key={leak}"), "key=***")
        for public in (self.ZPUB, self.SOLANA_PUBLIC, self.ADDRESS):
            with self.subTest(public=public[:12]):
                self.assertEqual(secrets.redact(f"pub={public}"), f"pub={public}")

    def test_a_registered_seed_covers_its_wallet_keys(self):
        seed = bip39_seed(self.PHRASE)
        assert seed is not None
        secrets = registry(SecretSeed(seed))
        self.assertEqual(secrets.redact(f"key={self.ETHEREUM}"), "key=***")
        self.assertEqual(secrets.redact(f"pub={self.ZPUB}"), f"pub={self.ZPUB}")

    def test_extra_paths_and_passphrases(self):
        plain = registry(SecretMnemonic(self.PHRASE))
        far = "m/44'/60'/0'/0/50"
        mnemonic = SecretMnemonic(self.PHRASE, passphrase="TREZOR", paths=[far])
        protected = bip39_seed(self.PHRASE, "TREZOR")
        assert protected is not None
        derived = seed_secrets(protected, ((0x8000002C, 0x8000003C, 0x80000000, 0, 50),))
        leaks = (protected.hex(), derived.keys[0].hex(), derived.keys[-1].hex(), "TREZOR")
        secrets = registry(mnemonic)
        for leak in leaks:
            with self.subTest(leak=leak[:12]):
                self.assertEqual(plain.redact(f"k={leak}"), f"k={leak}")
                self.assertEqual(secrets.redact(f"k={leak}"), "k=***")
        # A copy keeps the options; the value itself compares equal.
        self.assertEqual(
            secrets.redact(f"k={leaks[2]}"),
            registry(SecretMnemonic(mnemonic)).redact(f"k={leaks[2]}"),
        )
        self.assertEqual(mnemonic, SecretMnemonic(self.PHRASE))

    def test_invalid_paths_are_rejected(self):
        for paths in ("m/44'/0'", ["44/0"], ["m/44'/x"], [44], ["m/2147483648"]):
            with self.subTest(paths=paths), self.assertRaises((TypeError, ValueError)):
                SecretMnemonic(self.PHRASE, paths=paths)  # ty: ignore[invalid-argument-type]

    def test_entropy_bits(self):
        phrase = "legal winner thank year wave sausage worth useful legal winner thank yellow"
        secrets = registry(SecretMnemonic(phrase))
        # Each word is an 11-bit index into the wordlist; the last four bits are a checksum.
        bits = "01111111" * 16 + "1000"
        self.assertEqual(secrets.redact(f"bits={bits}"), "bits=***")
        self.assertEqual(secrets.redact("entropy=" + "7f" * 16), "entropy=***")

    def test_ripemd160_without_openssl(self):
        # The parent fingerprint of an account xprv needs RIPEMD-160 when OpenSSL omits it.
        import hashlib
        from unittest import mock

        from hushfang.crypto import _ripemd160

        def missing(name, *args, **kwargs):
            raise ValueError("unsupported hash type " + name)

        with mock.patch.object(hashlib, "new", missing):
            digest = _ripemd160(b"abc")
            self.assertEqual(registry(SecretMnemonic(self.PHRASE)).redact(self.ZPRV), "***")
        self.assertEqual(digest.hex(), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")

    def test_ed25519_seed_conversions(self):
        key = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"  # gitleaks:allow
        secrets = registry(SecretKey(key))
        x25519 = "40a51f5d7591dfe6d13a0a42c2e2dd4aeb1a2aec59cf165d81361afb54ebcc63"
        pair = "2XAnC1UuoiLJxbjCq2YxSWfyGSLTGtSCqNpGpMgspYeFh35r4CCqCLNGZA7N1LoyxoXnXXyCwcqkQud8pa5QriQC"
        public = "9fijMemJYwXS5QD85Qxsq7iKqvSebgb6LvpGftgkeigk"
        self.assertEqual(secrets.redact(f"x={x25519} p={pair}"), "x=*** p=***")
        self.assertEqual(secrets.redact(f"pub={public}"), f"pub={public}")


if __name__ == "__main__":
    unittest.main()
