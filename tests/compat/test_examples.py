"""Run each library example and prove three things about its output.

1. The library really exposes a credential: some text the formatter received contained a
   registered value before masking.
2. Hushfang masked all of it: the final output contains nothing the registry still matches.
3. Checks that do not use the matcher agree. Each registered value and its password, key or
   secret part is absent, a derived secret computed with the library itself is absent, and
   the public request ID the example prints is still there.

A small bootstrap records every text the registry masks, every registry the example uses and
every secret it registers, then runs the example as ``__main__``. Examples whose library is
not installed are skipped.
"""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = sorted((ROOT / "examples/libraries").glob("*_demo.py"))

BOOTSTRAP = r"""
import io, json, runpy, sys
from hushfang import registry as module

seen, registries, raw = [], [], []
original = module.SecretRegistry._redact_text
original_add = module.add_secret

def add(secret, batch):
    value = secret.get_secret_value()
    raw.append([type(secret).__name__, value.hex() if isinstance(value, bytes) else str(value)])
    return original_add(secret, batch)

module.add_secret = add

def spy(self, text, *args, **kwargs):
    if self not in registries:
        registries.append(self)
    result = original(self, text, *args, **kwargs)
    seen.append(result != text)
    return result

module.SecretRegistry._redact_text = spy

class Tee(io.TextIOBase):
    def __init__(self, stream):
        self.stream, self.buffer_text = stream, io.StringIO()
    def write(self, text):
        self.buffer_text.write(text)
        return self.stream.write(text)
    def flush(self):
        self.stream.flush()

sys.stdout = Tee(sys.stdout)
sys.stderr = Tee(sys.stderr)
example, report = sys.argv[1], sys.argv[2]
sys.argv = [example]
try:
    runpy.run_path(example, run_name="__main__")
finally:
    output = sys.stdout.buffer_text.getvalue() + sys.stderr.buffer_text.getvalue()
    with open(report, "w") as handle:
        json.dump({
            "masked_something": any(seen),
            "left_in_output": [original(r, output) != output for r in registries],
            "registries": len(registries),
            "registered": raw,
            "output": output,
        }, handle)
"""


# Credential parts of a connection string or URL, found without Hushfang.
SECRET_PROPERTY = re.compile(
    r"(?i)(?:password|pwd|accountkey|secretkey|sharedaccesskey|token)=([^;&\s]+)"
)
# The public request ID each example prints, which masking must keep.
PUBLIC = {
    name: ("request=r-17",)
    for name in (
        "aiohttp_demo",
        "asyncpg_demo",
        "azure_blob_demo",
        "boto3_demo",
        "google_auth_demo",
        "httpx_demo",
        "psycopg_demo",
        "pymysql_demo",
        "requests_demo",
        "sqlalchemy_demo",
        "urllib3_demo",
    )
}
PUBLIC["pyjwt_demo"] = ("request_id=r-42",)
PHRASE = "legal winner thank year wave sausage worth useful legal winner thank yellow"
JWT_SECRET = "jwt-signing-S3cret-2026-Qx7Lm9-Kp4w"  # gitleaks:allow


def secret_parts(kind: str, value: str) -> set[str]:
    """The registered value and the parts of it that are secret, parsed independently."""
    parts = {value.strip()}
    if kind == "SecretCredentials":
        parts.add(value.partition(":")[2])
    try:
        password = urlsplit(value).password
    except ValueError:
        password = None
    if password:
        parts.update((password, unquote(password)))
    parts.update(unquote(match) for match in SECRET_PROPERTY.findall(value))
    return {part for part in parts if len(part) >= 6}


def derived_secrets(name: str) -> set[str]:
    """Secrets an example derives, computed with the library rather than with Hushfang."""
    if name == "bip_utils_demo":
        from bip_utils import (
            Bip32Slip10Secp256k1,
            Bip39SeedGenerator,
            Bip44,
            Bip44Changes,
            Bip44Coins,
        )

        seed = Bip39SeedGenerator(PHRASE).Generate()
        master = Bip32Slip10Secp256k1.FromSeed(seed).PrivateKey()
        account = Bip44.FromSeed(seed, Bip44Coins.ETHEREUM).Purpose().Coin().Account(0)
        children = {
            account.Change(Bip44Changes.CHAIN_EXT).AddressIndex(index).PrivateKey().Raw().ToHex()
            for index in (0, 42)
        }
        return {seed.hex(), master.Raw().ToHex(), master.ToExtended(), *children}
    if name == "pyjwt_demo":
        import jwt

        token = jwt.encode({"sub": "user-42"}, JWT_SECRET, algorithm="HS256")
        return {token.partition(".")[2]}
    return set()


class LibraryExamples(unittest.TestCase):
    def test_every_example_masks_what_its_library_exposes(self):
        self.assertEqual(len(EXAMPLES), 24)
        for example in EXAMPLES:
            with self.subTest(example.name), tempfile.TemporaryDirectory() as tmp:
                report = Path(tmp) / "report.json"
                result = subprocess.run(
                    [sys.executable, "-c", BOOTSTRAP, str(example), str(report)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                output = result.stdout + result.stderr
                if (
                    "ModuleNotFoundError" in output
                    and "hushfang" not in output.split("ModuleNotFoundError", 1)[1].splitlines()[0]
                ):
                    self.skipTest(f"{example.name}: library not installed")
                self.assertEqual(result.returncode, 0, output[-3000:])
                self.assertEqual(result.stderr, "", "examples should print only to stdout")
                facts = json.loads(report.read_text())
                self.assertGreater(facts["registries"], 0)
                self.assertTrue(facts["masked_something"], f"{example.name} exposed nothing")
                self.assertFalse(any(facts["left_in_output"]), output[-3000:])
                self.assertIn("***", result.stdout)
                # Independent of the matcher: what was registered or derived is gone.
                printed = facts["output"]
                secrets = derived_secrets(example.stem)
                for kind, value in facts["registered"]:
                    secrets |= secret_parts(kind, value)
                self.assertTrue(secrets)
                for secret in secrets:
                    self.assertNotIn(secret, printed, f"{example.name} printed a secret")
                for public in PUBLIC.get(example.stem, ()):
                    self.assertIn(public, printed, f"{example.name} lost {public!r}")


if __name__ == "__main__":
    unittest.main()
