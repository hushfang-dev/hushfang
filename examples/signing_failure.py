# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang>=0.1.0,<0.3", "cryptography>=45"]
# ///
"""Sign and verify a digest, then observe a sanitized error from a faulty signer wrapper."""

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from hushfang import SecretKey, SecretRegistry, revealing


def sign(raw_key: bytes, digest: bytes) -> bytes:
    signer = ec.derive_private_key(int.from_bytes(raw_key, "big"), ec.SECP256R1())
    try:
        return signer.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except ValueError as cause:
        # This deliberately faulty wrapper attaches a key. cryptography only reports a size error.
        error = ValueError("P-256 signing failed")
        error.add_note(f"serialized key={raw_key.hex()}")
        raise error from cause


def main() -> None:
    generated = ec.generate_private_key(ec.SECP256R1())
    verifier = generated.public_key()
    key = SecretKey(generated.private_numbers().private_value.to_bytes(32, "big"))
    registry = SecretRegistry()
    digest = hashlib.sha256(b"public example message").digest()
    with revealing(key, registry=registry) as (raw_key,):
        signature = sign(raw_key, digest)
    verifier.verify(signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    print("request=s-12 P-256 signature verified")

    try:
        with revealing(key, registry=registry) as (raw_key,):
            sign(raw_key, digest[:20])
    except ValueError as error:
        print(f"request=s-13 {error}")
        print(f"cause={error.__cause__}")
        for note in getattr(error, "__notes__", ()):
            print(note)


if __name__ == "__main__":
    main()
