# Signing keys and wallets

A private key rarely appears in a log the way it was loaded. A library prints it as an integer, as hex without the `0x`, inside a PEM or DER envelope, as Base64 or Base58, or as a list of bytes. A recovery phrase appears with a typo or different spacing. Register key material with a key kind, and Hushfang prepares those spellings from the type.

| Secret | Register it as | Masked spellings include |
| --- | --- | --- |
| Private key: hex, `0x` hex, raw bytes, WIF, xprv, PEM | `SecretKey` | Big- and little-endian integers, hex in any case, Base64, Base58, WIF, bit and octal strings, byte reprs, the key inside PEM, DER and OpenSSH envelopes |
| 64-byte BIP-39 seed | `SecretSeed` | Every byte of the seed in the same encodings |
| Recovery phrase | `SecretMnemonic` | Any three consecutive words, in any case, with any separator, accents or escapes; its BIP-39 seed (no passphrase), master keys and master xprv |
| HMAC or JWT signing secret | `SecretText` | The usual text encodings |
| A JWT you mint | `SecretToken` | The token; the shared header stays visible |

A registered `SecretMnemonic` also covers its BIP-39 seed without a passphrase and the supported master private keys, in the case you wrote and in lowercase, as bip-utils derives them. A seed with a passphrase, a child key, a JWT signed with your secret and an X25519 key converted from Ed25519 are new values: register each one when your code creates it. The bip-utils and PyJWT examples below show how.

## cryptography

PEM exports in PKCS#8 and OpenSSH format and a key of the wrong length in frame variables both carry the key. An EC key prints as an integer through `private_numbers().private_value`; that form is masked too.

<!-- example: cryptography_demo -->
[cryptography example](../../examples/libraries/cryptography_demo.py)

## PyNaCl

`bytes(SigningKey)`, the Hex and Base64 encoders, and a hex seed with a typo in the frame variables. The verify key is public and stays visible.

<!-- example: pynacl_demo -->
[PyNaCl example](../../examples/libraries/pynacl_demo.py)

## coincurve

`to_int()`, `to_hex()`, `to_der()` and `to_pem()` each print the key in a different form. The public key stays visible, and so do the DER bytes that encode only the header and the public point.

<!-- example: coincurve_demo -->
[coincurve example](../../examples/libraries/coincurve_demo.py)

## eth-account

A typo in a recovery phrase puts the phrase into the error message. eth-keys prints the key itself in `repr()` and `str()`. The address stays visible.

<!-- example: eth_account_demo -->
[eth-account example](../../examples/libraries/eth_account_demo.py)

## web3

An RPC provider URL often carries a project key in its path. web3 logs it in the debug request line, and the connection error repeats it.

<!-- example: web3_demo -->
[web3 example](../../examples/libraries/web3_demo.py)

## bip-utils

A bad checksum leaves the phrase in the frame variables. The registered phrase also covers its seed and master keys. A child key depends on the derivation path, so the example registers it right after derivation.

<!-- example: bip_utils_demo -->
[bip-utils example](../../examples/libraries/bip_utils_demo.py)

## PyJWT

Key and algorithm errors leave the signing secret in the frame variables. A token signed with that secret is a new value that can authenticate as your service: register it as `SecretToken` when you mint it.

<!-- example: pyjwt_demo -->
[PyJWT example](../../examples/libraries/pyjwt_demo.py)

## python-ecdsa

python-ecdsa is not in the tested set because of [CVE-2024-23342](https://nvd.nist.gov/vuln/detail/CVE-2024-23342), which has no fixed release. Use cryptography or coincurve for EC keys. The compatibility tests for ecdsa still run when you install it yourself.
