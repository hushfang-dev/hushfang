# Signing keys and wallets

A private key rarely appears in a log the way it was loaded. A library prints it as an integer, as hex without the `0x`, inside a PEM or DER envelope, as Base64 or Base58, or as a list of bytes. A recovery phrase appears with a typo or different spacing. Register key material with a key kind, and Hushfang prepares those spellings from the type.

| Secret | Register it as | Masked spellings include |
| --- | --- | --- |
| Private key: hex, `0x` hex, raw bytes, WIF, xprv, PEM | `SecretKey` | Big- and little-endian integers, hex in any case, Base64, Base58, WIF, bit and octal strings, byte reprs, the key inside PEM, DER and OpenSSH envelopes |
| 64-byte BIP-39 seed | `SecretSeed` | Every byte of the seed in the same encodings, its master keys and the child keys on common wallet paths |
| Recovery phrase | `SecretMnemonic` | Any three consecutive words, in any case, with any separator, accents or escapes; its entropy, BIP-39 seed, master keys, master xprv and the child keys on common wallet paths |
| HMAC or JWT signing secret | `SecretText` | The usual text encodings, and the claims and signature of a JWT it signed |
| A JWT you receive from elsewhere | `SecretToken` | The token; the shared header stays visible |

A registered `SecretMnemonic` also covers its entropy, its BIP-39 seed, the master private keys and the child keys on common Bitcoin, Ethereum and Solana paths, in the case you wrote and in lowercase, as bip-utils derives them. Pass `passphrase=` for a seed with a passphrase and `paths=` for other derivation paths; see [wallet derivations](../reference/kinds.md#wallet-derivations). A 32-byte `SecretKey` covers its X25519 conversion, and a JWT signed with a registered secret or RSA key is recognized by its signature.

## cryptography

PEM exports in PKCS#8 and OpenSSH format and a key of the wrong length in frame variables both carry the key. An EC key prints as an integer through `private_numbers().private_value`; that form is masked too.

<!-- example: cryptography_demo -->
[cryptography example](../../examples/libraries/cryptography_demo.py)

## PyNaCl

`bytes(SigningKey)`, the Hex and Base64 encoders, the X25519 key from `to_curve25519_private_key()` and a hex seed with a typo in the frame variables. The verify key is public and stays visible.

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

A bad checksum leaves the phrase and its bits in the frame variables. The registered phrase also covers its seed, master keys and the child keys on common paths. The example passes one more path at registration.

<!-- example: bip_utils_demo -->
[bip-utils example](../../examples/libraries/bip_utils_demo.py)

## PyJWT

Key and algorithm errors leave the signing secret in the frame variables. A token signed with that secret can authenticate as your service. Hushfang recognizes it by its signature and masks its claims and signature; the header stays.

<!-- example: pyjwt_demo -->
[PyJWT example](../../examples/libraries/pyjwt_demo.py)

## python-ecdsa

python-ecdsa is not in the tested set because of [CVE-2024-23342](https://nvd.nist.gov/vuln/detail/CVE-2024-23342), which has no fixed release. Use cryptography or coincurve for EC keys. The compatibility tests for ecdsa still run when you install it yourself.
