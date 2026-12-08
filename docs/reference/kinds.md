# Secret kinds

```python
from hushfang import (
    SecretBinary,
    SecretCredentials,
    SecretDSN,
    SecretKey,
    SecretMnemonic,
    SecretSeed,
    SecretText,
    SecretToken,
    SecretURL,
)
```

All kinds are Pydantic secret types. Use them as model fields or construct them directly.

## Common constructor

<!-- fragment -->
```python
Kind(value, *, aliases=())
```

| Parameter | Meaning |
| --- | --- |
| `value` | The secret: `str` for text kinds, `bytes` for `SecretBinary`, `str` or `bytes` for `SecretKey` and `SecretSeed`. Another wrapper of the same family is accepted and keeps its aliases. |
| `aliases` | Extra text spellings to mask, such as a form your code produces that no kind covers. A plain string instead of an iterable raises `TypeError`. |

Text must be valid Unicode; lone surrogates raise `ValueError`.

## Common behavior

| Operation | Result |
| --- | --- |
| `get_secret_value()` | The raw value. The only intended way to read it. |
| `str()`, `format()` | `**********`, except for the kinds below |
| `repr()` | `Kind('**********')`, or the kind's display |
| `==`, `hash()` | Constant-time comparison with the same or a raw value |
| `bool()` | Whether the value is non-empty |
| `len()`, `pickle`, `vars()`, attribute assignment | `TypeError` or `AttributeError` |
| `copy.copy`, `copy.deepcopy` | The same object |
| `model_dump_json()`, JSON schema | A mask; the schema field gets `format: password` and `writeOnly: true` |

## Kind reference

| Kind | Accepts | `str()` shows | Matches |
| --- | --- | --- | --- |
| `SecretText` | `str` | `**********` | The value and its text encodings, and a JWT it signed with HMAC |
| `SecretBinary` | `bytes` | `**********` | The bytes and their encodings |
| `SecretToken` | `str` | `**********` | As `SecretText`, plus case changes of long tokens and JWT claims and signature |
| `SecretURL` | `str` | The origin, such as `https://hooks.example.com`, or a mask for ambiguous URLs | Password, Basic pair, token-like path segments, credential query parameters |
| `SecretDSN` | `str` | The origin of a URL DSN, or a mask for property lists | As `SecretURL`, plus credential properties of libpq, ODBC, ADO.NET and JDBC strings and their passwords in upper and lower case. Hosts and endpoints stay visible |
| `SecretCredentials` | `str` as `identifier:secret` | `identifier:**********` | The secret in any case and the pair, including HTTP Basic |
| `SecretKey` | `str` or `bytes` | `**********` | Key encodings, envelopes and integer forms. A 32-byte key also covers its X25519 conversion and Ed25519 key pair; an RSA key covers the JWTs it signed |
| `SecretSeed` | `str` or `bytes` | `**********` | Every byte of the seed, its master keys and the child keys on [common wallet paths](#wallet-derivations) |
| `SecretMnemonic` | `str` | `**********` | Runs of three or more words. A phrase of 12 to 24 words also covers its entropy, its BIP-39 seed, the BIP32 and SLIP-10 master private keys (secp256k1, P-256, Ed25519), the master xprv and tprv and the child keys on [common wallet paths](#wallet-derivations), derived from the phrase as written and in lowercase |

## Wallet derivations

<!-- fragment -->
```python
SecretMnemonic(value, *, passphrase=None, paths=(), aliases=())
SecretSeed(value, *, paths=(), aliases=())
```

A wallet prints what it derives more often than the phrase itself. A registered `SecretMnemonic` or `SecretSeed` also masks:

| Derived value | Covered |
| --- | --- |
| Entropy and its bits | The entropy bytes and the 11-bit word indexes with the checksum, for an English phrase |
| BIP-39 seed | Without a passphrase, and with the `passphrase` you pass |
| Master keys | BIP32 and SLIP-10 for secp256k1, P-256 and Ed25519, the master xprv and tprv |
| Bitcoin accounts | The first five receive and change keys of `m/44'/0'/0'`, `m/49'/0'/0'`, `m/84'/0'/0'` and `m/86'/0'/0'`, and the account xprv, yprv and zprv |
| Ethereum accounts | `m/44'/60'/0'/0/0` to `/4` and the Ledger Live accounts `m/44'/60'/1'/0/0` to `m/44'/60'/4'/0/0` |
| Solana accounts | `m/44'/501'/0'` to `/4'` and the same with `/0'`, with the 64-byte key pair in Base58 |
| Your own paths | Each path in `paths`, such as `m/44'/60'/0'/0/42`. A path of hardened steps only is also derived on Ed25519 |

Public keys, addresses and extended public keys stay visible. A path that is not a BIP32 path, such as `44'/0'`, raises `ValueError`. The passphrase itself is masked too. Derivation takes about 0.2 seconds per phrase at registration and nothing per record.

```python
from hushfang import SecretMnemonic, SecretRegistry

phrase = SecretMnemonic(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    passphrase="TREZOR",
    paths=["m/44'/60'/0'/0/42"],
)
registry = SecretRegistry()
registry.register(phrase)
print(registry.redact("m/44'/60'/0'/0/0 1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727"))
print(registry.redact("address 0x9858EfFD232B4033E47d90003D41EC34EcaEda94"))
```

```output
m/44'/60'/0'/0/0 ***
address 0x9858EfFD232B4033E47d90003D41EC34EcaEda94
```

## SecretCredentials

<!-- fragment -->
```python
SecretCredentials(value)  # "identifier:secret"
SecretCredentials.from_pair(identifier, secret)
credentials.identifier  # the public half
```

`value` without a `:` and a non-empty secret raises `ValueError`. `from_pair` raises `ValueError` if the identifier contains `:`, and accepts the secret as `str` or a text wrapper.

```python
from hushfang import SecretCredentials, SecretRegistry

pair = SecretCredentials.from_pair("svc-reports", "S3cure-pa55word!")
registry = SecretRegistry()
registry.register(pair)
print(pair, "|", pair.identifier)
print(registry.redact("login svc-reports:S3cure-pa55word! as svc-reports"))
```

```output
svc-reports:********** | svc-reports
login *** as svc-reports
```

[What each kind masks in detail](../concepts/secret-kinds.md) · [Choosing a kind](../how-to/settings.md#choose-a-kind)
