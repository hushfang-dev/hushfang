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
| `SecretText` | `str` | `**********` | The value and its text encodings |
| `SecretBinary` | `bytes` | `**********` | The bytes and their encodings |
| `SecretToken` | `str` | `**********` | As `SecretText`, plus case changes of long tokens and JWT claims and signature |
| `SecretURL` | `str` | The origin, such as `https://hooks.example.com`, or a mask for ambiguous URLs | Password, Basic pair, token-like path segments, credential query parameters |
| `SecretDSN` | `str` | The origin of a URL DSN, or a mask for property lists | As `SecretURL`, plus credential properties of libpq, ODBC, ADO.NET and JDBC strings and their passwords in upper and lower case. Hosts and endpoints stay visible |
| `SecretCredentials` | `str` as `identifier:secret` | `identifier:**********` | The secret in any case and the pair, including HTTP Basic |
| `SecretKey` | `str` or `bytes` | `**********` | Key encodings, envelopes and integer forms |
| `SecretSeed` | `str` or `bytes` | `**********` | Every byte of the seed |
| `SecretMnemonic` | `str` | `**********` | Runs of three or more words. A phrase of 12 to 24 words also covers its BIP-39 seed without a passphrase, the BIP32 and SLIP-10 master private keys (secp256k1, P-256, Ed25519) and the master xprv and tprv, derived from the phrase as written and in lowercase |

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
