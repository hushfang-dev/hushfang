# Secret kinds

A secret kind is a Pydantic secret type that also tells Hushfang how the value can be spelled and which parts of it are public. Every kind maps to a mask profile in [`profiles.py`](../../src/hushfang/profiles.py); a subclass uses the profile of its nearest listed kind. For a summary table and examples of choosing one, see [Choose a kind](../how-to/settings.md#choose-a-kind).

## The kinds

```text
SecretText            a Pydantic SecretStr
├── SecretToken
├── SecretURL
│   └── SecretDSN
├── SecretCredentials
└── SecretMnemonic
SecretBinary          a Pydantic SecretBytes
SecretKey             a Pydantic Secret[str | bytes]
└── SecretSeed
```

You can use them anywhere Pydantic accepts its own secret types: as model fields, in `pydantic-settings`, in `TypeAdapter`.

## What a wrapper protects

The wrappers are stricter than Pydantic's own secret types: they hide the value from more of Python's object protocol.

| Boundary | Behavior |
| --- | --- |
| Printing and serialization | `SecretText`, `SecretBinary`, `SecretToken`, `SecretKey` and `SecretMnemonic` display a fixed mask. Pickle, instance dictionary inspection, length and mutation are disabled. Copying preserves the immutable wrapper. `SecretURL` and `SecretDSN` display a parsed URL origin and mask ambiguous URLs and property lists. `SecretCredentials` displays its identifier followed by a mask. Pydantic serialization of every kind writes a fixed mask. |
| Pydantic validation | `SecretModel` validates field defaults and omits secret defaults and examples from generated JSON schemas. `validate_model` registers a model after successful validation. A validation failure carries a summary of trusted field names and error codes. It can be inspected without retaining Pydantic's input-bearing error chain. Regular Pydantic model validation retains its native behavior. |
| Explicit disclosure | `revealing` yields raw values for a client call. It sanitizes exceptions leaving the block using the supplied registry. `reveal_structure` creates a plain copy of standard containers, preserving aliases, cycles and named tuples for an explicit serialization boundary. |
| Exception handling | `sanitize_exception(error, registry)` returns the error to forward. It handles causes, contexts, notes, groups, bytes, nested fields and process-exit status. It replaces an unsafe diagnostic when it cannot clean it. Enable this boundary before forwarding the exception to a separate reporter. Captured frame locals require a policy in that reporter. |
| Registry lifetime | Registrations are atomic and scoped to the registry. Readers see an immutable matching snapshot. A POSIX child retains registered values and can register after a multithreaded fork. Call `clear()` or discard the registry when its scope ends. |
| Log emission | Values are matched on the final formatted text. Named-field rules also cover nested built-in containers in messages, arguments and extra fields. The formatter works on a copy of the record. Use `redact_bytes` on a binary channel. |

## Text representations and cost

Registering text prepares literal and encoded forms, including XML text and common quoted XML/HTML attributes. A public string that only resembles a stored value should survive unchanged. The formatter selects between searching for the spellings and looking up candidate substrings by length. The fast path reuses the existing set and respects overlaps and short-word boundaries. [Markup fixtures](../../benchmark/hushbench/corpus/markup.json) · [Registry latency and memory](../../benchmark/LATENCY.md)

## Matching keys and phrases

- `SecretKey` accepts bytes or text. It recognizes raw and prefixed hexadecimal, checked WIF, raw Base58, standard BIP-32 xprv/tprv, Ed25519 seed-plus-public keypairs, JSON byte arrays and a complete PEM private-key envelope. WIF versions covered by the fixtures are `80`, `ef`, `b0`, `9e`, `cc` and `f1` in hexadecimal, with and without the compression marker. Invalid extended keys retain their literal mask. Public extended-key data does not supply private scalar aliases.
- Key encodings include hexadecimal dumps, RFC 4648 encodings, byte representations and decimal integers. For key-sized inputs the matcher can locate internal fragments of at least 15 characters containing an indexed eight-character sequence with at least three distinct characters. Long keys retain full-value matching. Base58 and decimal conversion are bounded at 1,785 bytes. Decimal results also respect the interpreter's integer conversion limit.
- `SecretSeed` marks every byte of a seed as private. Use it for a 64-byte BIP-39 seed. It also covers the master keys and the child keys on common wallet paths. A 64-byte Ed25519 keypair registered as `SecretKey` can expose its public half intentionally. A 32-byte `SecretKey` also covers its X25519 conversion and its 64-byte Ed25519 keypair.
- `SecretMnemonic` recognizes sequences of at least three registered words across case changes, combining marks, punctuation, numeric word labels, JSON escapes and URL escapes. Single words remain public. The Han segmentation rule applies to a registered phrase made of single Han characters. A phrase of 12 to 24 words also covers what a wallet derives from it: the entropy of an English phrase, the BIP-39 seed, the BIP32 and SLIP-10 master private keys for secp256k1, P-256 and Ed25519, the master and account extended private keys and the child keys on common Bitcoin, Ethereum and Solana paths. Pass `passphrase=` and `paths=` for a passphrase seed and other paths ([wallet derivations](../reference/kinds.md#wallet-derivations)). A wrapper can also carry additional exact spellings via `aliases=(... ,)`.
- Use `SecretRegistry(token_mode="delimited")` when the logging client emits truncated ASCII tokens as separate units. It can match a distinctive prefix or suffix of at least ten characters, and internal fragments of at least 15 characters containing a mixed-case or alphanumeric anchor. Short alphabetic strings of up to four characters require a word boundary on both sides. The default (`auto`, since 0.2.1) limits generic fragments to separate text tokens from ASCII credentials containing both letters and digits. It preserves ordinary identifiers around those fragments and short alphabetic substrings within longer words. Explicit `exact` mode keeps full substring matching for ordinary secrets. The benchmark displays both configurations. Two identical strings with different sensitivity in the same field require context from the producer.

[Bundled results](../../benchmark/RESULTS.md) · [Public crypto vectors and provenance](../../benchmark/SOURCES.md)
