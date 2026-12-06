# How matching works

## Registration prepares spellings

When you register a secret, Hushfang computes the spellings that value can take, based on its kind, and stores them in an immutable matcher. For a text secret this includes the literal value, its Unicode normalizations, JSON, Python `repr` and HTML escapes, URL encoding, and the UTF-8 and Latin-1 bytes as hexadecimal, Base64 and Base32. Key kinds add integers, Base58, WIF and envelopes; URL and DSN kinds add the password, the Basic pair and the pieces a parser can split off.

```python
import base64

from hushfang import SecretRegistry, SecretText

registry = SecretRegistry()
registry.register(SecretText("Tr0ub4dor&3-horse"))

raw = b"Tr0ub4dor&3-horse"
print(
    registry.redact(
        f"b64={base64.b64encode(raw).decode()} hex={raw.hex()} html=Tr0ub4dor&amp;3-horse"
    )
)
```

```output
b64=*** hex=*** html=***
```

## Matching runs on the final text

`RedactingFormatter` formats a copy of the record first: it interpolates the arguments, renders the traceback and, for `wrap`, runs your own formatter. Only then does it search the finished line. So it sees exactly what the destination will store, including `repr()` output of library objects and a traceback's frame lines. The original record is not modified, so other handlers are unaffected.

Overlapping and adjacent matches are merged into one mask:

```python
from hushfang import SecretRegistry, SecretText

registry = SecretRegistry()
registry.register(SecretText("abc12345"), SecretText("12345xyz"))
print(registry.redact("x abc12345xyz y"))
```

```output
x *** y
```

## Token modes

Clients sometimes print part of a token: a truncated preview, a prefix in a debug line, a fragment in a URL. The `token_mode` of a registry decides how far Hushfang goes to recognize those fragments, and how it treats short values that may occur inside ordinary words.

| Mode | Fragments of token-shaped secrets | Short alphabetic secrets inside longer words |
| --- | --- | --- |
| `"auto"` (default) | Masked when they are separate tokens made of letters and digits | Kept: `prod` does not mask `production` |
| `"delimited"` | Distinctive prefixes and suffixes of 10+ characters, internal fragments of 15+ characters | Kept |
| `"exact"` | Not matched; only complete spellings | Masked as substrings |

```python
from hushfang import SecretRegistry, SecretText

line = "env=prod environment=production preview=sk9Qx2Lm7Vb4Zr8"
for mode in ("auto", "exact"):
    registry = SecretRegistry(token_mode=mode)
    registry.register(SecretText("prod"), SecretText("sk9Qx2Lm7Vb4Zr8Tp3Ks6Wd"))
    print(f"{mode:5}", registry.redact(line))
```

```output
auto  env=*** environment=production preview=***
exact env=*** environment=***uction preview=sk9Qx2Lm7Vb4Zr8
```

Use `"exact"` only if you need the original substring policy. Two identical strings with different sensitivity in the same line cannot be told apart by any mode; that needs context from the code that produces them.

## The mask

The replacement text is `***` unless you choose another one with `SecretRegistry(mask=...)` or `RedactingFormatter(..., mask=...)`. Binary output from `redact_bytes` uses its UTF-8 encoding. A secret wrapper printed directly uses its own display, such as `**********` or a URL origin.

## Failures

If formatting fails, for example because the arguments do not match the format string, `RedactingFormatter` returns the fixed line `[log record omitted: formatting failed]`. The standard library's error path would otherwise print the original message and arguments to stderr.

## Cost

Matching uses either a search over the prepared spellings or a lookup of candidate substrings by length, whichever is cheaper for the registry size. On an Apple M1 Max with CPython 3.14, one registered value added a median 3.0 µs to a clean 66-byte record; one million values added 14.0 µs. [Latency and memory measurements](../../benchmark/LATENCY.md)
