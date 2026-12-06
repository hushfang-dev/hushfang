# Hushbench | Redaction Suite

Measured with the post-0.2.0 working tree. The installed metadata below retains the release version.

Python 3.15.2 on macOS-27.2.1-arm64-arm-64bit-Mach-O.
hushbench 0.2.0, pydantic 2.14.4, hushfang 0.2.0, logmask 0.1.5, loggingredactor 0.0.7.

| Adapter | Exact / all | Canary visible / sensitive | Clean intact / clean | Setup or render errors | Dropped |
| --- | ---: | ---: | ---: | ---: | ---: |
| stdlib | 19/139 | 120/120 | 19/19 | 0 | 0 |
| hushfang | 135/139 | 3/120 | 18/19 | 0 | 0 |
| hushfang-tokens | 139/139 | 0/120 | 19/19 | 0 | 0 |
| logmask | 43/139 | 60/120 | 16/19 | 30 | 0 |
| loggingredactor | 35/139 | 102/120 | 18/19 | 0 | 0 |

Errors and drops fail exact output and produce no observed leak. Read these columns together.

## Boundaries

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Truncated token in a message | token-policy | leaked | leaked | exact | leaked | leaked |
| Basic header with an unknown username | supported | leaked | exact | exact | changed | leaked |
| Password field inside a nested payload | supported | leaked | exact | exact | leaked | exact |
| Public word containing a registered value | token-policy | exact | changed | exact | changed | changed |

## Controls

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Wrapped secret formatted directly | supported | exact | exact | exact | exact | exact |
| Public retry metadata | supported | exact | exact | exact | exact | exact |
| Public token with transposed digits | supported | exact | exact | exact | exact | exact |
| Empty registration with a public event | supported | exact | exact | exact | exact | exact |
| Public hexadecimal job identifier | supported | exact | exact | exact | exact | exact |
| Public identifier in a mapping argument | supported | exact | exact | exact | exact | exact |
| Public diagnostic in a chained exception | supported | exact | exact | exact | exact | exact |

## Credentials

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Partially overlapping credentials | supported | leaked | exact | exact | exact | leaked |
| Complete four-digit PIN | supported | leaked | exact | exact | exact | exact |
| Password extracted from a registered URL | supported | leaked | exact | exact | exact | leaked |
| Latin-1 Basic header derived from a URL | supported | leaked | exact | exact | leaked | leaked |
| Credentials with no separator | supported | leaked | exact | exact | exact | changed |

## Encodings

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Unicode credential in plain text | supported | leaked | exact | exact | setup error | exact |
| Percent-encoded URL component | supported | leaked | exact | exact | setup error | leaked |
| Form-encoded space and plus sign | supported | leaked | exact | exact | exact | leaked |
| ASCII-escaped JSON string | supported | leaked | exact | exact | setup error | leaked |
| Standard Base64 of binary bytes | supported | leaked | exact | exact | exact | leaked |
| URL-safe Base64 of binary bytes | supported | leaked | exact | exact | exact | leaked |
| Uppercase hexadecimal bytes | supported | leaked | exact | exact | exact | leaked |
| Python bytes representation | supported | leaked | exact | exact | changed | exact |

## Logging

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Credential embedded in message text | supported | leaked | exact | exact | exact | exact |
| Credential in positional format arguments | supported | leaked | exact | exact | exact | exact |
| Repeated value in one event | supported | leaked | exact | exact | exact | exact |
| Registered value in a formatter field | supported | leaked | exact | exact | exact | exact |
| Credential in an exception message | supported | leaked | exact | exact | exact | leaked |
| Credential in stack information | supported | leaked | exact | exact | exact | leaked |
| Unregistered value in a named private field | supported | leaked | exact | exact | leaked | exact |
| Credential spanning a line break | supported | leaked | exact | exact | exact | exact |
| Credential in a mapping argument | supported | leaked | exact | exact | exact | exact |
| Credential in a chained exception | supported | leaked | exact | exact | exact | leaked |

## Password field

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Dictionary argument, password unregistered | supported | leaked | exact | exact | leaked | exact |
| Dictionary argument, password registered | supported | leaked | exact | exact | exact | exact |
| JSON string argument, password unregistered | supported | leaked | exact | exact | leaked | leaked |
| JSON string argument, password registered | supported | leaked | exact | exact | exact | exact |

## Transport

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Token-bearing URL segment | supported | leaked | exact | exact | exact | leaked |
| Named query value | supported | leaked | exact | exact | leaked | leaked |
| Public query dimension | supported | exact | exact | exact | changed | exact |
| Partially escaped URL password | supported | leaked | exact | exact | exact | leaked |
| Password from malformed authority | supported | leaked | exact | exact | leaked | leaked |
| Basic header from encoded userinfo | supported | leaked | exact | exact | leaked | leaked |
| Basic header from literal userinfo | supported | leaked | exact | exact | exact | leaked |
| Basic header for another credential | supported | exact | exact | exact | exact | exact |
| Malformed Basic fixture | supported | exact | exact | exact | exact | exact |
| Normalized text in NFC | supported | leaked | exact | exact | setup error | exact |
| Normalized text in NFD | supported | leaked | exact | exact | setup error | leaked |
| Normalized text in NFKC | supported | leaked | exact | exact | setup error | leaked |
| Normalized text in NFKD | supported | leaked | exact | exact | setup error | leaked |
| Latin-1 client byte spelling | supported | leaked | exact | exact | setup error | leaked |
| Lowercase percent escapes | supported | leaked | exact | exact | exact | leaked |
| Token from a bearer configuration | supported | leaked | exact | exact | leaked | leaked |
| Public capitalized word at the start of a credential | supported | exact | exact | exact | exact | exact |
| Truncated token suffix | token-policy | leaked | leaked | exact | leaked | leaked |
| Short literal inside an identifier | supported | leaked | exact | exact | exact | exact |
| Password in a database DSN | supported | leaked | exact | exact | exact | leaked |
| Short URL signature | supported | leaked | exact | exact | leaked | leaked |
| Unescaped delimiter in URL userinfo | supported | leaked | exact | exact | leaked | leaked |
| Middle of a random token | token-policy | leaked | leaked | exact | leaked | leaked |

## Wallet

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| WIF serialization 80-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery 80-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization 80-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery 80-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization ef-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery ef-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization ef-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery ef-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization b0-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery b0-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization b0-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery b0-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization 9e-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery 9e-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization 9e-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery 9e-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization cc-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery cc-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization cc-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery cc-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization f1-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery f1-uncompressed | supported | leaked | exact | exact | leaked | leaked |
| WIF serialization f1-compressed | supported | leaked | exact | exact | leaked | leaked |
| WIF scalar recovery f1-compressed | supported | leaked | exact | exact | leaked | leaked |
| Scalar inside main extended private key | supported | leaked | exact | exact | leaked | leaked |
| Truncated main extended private key | supported | leaked | exact | exact | leaked | leaked |
| Public counterpart of main extended private key | supported | exact | exact | exact | exact | exact |
| Scalar inside test extended private key | supported | leaked | exact | exact | leaked | leaked |
| Truncated test extended private key | supported | leaked | exact | exact | leaked | leaked |
| Public counterpart of test extended private key | supported | exact | exact | exact | exact | exact |
| Invalid extended key literal | supported | leaked | exact | exact | exact | exact |
| Public zero counter beside invalid extended key | supported | exact | exact | exact | exact | exact |
| Private key in base58 form | supported | leaked | exact | exact | leaked | leaked |
| Private key in base32 form | supported | leaked | exact | exact | leaked | leaked |
| Private key in base64-unpadded form | supported | leaked | exact | exact | leaked | leaked |
| Private key in base64url-unpadded form | supported | leaked | exact | exact | leaked | leaked |
| Private key in decimal form | supported | leaked | exact | exact | leaked | leaked |
| Private key in hex-spaced form | supported | leaked | exact | exact | leaked | leaked |
| Private key in hex-colons form | supported | leaked | exact | exact | leaked | leaked |
| Private key in python-byte-escape form | supported | leaked | exact | exact | exact | leaked |
| Private key in json-array form | supported | leaked | exact | exact | leaked | leaked |
| Private key in compact-array form | supported | leaked | exact | exact | leaked | leaked |
| Private key in middle-hex form | supported | leaked | exact | exact | leaked | leaked |
| Private key in middle-base58 form | supported | leaked | exact | exact | leaked | leaked |
| Private key in suffix-base64 form | supported | leaked | exact | exact | leaked | leaked |
| Ed25519 seed from a base58 keypair | supported | leaked | exact | exact | leaked | leaked |
| Ed25519 public half of a base58 keypair | supported | exact | exact | exact | exact | exact |
| Ed25519 seed from a json keypair | supported | leaked | exact | exact | changed | leaked |
| Ed25519 public half of a json keypair | supported | exact | exact | exact | changed | exact |
| Ed25519 seed from a hex keypair | supported | leaked | exact | exact | leaked | leaked |
| Ed25519 public half of a hex keypair | supported | exact | exact | exact | exact | exact |
| Consecutive words separated by punctuation | supported | leaked | exact | exact | leaked | leaked |
| Numbered mnemonic words | supported | leaked | exact | exact | leaked | leaked |
| Two ordinary words from a recovery phrase | supported | exact | exact | exact | exact | exact |
| french word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked |
| french word sequence in json form | supported | leaked | exact | exact | setup error | leaked |
| french word sequence in url form | supported | leaked | exact | exact | setup error | leaked |
| french words with accents removed | supported | leaked | exact | exact | setup error | leaked |
| japanese word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked |
| japanese word sequence in json form | supported | leaked | exact | exact | setup error | leaked |
| japanese word sequence in url form | supported | leaked | exact | exact | setup error | leaked |
| chinese-simplified word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked |
| chinese-simplified word sequence in json form | supported | leaked | exact | exact | setup error | leaked |
| chinese-simplified word sequence in url form | supported | leaked | exact | exact | setup error | leaked |
| Chinese recovery words without spaces | supported | leaked | exact | exact | setup error | leaked |
| korean word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked |
| korean word sequence in json form | supported | leaked | exact | exact | setup error | leaked |
| korean word sequence in url form | supported | leaked | exact | exact | setup error | leaked |
| spanish word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked |
| spanish word sequence in json form | supported | leaked | exact | exact | setup error | leaked |
| spanish word sequence in url form | supported | leaked | exact | exact | setup error | leaked |
| spanish words with accents removed | supported | leaked | exact | exact | setup error | leaked |
| turkish word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked |
| turkish word sequence in json form | supported | leaked | exact | exact | setup error | leaked |
| turkish word sequence in url form | supported | leaked | exact | exact | setup error | leaked |
| turkish words with accents removed | supported | leaked | exact | exact | setup error | leaked |
| Trailing half of a BIP-39 seed | supported | leaked | exact | exact | leaked | leaked |
| Separately registered mnemonic and derived key | supported | leaked | exact | exact | leaked | leaked |

## Median microseconds per formatted record

Median of 5 batches of 250 calls after warm-up. Lower is faster.

| Adapter | 1 secret | 32 secrets | 128 secrets |
| --- | ---: | ---: | ---: |
| stdlib | 2.25 | 2.24 | 2.25 |
| hushfang | 9.57 | 12.03 | 12.11 |
| hushfang-tokens | 10.68 | 13.18 | 13.66 |
| logmask | 3.73 | 26.41 | 117.6 |
| loggingredactor | 6.94 | 7.89 | 12.88 |

The [registry latency study](https://github.com/yupasik/hushfang/blob/1a1fda46ad239c53e15324972bfdd4874e46f925/benchmark/LATENCY.md) measures incremental formatter cost up to one million registered secrets.
