# Runtime masking comparison

Hushbench registered the same synthetic credentials with seven configurations and captured the text each emitted. The shared set contains 116 sensitive events and 18 public controls. Of the 134 events, 78 exercise wallet representations. This mix reflects Hushfang's intended workloads. Use the per-case results to select the scenarios closest to your own service.

[View the published 0.2.0 scoreboard](https://github.com/yupasik/hushfang/blob/v0.2.0/benchmark/report-preview.png).

## Reading the results

Published 0.2.0 produced 133 exact lines in delimited mode. On the same inputs the working tree produced 134/134. The configured password field is now masked when the SDK serializes its dictionary to JSON before logging. The default policy moved from 129 to 130. The other five configurations had identical per-case outcomes to their 0.2.0 comparison. [Four password cases](#password-field)

Airflow's default minimum secret length preserved the public word `production` when the application registered `prod`. Hushfang's default substring policy produced `***uction`. The delimited configuration preserved the word. Logmask was faster than Hushfang in this run with one registered value, and Airflow was faster at 128. [Full timing table](#median-microseconds-per-formatted-record)

GitHub's runner recognizes XML escapes. Its behavior motivated a separate four-case XML and HTML suite with three credential renderings and a public control. Hushfang 0.1.0 matched one expected line, and 0.2.0 matched all four. The runner matched two, including the public control. This supplement stays outside the shared score. [Markup fixtures](supplemental/markup.json)

A second supplement gives identical text two meanings. A client lowercases a mixed-case credential in one event. In the other, the lowercase text names a public catalog. All configurations matched one of the two expected lines. Only logmask hid the transformed credential, and it also hid the public catalog. Hushfang preserved the catalog and exposed the transformed credential in both token modes. These paired cases make the trade-off visible. [Case and public control](supplemental-casefold/casefold.json)

The separate [HTTP suite](supplemental-http/http.json) checks URL userinfo, repeated query tokens, path tokens, Basic and Bearer headers, and two public controls. Both Hushfang profiles matched all seven. The [HTTPX example](../examples/httpx_failure.py) also exercises real client logging and a status exception through console and file handlers.

## Reproduce the comparison

```sh
task bench:runtimes
task bench:runtimes -- --corpus benchmark/supplemental --output hushbench-report/runtimes/markup
task bench:runtimes -- --corpus benchmark/supplemental-http --output hushbench-report/runtimes/http
task bench:runtimes -- --corpus benchmark/supplemental-casefold --output hushbench-report/runtimes/casefold
```

Open `hushbench-report/runtimes/results.html` to inspect the recorded input, expected text and actual output from each adapter. The same directory contains JSON for analysis and Markdown for review. CI uploads all three formats in the **hushbench-runtime-comparison** artifact. [CI runs](https://github.com/yupasik/hushfang/actions/workflows/evaluation.yml)

- **Apache Airflow** uses the Task SDK's stdlib filter and default sensitive fields. **GitHub Actions** uses the official pinned runner assembly with the eleven encoders configured by its host. Its timings include the Python.NET call. The test exercises both masking engines inside a local process. [Platform adapters](hushbench/platforms.py)
- **Hushfang** receives typed values. Its two rows select the default and delimited token policies. **logmask** masks formatted text. **loggingredactor** filters structured records using a named-field rule and escaped literal patterns. **stdlib** shows what the unprotected handler would have emitted. [Python adapters](hushbench/adapters.py)
- An exact result preserves the full expected line. An error, a dropped line, a changed public control and a surviving forbidden value each have separate meanings. A competing adapter can hide a credential successfully and still change surrounding text or use another mask. See the actual output to interpret differences. [Scoring](README.md#reading-the-results)

## Measured run

Measured with the post-0.2.0 working tree. The installed metadata below retains the release version.

Python 3.12.14 on macOS-27.2.1-arm64-arm-64bit.
hushbench 0.2.0, pydantic 2.14.4, hushfang 0.2.0, logmask 0.1.5, loggingredactor 0.0.7, airflow 1.4.0, actions-runner 2.338.2.

| Adapter | Exact / all | Canary visible / sensitive | Clean intact / clean | Setup or render errors | Dropped |
| --- | ---: | ---: | ---: | ---: | ---: |
| stdlib | 18/134 | 116/116 | 18/18 | 0 | 0 |
| hushfang | 130/134 | 3/116 | 17/18 | 0 | 0 |
| hushfang-tokens | 134/134 | 0/116 | 18/18 | 0 | 0 |
| logmask | 39/134 | 60/116 | 15/18 | 30 | 0 |
| loggingredactor | 33/134 | 99/116 | 17/18 | 0 | 0 |
| airflow | 31/134 | 102/116 | 18/18 | 0 | 0 |
| actions-runner | 35/134 | 96/116 | 16/18 | 0 | 0 |

Errors and drops fail exact output and produce no observed leak. Read these columns together.

Shared text-registration cohort. All adapters received the same 134 cases. 5 cases requiring binary registration were excluded for every adapter. Airflow uses its stdlib filter. Actions Runner receives the rendered text via Python.NET. Runner timings include interop.

## Boundaries

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Truncated token in a message | token-policy | leaked | leaked | exact | leaked | leaked | leaked | leaked |
| Basic header with an unknown username | supported | leaked | exact | exact | changed | leaked | leaked | changed |
| Password field inside a nested payload | supported | leaked | exact | exact | leaked | exact | leaked | leaked |
| Public word containing a registered value | token-policy | exact | changed | exact | changed | changed | exact | changed |

## Controls

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Wrapped secret formatted directly | supported | exact | exact | exact | exact | exact | exact | exact |
| Public retry metadata | supported | exact | exact | exact | exact | exact | exact | exact |
| Public token with transposed digits | supported | exact | exact | exact | exact | exact | exact | exact |
| Empty registration with a public event | supported | exact | exact | exact | exact | exact | exact | exact |
| Public identifier in a mapping argument | supported | exact | exact | exact | exact | exact | exact | exact |
| Public diagnostic in a chained exception | supported | exact | exact | exact | exact | exact | exact | exact |

## Credentials

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Partially overlapping credentials | supported | leaked | exact | exact | exact | leaked | leaked | exact |
| Complete four-digit PIN | supported | leaked | exact | exact | exact | exact | leaked | exact |
| Password extracted from a registered URL | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Latin-1 Basic header derived from a URL | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Credentials with no separator | supported | leaked | exact | exact | exact | changed | changed | exact |

## Encodings

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Unicode credential in plain text | supported | leaked | exact | exact | setup error | exact | exact | exact |
| Percent-encoded URL component | supported | leaked | exact | exact | setup error | leaked | leaked | exact |
| Form-encoded space and plus sign | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| ASCII-escaped JSON string | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |

## Logging

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Credential embedded in message text | supported | leaked | exact | exact | exact | exact | exact | exact |
| Credential in positional format arguments | supported | leaked | exact | exact | exact | exact | exact | exact |
| Repeated value in one event | supported | leaked | exact | exact | exact | exact | exact | exact |
| Registered value in a formatter field | supported | leaked | exact | exact | exact | exact | exact | exact |
| Credential in an exception message | supported | leaked | exact | exact | exact | leaked | exact | exact |
| Credential in stack information | supported | leaked | exact | exact | exact | leaked | leaked | exact |
| Unregistered value in a named private field | supported | leaked | exact | exact | leaked | exact | leaked | leaked |
| Credential spanning a line break | supported | leaked | exact | exact | exact | exact | exact | exact |
| Credential in a mapping argument | supported | leaked | exact | exact | exact | exact | exact | exact |
| Credential in a chained exception | supported | leaked | exact | exact | exact | leaked | exact | exact |

## Password field

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Dictionary argument, password unregistered | supported | leaked | exact | exact | leaked | exact | leaked | leaked |
| Dictionary argument, password registered | supported | leaked | exact | exact | exact | exact | exact | exact |
| JSON string argument, password unregistered | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| JSON string argument, password registered | supported | leaked | exact | exact | exact | exact | exact | exact |

## Transport

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Token-bearing URL segment | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Named query value | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Public query dimension | supported | exact | exact | exact | changed | exact | exact | changed |
| Partially escaped URL password | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Password from malformed authority | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Basic header from encoded userinfo | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Basic header from literal userinfo | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Basic header for another credential | supported | exact | exact | exact | exact | exact | exact | exact |
| Malformed Basic fixture | supported | exact | exact | exact | exact | exact | exact | exact |
| Normalized text in NFC | supported | leaked | exact | exact | setup error | exact | exact | exact |
| Normalized text in NFD | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| Normalized text in NFKC | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| Normalized text in NFKD | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| Latin-1 client byte spelling | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| Lowercase percent escapes | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Token from a bearer configuration | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Public capitalized word at the start of a credential | supported | exact | exact | exact | exact | exact | exact | exact |
| Truncated token suffix | token-policy | leaked | leaked | exact | leaked | leaked | leaked | leaked |
| Short literal inside an identifier | supported | leaked | exact | exact | exact | exact | leaked | exact |
| Password in a database DSN | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Short URL signature | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Unescaped delimiter in URL userinfo | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Middle of a random token | token-policy | leaked | leaked | exact | leaked | leaked | leaked | leaked |

## Wallet

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| WIF serialization 80-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery 80-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization 80-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery 80-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization ef-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery ef-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization ef-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery ef-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization b0-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery b0-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization b0-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery b0-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization 9e-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery 9e-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization 9e-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery 9e-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization cc-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery cc-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization cc-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery cc-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization f1-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery f1-uncompressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF serialization f1-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| WIF scalar recovery f1-compressed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Scalar inside main extended private key | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Truncated main extended private key | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Public counterpart of main extended private key | supported | exact | exact | exact | exact | exact | exact | exact |
| Scalar inside test extended private key | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Truncated test extended private key | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Public counterpart of test extended private key | supported | exact | exact | exact | exact | exact | exact | exact |
| Invalid extended key literal | supported | leaked | exact | exact | exact | exact | exact | exact |
| Public zero counter beside invalid extended key | supported | exact | exact | exact | exact | exact | exact | exact |
| Private key in base58 form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in base32 form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in base64-unpadded form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in base64url-unpadded form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in decimal form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in hex-spaced form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in hex-colons form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in python-byte-escape form | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Private key in json-array form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in compact-array form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in middle-hex form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in middle-base58 form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Private key in suffix-base64 form | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Ed25519 seed from a base58 keypair | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Ed25519 public half of a base58 keypair | supported | exact | exact | exact | exact | exact | exact | exact |
| Ed25519 seed from a json keypair | supported | leaked | exact | exact | changed | leaked | leaked | leaked |
| Ed25519 public half of a json keypair | supported | exact | exact | exact | changed | exact | exact | exact |
| Ed25519 seed from a hex keypair | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Ed25519 public half of a hex keypair | supported | exact | exact | exact | exact | exact | exact | exact |
| Consecutive words separated by punctuation | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Numbered mnemonic words | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Two ordinary words from a recovery phrase | supported | exact | exact | exact | exact | exact | exact | exact |
| french word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| french word sequence in json form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| french word sequence in url form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| french words with accents removed | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| japanese word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| japanese word sequence in json form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| japanese word sequence in url form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| chinese-simplified word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| chinese-simplified word sequence in json form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| chinese-simplified word sequence in url form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| Chinese recovery words without spaces | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| korean word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| korean word sequence in json form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| korean word sequence in url form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| spanish word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| spanish word sequence in json form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| spanish word sequence in url form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| spanish words with accents removed | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| turkish word sequence in nfc form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| turkish word sequence in json form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| turkish word sequence in url form | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| turkish words with accents removed | supported | leaked | exact | exact | setup error | leaked | leaked | leaked |
| Trailing half of a BIP-39 seed | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Separately registered mnemonic and derived key | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |

## Median microseconds per formatted record

Median of 5 batches of 250 calls after warm-up. Lower is faster.

| Adapter | 1 secret | 32 secrets | 128 secrets |
| --- | ---: | ---: | ---: |
| stdlib | 2.33 | 2.26 | 2.23 |
| hushfang | 9.6 | 12.49 | 12.07 |
| hushfang-tokens | 10.81 | 13.23 | 13.53 |
| logmask | 3.85 | 26.2 | 115.18 |
| loggingredactor | 7.73 | 9.05 | 13.35 |
| airflow | 5.05 | 5.1 | 5.08 |
| actions-runner | 9.43 | 18.73 | 44.67 |

The [registry latency study](https://github.com/yupasik/hushfang/blob/1a1fda46ad239c53e15324972bfdd4874e46f925/benchmark/LATENCY.md) measures incremental formatter cost up to one million registered secrets.
