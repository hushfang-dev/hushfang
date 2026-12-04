# Hushbench | Redaction Suite

Python 3.14.10 on macOS-27.2.1-arm64-arm-64bit-Mach-O.
pydantic 2.14.4, hushfang 0.1.0, logmask 0.1.5, loggingredactor 0.0.7.

| Adapter | Exact / all | Canary visible / sensitive | Clean intact / clean | Setup or render errors | Dropped |
| --- | ---: | ---: | ---: | ---: | ---: |
| stdlib | 8/34 | 26/26 | 8/8 | 0 | 0 |
| hushfang | 30/34 | 3/26 | 7/8 | 0 | 0 |
| logmask | 24/34 | 4/26 | 7/8 | 3 | 0 |
| loggingredactor | 18/34 | 14/26 | 7/8 | 0 | 0 |

Errors and drops fail exact output and produce no observed leak. Read these columns together.

| Case | Scope | stdlib | hushfang | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- |
| Truncated token in a message | exploratory | leaked | leaked | leaked | leaked |
| Basic header with an unknown username | exploratory | leaked | leaked | changed | leaked |
| Password field inside a nested payload | exploratory | leaked | leaked | leaked | exact |
| Public word containing a registered value | exploratory | exact | changed | changed | changed |
| Wrapped secret formatted directly | supported | exact | exact | exact | exact |
| Public retry metadata | supported | exact | exact | exact | exact |
| Public token with transposed digits | supported | exact | exact | exact | exact |
| Empty registration with a public event | supported | exact | exact | exact | exact |
| Public hexadecimal job identifier | supported | exact | exact | exact | exact |
| Public identifier in a mapping argument | supported | exact | exact | exact | exact |
| Public diagnostic in a chained exception | supported | exact | exact | exact | exact |
| Partially overlapping credentials | supported | leaked | exact | exact | leaked |
| Complete four-digit PIN | supported | leaked | exact | exact | exact |
| Password extracted from a registered URL | supported | leaked | exact | exact | leaked |
| Latin-1 Basic header derived from a URL | supported | leaked | exact | leaked | leaked |
| Credentials with no separator | supported | leaked | exact | exact | changed |
| Unicode credential in plain text | supported | leaked | exact | setup error | exact |
| Percent-encoded URL component | supported | leaked | exact | setup error | leaked |
| Form-encoded space and plus sign | supported | leaked | exact | exact | leaked |
| ASCII-escaped JSON string | supported | leaked | exact | setup error | leaked |
| Standard Base64 of binary bytes | supported | leaked | exact | exact | leaked |
| URL-safe Base64 of binary bytes | supported | leaked | exact | exact | leaked |
| Uppercase hexadecimal bytes | supported | leaked | exact | exact | leaked |
| Python bytes representation | supported | leaked | exact | changed | exact |
| Credential embedded in message text | supported | leaked | exact | exact | exact |
| Credential in positional format arguments | supported | leaked | exact | exact | exact |
| Repeated value in one event | supported | leaked | exact | exact | exact |
| Registered value in a formatter field | supported | leaked | exact | exact | exact |
| Credential in an exception message | supported | leaked | exact | exact | leaked |
| Credential in stack information | supported | leaked | exact | exact | leaked |
| Unregistered value in a named private field | supported | leaked | exact | leaked | exact |
| Credential spanning a line break | supported | leaked | exact | exact | exact |
| Credential in a mapping argument | supported | leaked | exact | exact | exact |
| Credential in a chained exception | supported | leaked | exact | exact | leaked |

## Median microseconds per formatted record

Median of 5 batches of 250 calls after warm-up. Lower is faster.

| Adapter | 1 secret | 32 secrets | 128 secrets |
| --- | ---: | ---: | ---: |
| stdlib | 1.97 | 1.97 | 2.03 |
| hushfang | 4.2 | 12.13 | 42.1 |
| logmask | 3.63 | 26.47 | 121.87 |
| loggingredactor | 6.89 | 7.89 | 12.73 |
