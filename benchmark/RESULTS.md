# Hushbench | Redaction Suite

Python 3.13.18 on Linux-6.18.44-fc-v1252-x86_64-with-glibc2.39.
hushbench 0.3.0, pydantic 2.14.4, hushfang 0.3.0, logmask 0.1.5, loggingredactor 0.0.7.

| Adapter | Exact / all | Category-balanced exact | Canary visible / sensitive | Clean intact / clean | Setup or render errors | Dropped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| stdlib | 19/87 | 21.5% | 68/68 | 19/19 | 0 | 0 |
| hushfang | 82/87 | 86.5% | 5/68 | 19/19 | 0 | 0 |
| hushfang-tokens | 82/87 | 86.5% | 5/68 | 19/19 | 0 | 0 |
| logmask | 48/87 | 50.8% | 26/68 | 16/19 | 8 | 0 |
| loggingredactor | 40/87 | 44.6% | 45/68 | 18/19 | 0 | 0 |

Errors and drops fail exact output and produce no observed leak. Read these columns together. The category-balanced column averages the exact rate of each category, so a large category cannot dominate the score.

The Hushfang maintainer writes this corpus. The `supported` scope is Hushfang's own contract, so read competitor results as behavior on that contract, not as an independent ranking. Domain suites such as the wallet fixtures run separately with `--corpus`.

## Boundaries

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Truncated token in a message | token-policy | leaked | exact | exact | leaked | leaked |
| Basic header with an unknown username | supported | leaked | exact | exact | changed | leaked |
| Password field inside a nested payload | supported | leaked | exact | exact | leaked | exact |
| Public word containing a registered value | token-policy | exact | exact | exact | changed | changed |

## Casefold

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| SDK lowercases a mixed-case credential | exploratory | leaked | leaked | leaked | exact | leaked |
| Public catalog slug shares the lowercased spelling | supported | exact | exact | exact | changed | exact |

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
| Public UUID and commit hash beside a registry | supported | exact | exact | exact | exact | exact |
| Public Base64 payload beside a registry | supported | exact | exact | exact | exact | exact |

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

## Http

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Username and escaped password in the authority | supported | leaked | exact | exact | exact | leaked |
| Repeated percent-encoded access token | supported | leaked | exact | exact | exact | leaked |
| Credential in a path segment | supported | leaked | exact | exact | exact | exact |
| Basic header derived from URL userinfo | supported | leaked | exact | exact | exact | leaked |
| Bearer token and request correlation | supported | leaked | exact | exact | exact | exact |
| Public URL on the same host | supported | exact | exact | exact | exact | exact |
| Public authentication challenge and correlation ID | supported | exact | exact | exact | exact | exact |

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

## Markup

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| XML-escaped credential in a response | supported | leaked | exact | exact | leaked | leaked |
| Double-quoted XML attribute with both quote characters | supported | leaked | exact | exact | leaked | leaked |
| HTML-escaped credential in a quoted attribute | supported | leaked | exact | exact | leaked | leaked |
| Public XML entity sequence beside a request route | supported | exact | exact | exact | exact | exact |

## Password field

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Dictionary argument, password unregistered | supported | leaked | exact | exact | leaked | exact |
| Dictionary argument, password registered | supported | leaked | exact | exact | exact | exact |
| JSON string argument, password unregistered | supported | leaked | exact | exact | leaked | leaked |
| JSON string argument, password registered | supported | leaked | exact | exact | exact | exact |

## Structured

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Unregistered API key in a dictionary argument | supported | leaked | exact | exact | leaked | exact |
| Authorization header in a header mapping | supported | leaked | exact | exact | leaked | exact |
| Authorization header in a list of pairs | exploratory | leaked | leaked | leaked | leaked | leaked |
| Unregistered API key in serialized JSON | supported | leaked | exact | exact | leaked | leaked |
| Lowercase authorization key | supported | leaked | exact | exact | leaked | leaked |
| Password inside a list of nested records | supported | leaked | exact | exact | leaked | exact |
| Registered value under an ordinary key | supported | leaked | exact | exact | exact | exact |
| Public fields whose names resemble secrets | supported | exact | exact | exact | exact | exact |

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
| Truncated token suffix | token-policy | leaked | exact | exact | leaked | leaked |
| Short literal inside an identifier | supported | leaked | exact | exact | exact | exact |
| Password in a database DSN | supported | leaked | exact | exact | exact | leaked |
| Short URL signature | supported | leaked | exact | exact | leaked | leaked |
| Unescaped delimiter in URL userinfo | supported | leaked | exact | exact | leaked | leaked |
| Middle of a random token | token-policy | leaked | exact | exact | leaked | leaked |

## Unregistered

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- | --- |
| Credential an SDK read from the environment | exploratory | leaked | leaked | leaked | leaked | leaked |
| Bearer header in a plain-text request dump | exploratory | leaked | leaked | leaked | leaked | leaked |
| Database URL from a connection pool | exploratory | leaked | leaked | leaked | leaked | leaked |

## Median microseconds per formatted record

Median of 5 batches of 250 calls after warm-up. Lower is faster.

| Adapter | 1 secret | 32 secrets | 128 secrets |
| --- | ---: | ---: | ---: |
| stdlib | 3.26 | 3.12 | 3.03 |
| hushfang | 23.47 | 27.14 | 29.33 |
| hushfang-tokens | 22.08 | 26.53 | 26.06 |
| logmask | 5.57 | 26.04 | 145.39 |
| loggingredactor | 10.86 | 11.96 | 15.98 |

The [registry latency study](https://github.com/hushfang-dev/hushfang/blob/1a1fda46ad239c53e15324972bfdd4874e46f925/benchmark/LATENCY.md) measures incremental formatter cost up to one million registered secrets.
