# Runtime masking comparison

Hushbench registered the same synthetic credentials with seven configurations and captured the text each emitted. The Hushfang maintainer writes the corpus, and the `supported` scope is Hushfang's own contract. Read the results as behavior on that contract, not as an independent ranking.

The shared set contains 82 events in 12 categories: 64 sensitive events and 18 public controls. Until this revision, 78 of 134 shared events exercised wallet representations that only a typed key or recovery phrase can match. Those fixtures now form an opt-in suite in [supplemental-wallet](supplemental-wallet/wallet.json). The HTTP, XML/HTML and case-folding fixtures joined the shared set, along with structured payloads, values an SDK read without registering them and additional public controls.

[View the published 0.2.0 scoreboard](https://github.com/hushfang-dev/hushfang/blob/v0.2.0/benchmark/report-preview.png).

## Reading the results

Both Hushfang policies matched 77 of 82 expected lines, or 86.5% when each category has equal weight. Logmask matched 44 (48.7%), the Actions runner 40 (48.5%), loggingredactor 38 (44.6%) and the Airflow filter 32 (37.2%).

Hushfang failed all five exploratory cases. Three credentials were read by an SDK from its own configuration and never registered. A header kept as a list of pairs escaped the field rule, which only inspects mapping keys. A client lowercased a registered credential. Logmask was the only configuration to mask that lowercased credential, and it also changed the paired public catalog slug.

Public controls separate the engines too. The Airflow filter masked `password_policy` and `api_key_id` because its field rule matches parts of key names. Logmask and the Actions runner changed a public query dimension. Logmask, loggingredactor and the runner masked `prod` inside `production`. Hushfang preserved all 18 controls.

Logmask raised a setup error on eight events with non-ASCII credentials. In this run the Airflow filter and loggingredactor formatted a record faster than Hushfang at every registry size, and logmask was faster with one registered value. These timings come from a shared cloud Linux VM and are not comparable with the Apple M1 figures in the latency study.

A separate [precision suite](https://hushfang.dev/hushbench/precision/) contains eight sensitive cases and ten public controls, including short credentials next to JSON, Python and URL escapes. It tests Hushfang's default token policy and stays outside the shared score.

## Reproduce the comparison

```sh
task bench:runtimes
task bench:runtimes -- --corpus benchmark/supplemental-precision --output hushbench-report/runtimes/precision
task bench:runtimes -- --corpus benchmark/supplemental-wallet --output hushbench-report/runtimes/wallet
```

Open `hushbench-report/runtimes/results.html` to inspect the recorded input, expected text and actual output from each adapter. The same directory contains JSON for analysis and Markdown for review. CI uploads all three formats in the **hushbench-runtime-comparison** artifact. [CI runs](https://github.com/hushfang-dev/hushfang/actions/workflows/evaluation.yml)

- **Apache Airflow** uses the Task SDK's stdlib filter and default sensitive fields. **GitHub Actions** uses the official pinned runner assembly with the eleven encoders configured by its host. Its timings include the Python.NET call. The test exercises both masking engines inside a local process. [Platform adapters](hushbench/platforms.py)
- **Hushfang** receives typed values. Its two rows select the default and delimited token policies. **logmask** masks formatted text. **loggingredactor** filters structured records using escaped literal patterns and the same named-field rule as Hushfang (`password`, `api_key`, `Authorization`). Hushfang matches those names regardless of case, and loggingredactor compares them exactly. **stdlib** shows what the unprotected handler would have emitted. [Python adapters](hushbench/adapters.py)
- An exact result preserves the full expected line. An error, a dropped line, a changed public control and a surviving forbidden value each have separate meanings. A competing adapter can hide a credential successfully and still change surrounding text or use another mask. See the actual output to interpret differences. [Scoring](README.md#reading-the-results)

## Measured run

Python 3.12.3 on Linux-6.18.44-fc-v1252-x86_64-with-glibc2.39.
hushbench 0.2.1, pydantic 2.14.4, hushfang 0.2.1, logmask 0.1.5, loggingredactor 0.0.7, airflow 1.4.0, actions-runner 2.338.2.

| Adapter | Exact / all | Category-balanced exact | Canary visible / sensitive | Clean intact / clean | Setup or render errors | Dropped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| stdlib | 18/82 | 21.5% | 64/64 | 18/18 | 0 | 0 |
| hushfang | 77/82 | 86.5% | 5/64 | 18/18 | 0 | 0 |
| hushfang-tokens | 77/82 | 86.5% | 5/64 | 18/18 | 0 | 0 |
| logmask | 44/82 | 48.7% | 26/64 | 15/18 | 8 | 0 |
| loggingredactor | 38/82 | 44.6% | 42/64 | 17/18 | 0 | 0 |
| airflow | 32/82 | 37.2% | 48/64 | 17/18 | 0 | 0 |
| actions-runner | 40/82 | 48.5% | 39/64 | 16/18 | 0 | 0 |

Errors and drops fail exact output and produce no observed leak. Read these columns together. The category-balanced column averages the exact rate of each category, so a large category cannot dominate the score.

The Hushfang maintainer writes this corpus. The `supported` scope is Hushfang's own contract, so read competitor results as behavior on that contract, not as an independent ranking. Domain suites such as the wallet fixtures run separately with `--corpus`.

Shared text-registration cohort. All adapters received the same 82 cases. 5 cases requiring binary registration were excluded for every adapter. Airflow uses its stdlib filter. Actions Runner receives the rendered text via Python.NET. Runner timings include interop.

## Boundaries

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Truncated token in a message | token-policy | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Basic header with an unknown username | supported | leaked | exact | exact | changed | leaked | leaked | changed |
| Password field inside a nested payload | supported | leaked | exact | exact | leaked | exact | leaked | leaked |
| Public word containing a registered value | token-policy | exact | exact | exact | changed | changed | exact | changed |

## Casefold

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SDK lowercases a mixed-case credential | exploratory | leaked | leaked | leaked | exact | leaked | leaked | leaked |
| Public catalog slug shares the lowercased spelling | supported | exact | exact | exact | changed | exact | exact | exact |

## Controls

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Wrapped secret formatted directly | supported | exact | exact | exact | exact | exact | exact | exact |
| Public retry metadata | supported | exact | exact | exact | exact | exact | exact | exact |
| Public token with transposed digits | supported | exact | exact | exact | exact | exact | exact | exact |
| Empty registration with a public event | supported | exact | exact | exact | exact | exact | exact | exact |
| Public identifier in a mapping argument | supported | exact | exact | exact | exact | exact | exact | exact |
| Public diagnostic in a chained exception | supported | exact | exact | exact | exact | exact | exact | exact |
| Public UUID and commit hash beside a registry | supported | exact | exact | exact | exact | exact | exact | exact |
| Public Base64 payload beside a registry | supported | exact | exact | exact | exact | exact | exact | exact |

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

## Http

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Username and escaped password in the authority | supported | leaked | exact | exact | exact | leaked | leaked | exact |
| Repeated percent-encoded access token | supported | leaked | exact | exact | exact | leaked | leaked | exact |
| Credential in a path segment | supported | leaked | exact | exact | exact | exact | exact | exact |
| Basic header derived from URL userinfo | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Bearer token and request correlation | supported | leaked | exact | exact | exact | exact | exact | exact |
| Public URL on the same host | supported | exact | exact | exact | exact | exact | exact | exact |
| Public authentication challenge and correlation ID | supported | exact | exact | exact | exact | exact | exact | exact |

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

## Markup

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| XML-escaped credential in a response | supported | leaked | exact | exact | leaked | leaked | leaked | exact |
| Double-quoted XML attribute with both quote characters | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| HTML-escaped credential in a quoted attribute | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Public XML entity sequence beside a request route | supported | exact | exact | exact | exact | exact | exact | exact |

## Password field

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Dictionary argument, password unregistered | supported | leaked | exact | exact | leaked | exact | leaked | leaked |
| Dictionary argument, password registered | supported | leaked | exact | exact | exact | exact | exact | exact |
| JSON string argument, password unregistered | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| JSON string argument, password registered | supported | leaked | exact | exact | exact | exact | exact | exact |

## Structured

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Unregistered API key in a dictionary argument | supported | leaked | exact | exact | leaked | exact | leaked | leaked |
| Authorization header in a header mapping | supported | leaked | exact | exact | leaked | exact | leaked | leaked |
| Authorization header in a list of pairs | exploratory | leaked | leaked | leaked | leaked | leaked | leaked | leaked |
| Unregistered API key in serialized JSON | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Lowercase authorization key | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Password inside a list of nested records | supported | leaked | exact | exact | leaked | exact | leaked | leaked |
| Registered value under an ordinary key | supported | leaked | exact | exact | exact | exact | exact | exact |
| Public fields whose names resemble secrets | supported | exact | exact | exact | exact | exact | changed | exact |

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
| Truncated token suffix | token-policy | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Short literal inside an identifier | supported | leaked | exact | exact | exact | exact | leaked | exact |
| Password in a database DSN | supported | leaked | exact | exact | exact | leaked | leaked | leaked |
| Short URL signature | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Unescaped delimiter in URL userinfo | supported | leaked | exact | exact | leaked | leaked | leaked | leaked |
| Middle of a random token | token-policy | leaked | exact | exact | leaked | leaked | leaked | leaked |

## Unregistered

| Case | Scope | stdlib | hushfang | hushfang-tokens | logmask | loggingredactor | airflow | actions-runner |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Credential an SDK read from the environment | exploratory | leaked | leaked | leaked | leaked | leaked | leaked | leaked |
| Bearer header in a plain-text request dump | exploratory | leaked | leaked | leaked | leaked | leaked | leaked | leaked |
| Database URL from a connection pool | exploratory | leaked | leaked | leaked | leaked | leaked | leaked | leaked |

## Median microseconds per formatted record

Median of 5 batches of 250 calls after warm-up. Lower is faster.

| Adapter | 1 secret | 32 secrets | 128 secrets |
| --- | ---: | ---: | ---: |
| stdlib | 5.26 | 5.08 | 5.07 |
| hushfang | 35.7 | 28.67 | 31.96 |
| hushfang-tokens | 22.72 | 28.28 | 27.95 |
| logmask | 9.77 | 39.38 | 189.18 |
| loggingredactor | 12.17 | 20.57 | 18.0 |
| airflow | 8.65 | 10.79 | 12.07 |
| actions-runner | 18.99 | 45.28 | 143.2 |

The [registry latency study](https://github.com/hushfang-dev/hushfang/blob/1a1fda46ad239c53e15324972bfdd4874e46f925/benchmark/LATENCY.md) measures incremental formatter cost up to one million registered secrets.
