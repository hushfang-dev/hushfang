# Redaction evaluation

Python 3.14.10 on macOS-27.2.1-arm64-arm-64bit-Mach-O.
pydantic-secret-logging 0.1.0, pydantic 2.14.4, logmask 0.1.5, loggingredactor 0.0.7.

| Adapter | Exact / all | Canary visible / sensitive | Clean intact / clean | Setup or render errors | Dropped |
| --- | ---: | ---: | ---: | ---: | ---: |
| stdlib | 5/26 | 21/21 | 5/5 | 0 | 0 |
| secret-registry | 22/26 | 3/21 | 4/5 | 0 | 0 |
| logmask | 17/26 | 4/21 | 4/5 | 3 | 0 |
| loggingredactor | 12/26 | 13/21 | 4/5 | 0 | 0 |

Errors and drops fail exact output and produce no observed leak. Read these columns together.

| Case | Scope | stdlib | secret-registry | logmask | loggingredactor |
| --- | --- | --- | --- | --- | --- |
| literal | supported | leaked | exact | exact | exact |
| percent arguments | supported | leaked | exact | exact | exact |
| multiple occurrences | supported | leaked | exact | exact | exact |
| handler extra | supported | leaked | exact | exact | exact |
| exception text | supported | leaked | exact | exact | leaked |
| stack text | supported | leaked | exact | exact | leaked |
| unicode literal | supported | leaked | exact | setup error | exact |
| URL quoting | supported | leaked | exact | setup error | leaked |
| form quoting | supported | leaked | exact | exact | leaked |
| JSON escaping | supported | leaked | exact | setup error | leaked |
| binary base64 | supported | leaked | exact | exact | leaked |
| binary URL-safe base64 | supported | leaked | exact | exact | leaked |
| binary hex | supported | leaked | exact | exact | leaked |
| overlapping secrets | supported | leaked | exact | exact | leaked |
| short PIN | supported | leaked | exact | exact | exact |
| wrapped field | supported | exact | exact | exact | exact |
| public message | supported | exact | exact | exact | exact |
| public lookalike | supported | exact | exact | exact | exact |
| empty secret | supported | exact | exact | exact | exact |
| URL password component | supported | leaked | exact | exact | leaked |
| key-only private field | supported | leaked | exact | leaked | exact |
| Basic header from URL | supported | leaked | exact | leaked | leaked |
| truncated credential | exploratory | leaked | leaked | leaked | leaked |
| Basic header with password only | exploratory | leaked | leaked | changed | leaked |
| private key in nested extra | exploratory | leaked | leaked | leaked | exact |
| public substring collision | exploratory | exact | changed | changed | changed |

## Median microseconds per formatted record

Median of 5 batches of 250 calls after warm-up. Lower is faster.

| Adapter | 1 secret | 32 secrets | 128 secrets |
| --- | ---: | ---: | ---: |
| stdlib | 1.84 | 1.83 | 1.87 |
| secret-registry | 3.99 | 11.74 | 41.37 |
| logmask | 3.35 | 26.23 | 119.94 |
| loggingredactor | 6.61 | 7.67 | 12.17 |
