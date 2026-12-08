# Hushbench

Hushbench compares what Python logging adapters actually emit for the same synthetic event. Use it to inspect a redaction failure, test an adapter change or contribute a regression case. The runner, corpus and report generator live in this workspace package.

[Detailed results by scenario](RESULTS.md) · [Public vector datasets](SOURCES.md) · [Download reports for five Python versions](https://github.com/hushfang-dev/hushfang/actions/workflows/evaluation.yml) · [Designing logs for incidents](../docs/concepts/logging-design.md)

![Hushbench runtime comparison on desktop](report-preview.png)

[View the mobile layout](report-preview-mobile.png)

## Who wrote this corpus

The Hushfang maintainer writes and curates these fixtures, and the `supported` scope is Hushfang's own contract. Treat a comparison as evidence of how each adapter behaves on that contract, not as an independent ranking. To keep one domain from setting the headline:

- Domain suites run separately. The 82 wallet fixtures, which only a typed key or recovery phrase can match (four of them check the seed, master key and xpub a registered phrase implies), live in [supplemental-wallet](supplemental-wallet) and run with `task bench:wallet`. The 20 library fixtures in [supplemental-libraries](supplemental-libraries) run with `task bench:libraries`. Their messages were captured from the real clients in `tests/compat`, and the expected output was reviewed case by case after the fixes those tests motivated, so Hushfang matches all of them by construction. Read that suite as a regression record for those fixes, not as a comparison.
- Reports show a category-balanced exact rate next to the raw count. Each category contributes equally, whatever its size.
- The default corpus keeps exploratory cases that Hushfang fails by design, such as credentials an SDK read from its own configuration, and public controls that penalize over-masking. A test fails if one category exceeds 30% of the corpus or exploratory cases drop below five.
- Hushfang and loggingredactor receive the same field names: `password`, `api_key` and `Authorization`. Hushfang ignores case and loggingredactor compares exactly. The Airflow filter keeps its default sensitive-field list, and logmask has no field rule.

## Run a comparison

From the repository root with Task and uv installed, run:

```sh
task bench
task bench:password
task bench:wallet
task bench:libraries
task bench REPORT_DIR=hushbench-report/encodings -- --category encodings --adapter hushfang
task bench:matrix
```

The full report opens from `hushbench-report/results.html`. The password comparison has its own `password-field/results.html` under that directory. The five-version run creates isolated uv environments and writes `hushbench-report/matrix/index.html`. Run `task` for all commands, including `check`, `test` and `build`.

With uv alone:

```sh
uv sync --locked --all-packages
uv run --no-sync hushbench --output hushbench-report
```

Open `hushbench-report/results.html` locally. Search by case name or ID, select a category and expand a case to compare the original log, expected output and actual text from each adapter. The HTML works offline. The same directory contains a Markdown summary and machine-readable JSON with per-case results, package versions and timings.

```sh
uv run --no-sync hushbench --list
uv run --no-sync hushbench --category encodings --adapter hushfang --adapter stdlib
uv run --no-sync hushbench --corpus path/to/fixtures --output hushbench-report
```

CI runs on CPython 3.11 through 3.15. Download the **hushbench-python-matrix** artifact and open `index.html` to browse all five runs. Each interpreter also has its own artifact. The Python 3.11 report marks logmask 0.1.5 unavailable because that package requires Python 3.12 or later.

## Runtime maskers

`task bench:runtimes` runs the same text-registration cases through Hushfang, logmask, loggingredactor, Python's standard formatter, the Airflow Task SDK logging filter and the GitHub Actions runner's native masking assembly. The runner receives formatted text. Airflow receives the log record. Binary registrations are excluded from every column in this comparison. The regular `task bench` includes them. [Runtime results and configurations](RUNTIMES.md) · [Comparison with other tools](../docs/concepts/comparison.md)

## HTTP request failures

`task demo:httpx` exercises a real HTTPX status exception and verifies two logging destinations. To compare seven configurations on the URL and header fixtures alone, run:

```sh
task bench:runtimes -- --corpus benchmark/hushbench/corpus/http.json --output hushbench-report/runtimes/http
```

The [HTTP fixtures](hushbench/corpus/http.json) contain five credential-bearing diagnostics and two public controls. They are part of the shared corpus.

## Secret kinds

The [kinds supplement](supplemental-kinds/kinds.json) declares each secret with its kind: a connection string, a bearer token or an identifier and secret pair. Seven cases contain a credential in a spelling that only the kind predicts, such as the password alone from a libpq string, the same password in upper case or `user:password` in Base64. Three public controls keep the host, database, user, account identifier and storage endpoint readable. Adapters without typed registration receive the whole declared value as one string. Run `task bench:kinds`. These fixtures are scored separately from the shared events. [Choosing a kind](../docs/how-to/settings.md#choose-a-kind)

## Registry latency

`task bench:latency` measures the incremental time spent inside the formatter with 1, 10, 100, 1,000, 10,000, 100,000 and 1,000,000 distinct values. This separate sweep runs one worker per registry size. It measures a clean line and a match, checks the output first, and reports registration time and peak worker RSS separately. For a quick local check, run `task bench:latency -- --sizes 1 1000`. The report opens at `hushbench-report/latency/results.html`. [Reference run and methodology](LATENCY.md) · [Machine-readable measurements](hushbench/latency-reference.json)

## Reading the results

| Metric | What it measures |
| --- | --- |
| Exact output | The entire formatted record matches its expected text, including public context. |
| Category-balanced exact | The mean of each category's exact rate. A large category cannot dominate this number. |
| Visible canary | At least one forbidden synthetic value or identifying fragment remains in the output. The denominator is the number of sensitive cases. |
| Public controls intact | An already-safe event or a public lookalike survives byte for byte. |
| Errors and drops | Setup and render errors, empty output and the formatter's omission diagnostic count as failed cases. No observed leak on a dropped event says little about the adapter. |
| Formatting time | Median microseconds for constructing and formatting one record over warmed batches at 1, 32 and 128 registered credentials. Registration, I/O and transport are excluded. |

The standard formatter is the baseline. Hushfang receives typed secrets and the shared named-field rule. The default (`auto`, since 0.2.1) uses bounded token fragments. The second configuration, hushfang-tokens, uses the explicit delimited policy. Competing adapters receive the original values in their supported input types. Logmask runs its public masker on formatted text. Loggingredactor receives escaped literal patterns and the same field rule before formatting. Each adapter gets a fresh record and the same declared values. These configurations and the small, project-maintained corpus affect the comparison. [Adapter implementations](hushbench/adapters.py)

## When a dictionary becomes text

Run the four [password field cases](RESULTS.md#password-field) with the same retry payload. The named-field rule masks the dictionary in either configuration. In this checkout, the same field rule masks the JSON member after serialization, even with an empty registry. The request ID, attempt number and original JSON layout survive. The registered cases exercise both sources of information.

```sh
task bench:password
```

## Grow the corpus

The [versioned JSON fixtures](hushbench/corpus) cover log rendering, credential composition, encodings, public controls and known boundaries. Each case has a stable ID, an event, its expected complete output and forbidden text that must disappear. For example, save this as a JSON file and pass it to `--corpus`:

```json
{
  "schema_version": 1,
  "category": "logging",
  "cases": [{
    "id": "logging-retry-token",
    "name": "Token in a retry message",
    "purpose": "Preserve the retry count while masking an interpolated credential.",
    "scope": "supported",
    "secrets": ["canary-retry-84"],
    "msg": "retry=2 auth=%s",
    "args": ["canary-retry-84"],
    "expected": "retry=2 auth=***",
    "forbidden": ["canary-retry-84"]
  }]
}
```

Use the permanent ID format `<category>-<behavior>`, lowercase with hyphens. The title uses sentence case and describes what the event contains. Write a one-sentence `purpose` explaining what would break if this fixture failed. JSON results use the ID as the key so a clearer title will not break historical comparisons.

Add one distinct mechanism per case. When broad matching could destroy useful data, include a public control with the same event shape. The mapping-argument and chained-exception pairs show both sides. A regression from a real incident should be recreated with fresh synthetic values and only the minimum fields needed to reproduce the behavior.

Use synthetic values throughout. Reports intentionally retain the unmasked input and each adapter's actual output. A public control has an empty `forbidden` list. The loader checks that each forbidden value occurs in the original event and is absent from the expected output. It also rejects duplicate names and IDs. Use `{"hex":"deadc0de"}` for binary secrets. The `private_key` and `mnemonic` objects declare a value’s role before it reaches the adapter. `scalar` is a synonym of `private_key` whose field name secret scanners do not flag. Fixtures can include format arguments, a named extra field, exception text, an explicit exception cause and stack information.

Use `supported` for the shared contract, `token-policy` for both fragment-aware policies, `default-policy` for the default `auto` policy and `exploratory` for a target outside a contract. Every case counts toward each adapter’s totals. CI requires exact output for each Hushfang profile on its declared contract. An exploratory failure stays visible for comparison. Run `task bench:precision` for a separate corpus of public lookalikes, passphrases, URL credentials and XML-RPC header octets. To add an adapter, implement the builder in [adapters.py](hushbench/adapters.py), pin its dependency in [pyproject.toml](pyproject.toml) and refresh the workspace lock.

[Library and example](../README.md) · [Corpus loader and schema](hushbench/scenarios.py)
