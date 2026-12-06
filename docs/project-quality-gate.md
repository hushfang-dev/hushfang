# A quality gate for secret handling

A pull request can introduce a disclosure in two places. Application code can unwrap a credential too early, or a logging change can let it reach a handler. Check both before merging.

## Check where a secret is unwrapped

Install the [ast-grep reveal policy](../integrations/ast-grep/README.md) in your repository. List the individual modules that build authenticated requests or sign messages. Keep workers, routes and tests in the scan. Have a reviewer who owns the integration look at changes to that list.

## Check what your handler writes

Exercise a real handler with a synthetic credential and a public request ID. Compare the whole line so that a leaked token, a dropped record and an over-masked request ID all fail the test. Save this example as `tests/test_log_output.py` in a project with Hushfang installed.

```python
import io
import logging
import unittest

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry


class LogOutputTest(unittest.TestCase):
    def test_retry_keeps_request_id_and_masks_token(self):
        token = "sample-retry-token"
        registry = SecretRegistry()
        registry.register(SecretStr(token))
        output = io.StringIO()
        handler = logging.StreamHandler(output)
        handler.setFormatter(RedactingFormatter(registry))
        logger = logging.Logger("sample.client")
        logger.addHandler(handler)

        logger.warning("request=r-17 retry token=%s", token)

        self.assertEqual(output.getvalue(), "request=r-17 retry token=***\n")


if __name__ == "__main__":
    unittest.main()
```

For your service, run the same assertion through the logging configuration used at startup. If console and file output use different handlers, capture each. The [HTTPX failure example](../examples/httpx_failure.py) exercises both destinations with a mock transport.

## Run the gate on each pull request

For an application managed with uv, save this workflow as `.github/workflows/secret-handling.yml`. Commit the rule, `sgconfig.yml`, the test and your project's lockfile. The example uses Python 3.12 and a GitHub-hosted runner with Node.js.

```yaml
name: Secret handling
on: [pull_request]
permissions:
  contents: read

jobs:
  secret-handling:
    name: Secret handling checks
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951
        with:
          version: '0.13.13'
      - run: npx --yes --package @ast-grep/cli@0.51.3 ast-grep scan --config sgconfig.yml .
      - run: uv sync --locked --python 3.12
      - run: uv run --no-sync python tests/test_log_output.py
```

After the job runs once, select **Secret handling checks** as a required status check in the ruleset for your default branch. To exercise the gate, try a getter in a worker and remove the formatter in separate local runs. The first change should fail the scan and the second should fail the output assertion.
