# Comparison with other tools

Runtime value registries are not new. Apache Airflow, the GitHub Actions runner and logmask also mask values that the running program registers. Hushfang applies the idea to Python applications with typed Pydantic registration, explicit reveal boundaries and kind-specific matching.

| Project | How the value becomes known | Where matching happens |
| --- | --- | --- |
| Apache Airflow | Accessing a Connection password or sensitive Variable activates masking. Tasks can call `mask_secret` for other values. | Task output can be scrubbed even after the original field name is gone. Airflow documents the scope boundary for values passed to another task. [Airflow masking](https://airflow.apache.org/docs/apache-airflow/stable/security/secrets/mask-sensitive-values.html) |
| GitHub Actions runner | A workflow can register a runtime value with `add-mask`. | The runner masks subsequent output and prepares encodings including Base64, JSON and URI forms. Both registration and representation-aware masking have precedents. [Workflow command](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#masking-a-value-in-a-log) · [Runner encoders](https://github.com/actions/runner/blob/main/src/Runner.Common/HostContext.cs) |
| logmask | A Python process can start with an empty masker and call `add` when it obtains a token. | The masker recognizes known values in rendered text. This is a direct standalone Python analogue. [Package and examples](https://pypi.org/project/logmask/) |
| Hushfang | A Python application supplies individual wrapped credentials or a validated Pydantic model to an application-owned registry. | The declared type contributes matching rules. The same registry can serve a text formatter and an explicit disclosure boundary. Hushbench checks the entire emitted line and the public information that survives. [Secret kinds](secret-kinds.md) · [Measured outcomes](../../benchmark/RESULTS.md) |

In a local comparison, both logmask 0.1.5 and Hushfang 0.1.0 received `request=r17 rejected demo%2F47%2Bmint`. Each initially returned the original text. After registering the synthetic value `demo/47+mint`, each returned `request=r17 rejected ***`. This exercises one encoding and one output path. Hushbench also runs the Airflow Task SDK filter and the official GitHub Actions runner assembly on the same text-registration cohort. Their documented scope and their measured outputs are recorded separately. [Runtime comparison](../../benchmark/RUNTIMES.md)

## What Hushbench measures

The Hushfang maintainer writes Hushbench, so read it as evidence of behavior on Hushfang's own contract rather than as an independent ranking. Earlier versions of the default corpus were 56% wallet cases that only a typed key or recovery phrase can match. Those 78 cases now form a separate opt-in suite (`task bench:wallet`), with four more for values a registered phrase implies. The default corpus covers 12 categories, including structured payloads, values an SDK read without registering them, and cases where competitors do better.

On the 82 shared text-registration cases, both Hushfang policies produced 77 exact lines (86.5% averaged per category). Logmask produced 44 (48.7%), the GitHub Actions runner 40 (48.5%), loggingredactor 38 (44.6%) and the Airflow filter 32 (37.2%). Hushfang failed all five exploratory cases: three credentials an SDK read from the environment, a header kept as a list of pairs, and a credential the client lowercased. Logmask was the only configuration to mask the lowercased credential, and it also changed the paired public catalog slug. In this run the Airflow filter and loggingredactor formatted a record faster than Hushfang with 1, 32 and 128 registered values, and logmask was faster with one. [Runtime comparison and methodology](https://github.com/hushfang-dev/hushfang/blob/main/benchmark/RUNTIMES.md) · [Current comparison](https://hushfang.dev/hushbench/)

## Pattern-based scrubbers

Libraries such as loggingredactor and pattern rules in log collectors recognize secrets by shape or by field name. They need no registration and catch values your code never saw, which makes them a useful safety net. They cannot tell a private key from a public hash of the same length, and they miss a credential that lost its field name. Hushbench reports both kinds of error: exposed secrets and damaged public values.

[Hushbench results](../../benchmark/RUNTIMES.md) · [Mask at the source](mask-at-the-source.md)
