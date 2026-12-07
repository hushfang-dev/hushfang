# Mask at the source

**Mask a secret where your code knows it best: where it is read, received or generated.**

At that point the application knows that the value is private, what kind of credential it is, which client will use it and how that client may spell it. Every step downstream loses some of that knowledge. A client sees a string. A log handler sees a line of text. A log pipeline sees a field it has to guess about. A pattern-based scrubber at the collector has to decide whether `a3f9…` is a commit hash or a private key, and it gets that wrong in both directions.

Hushfang lets the code that knows the secret teach the code that writes the log. You register a credential when you load or create it, the client gets the plain value it needs, and a formatter that shares the registry masks the value wherever it appears in the finished text. The request ID, the retry count and the failure reason survive.

![Settings register the secret with SecretRegistry before the SDK receives a plain string. RedactingFormatter uses that same registry to mask the SDK's retry diagnostic before the handler writes it.](../registry-flow.svg)

## One retry through the process

| Moment | What the application has | What happens |
| --- | --- | --- |
| Load | A settings model with a typed secret | The owner calls `register_model` or `validate_model`. Hushfang prepares the spellings it should match, in process memory. |
| Call | The SDK needs an ordinary string or bytes | The caller unwraps the value. A `revealing` block can also clean an exception leaving the call. |
| Retry | The SDK logs a message containing an encoded value | A `RedactingFormatter` on the handler masks it after the message and traceback are formatted. |
| Investigate | `request=r-17 attempt=2 rejected ***` | The operator can correlate the failure without seeing the credential. |

## Why the type matters

Knowing that a value is secret is half the information. Knowing its kind tells Hushfang how it can be rewritten and which parts are not secret:

- a **DSN** can show up with its password percent-encoded, libpq-escaped or split by a parser, while its host and database name are what an operator needs to read;
- a **private key** can show up as an integer, as hex, inside a PEM or DER envelope, while the public key next to it is not secret;
- a **recovery phrase** can show up with a typo, different spacing or capitals, while a single word from it is an ordinary English word;
- a **credential pair** can show up as an HTTP Basic header, while the user name is useful context.

A filter downstream cannot know any of this. [Secret kinds](secret-kinds.md) lists what each kind covers.

## Other layers still matter

Hushfang works inside the Python process, on text that reaches a configured formatter, processor or sink, and on exceptions you clean with `revealing` or `sanitize_exception`. Collectors, storage and access controls are separate layers with their own controls; treat them as safety nets behind the source, not as the place where secrets are recognized. [Limits](limits.md) · [Designing logs for incidents](logging-design.md)

## The cost of a registry

A registry holds secret values and their reversible encodings in memory for as long as it lives. Its owner decides which requests share it, how rotation overlaps with queued records and when to discard it. Matching every record costs a few microseconds. [Registry latency](../../benchmark/LATENCY.md)
