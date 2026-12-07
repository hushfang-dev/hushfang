# Limits

Hushfang masks registered values, and the spellings its kinds know, in text that reaches one of its formatters, processors or sinks, and in exceptions you clean with `revealing` or `sanitize_exception`. Everything else is outside its reach. This page lists what that means in practice, so you can close the gaps with other controls.

## Values it does not know

- **Unregistered credentials.** A wrong password a user typed, a token an SDK read from the environment by itself, a value from a request body. Register what you can at the source; use [field rules](../how-to/field-masking.md) for named fields with unknown values.
- **Derived secrets outside the supported set.** A registered phrase or seed covers the keys a wallet derives on common paths and on the paths you pass, a 32-byte key its X25519 conversion, and a signing secret or RSA key the JWTs it signed. Other derived values are new: a key on another path, an HMAC of a message, a session token from a login. [Register each one](../how-to/settings.md#register-derived-secrets) when your code creates it.
- **Slices and transformations.** `token[:8]`, a reversed or re-encoded value that is not among the kind's spellings, a key's float in `%e` notation. Pass extra spellings with `aliases=` if your code produces them on purpose.
- **Values seen before registration.** A record emitted before `register` runs is written as it was. Register at startup, before the first client call.
- **Short pieces.** When an unescaped `/ ? # @ :` splits a password inside a URL, pieces of three characters or fewer can stay visible, and pieces of four or five characters are masked only as whole words. A truncated Base64 key is masked when at least 15 of its characters remain.

## Output that bypasses logging

Hushfang sees only text that reaches a configured formatter, processor, sink or redacting stream.

- **Handlers without the formatter**, including a library's own handler. SQLAlchemy's `echo=True` adds one on stdout; [`redact_std_streams`](../how-to/stdlib-logging.md#catch-output-that-bypasses-your-handlers) covers it when called first, or set the level of the `sqlalchemy.engine` logger instead.
- **`print()`, `http.client` debug output and warnings** reach the standard streams directly. Wrap them with `redact_std_streams` at startup, or call `logging.captureWarnings(True)` for warnings.
- **Bytes and file descriptors.** Writes to `sys.stdout.buffer`, and C libraries such as librdkafka that write to the stderr descriptor, bypass a Python stream. Pass confluent-kafka a Python logger in the `logger` setting.
- **loguru's default sink.** Call `logger.remove()` before adding a `RedactingSink`.
- **Error reporters, tracers and metrics exporters** build their own events from exceptions, spans and attributes. Add the [hook for your destination](../how-to/destinations.md), or [clean the event](../how-to/error-reporters.md#error-reporters) in the reporter's own hook.
- **Validation failures before registration.** A Pydantic `ValidationError` can contain the input. Use [`validate_model`](../how-to/settings.md#validate-and-register-in-one-step), which raises an error without input.

## Downstream layers

A text handler can only clean what it writes. Copies that already exist, such as a file written before the fix, a log shipper's buffer or an index, are not changed. Collectors, storage, retention and access controls are separate layers. Hushfang is the first layer, at the source; keep the others as safety nets.

## The registry itself

The registry holds secret values and reversible encodings in memory. A heap dump, a debugger or code that can reach the registry object can read them. Keep its lifetime and reach as small as the secrets themselves.

## Colors and terminal codes

A color escape code inserted in the middle of a value splits it, and the split value no longer matches. Turn colors off in renderers that feed a redacting processor or sink, as structlog's `ConsoleRenderer(colors=False)` does in the [structlog guide](../how-to/structlog.md#console-output-for-development).

[Library-specific gaps](../reference/library-compatibility.md#known-gaps)
