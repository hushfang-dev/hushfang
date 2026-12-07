# Limits

Hushfang masks registered values, and the spellings its kinds know, in text that reaches one of its formatters, processors or sinks, and in exceptions you clean with `revealing` or `sanitize_exception`. Everything else is outside its reach. This page lists what that means in practice, so you can close the gaps with other controls.

## Values it does not know

- **Unregistered credentials.** A wrong password a user typed, a token an SDK read from the environment by itself, a value from a request body. Register what you can at the source; use [field rules](../how-to/field-masking.md) for named fields with unknown values.
- **Derived secrets.** A registered `SecretMnemonic` also covers its BIP-39 seed without a passphrase and the master keys a wallet derives from it. Other derived values are new: a seed with a passphrase, child keys, a JWT signed with your secret, an X25519 key converted from Ed25519 and an HMAC of a secret. [Register each one](../how-to/settings.md#register-derived-secrets) when your code creates it.
- **Slices and transformations.** `token[:8]`, a reversed or re-encoded value that is not among the kind's spellings, digits grouped with `,` or `_`, `float(n)`. Pass extra spellings with `aliases=` if your code produces them on purpose.
- **Values seen before registration.** A record emitted before `register` runs is written as it was. Register at startup, before the first client call.
- **Short pieces.** When an unescaped `/ ? # @ :` splits a password inside a URL, pieces shorter than six characters can stay visible. A truncated Base64 key is masked only when its last run between `+` and `/` has at least 12 characters with letters and digits. Inside a PEM or DER envelope, the Base64 characters that also encode header bytes can keep up to one key byte at each edge.

## Output that bypasses logging

Hushfang sees only text that reaches a configured formatter, processor or sink.

- **Handlers without the formatter**, including a library's own handler. SQLAlchemy's `echo=True` adds one; set the level of the `sqlalchemy.engine` logger instead, or pass `hide_parameters=True`.
- **loguru's default sink.** Call `logger.remove()` before adding a `RedactingSink`.
- **librdkafka** (confluent-kafka) writes to stderr unless you pass a Python logger in the `logger` setting.
- **`print()` and `http.client` debug output** (`HTTPConnection.debuglevel = 1`), which prints headers directly.
- **Warnings** go to stderr unless `logging.captureWarnings(True)` routes them into logging.
- **Error reporters, tracers and metrics exporters** build their own events from exceptions, spans and attributes. Add the [hook for your destination](../how-to/destinations.md), or [clean the event](../how-to/error-reporters.md#error-reporters) in the reporter's own hook.
- **Validation failures before registration.** A Pydantic `ValidationError` can contain the input. Use [`validate_model`](../how-to/settings.md#validate-and-register-in-one-step), which raises an error without input.

## Downstream layers

A text handler can only clean what it writes. Copies that already exist, such as a file written before the fix, a log shipper's buffer or an index, are not changed. Collectors, storage, retention and access controls are separate layers. Hushfang is the first layer, at the source; keep the others as safety nets.

## The registry itself

The registry holds secret values and reversible encodings in memory. A heap dump, a debugger or code that can reach the registry object can read them. Keep its lifetime and reach as small as the secrets themselves.

## Colors and terminal codes

A color escape code inserted in the middle of a value splits it, and the split value no longer matches. Turn colors off in renderers that feed a redacting processor or sink, as structlog's `ConsoleRenderer(colors=False)` does in the [structlog guide](../how-to/structlog.md#console-output-for-development).

[Library-specific gaps](../reference/library-compatibility.md#known-gaps)
