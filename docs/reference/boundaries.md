# Validation and disclosure

```python
from hushfang import (
    RedactedError,
    RedactedValidationError,
    SecretModel,
    reveal_structure,
    revealing,
    sanitize_exception,
    validate_model,
)
```

## SecretModel

A Pydantic `BaseModel` with `validate_default=True` and `hide_input_in_errors=True`. Its JSON schema omits `default` and `examples` from every field that is or contains a secret type.

## validate_model

<!-- fragment -->
```python
validate_model(model, data, registry) -> model instance
```

Validate `data` with `model.model_validate` and register the result with `registry.register_model`. Nothing is registered if validation fails. On failure it raises `RedactedValidationError` without the original Pydantic error chain.

## RedactedValidationError

A `ValueError` whose message lists `field (error_code)` pairs. `problems` holds the same pairs as a tuple of tuples. Field names come from the model; a location that is not a model field becomes `model`. Input values are never included.

## revealing

<!-- fragment -->
```python
with revealing(*values, registry=None) as raw_values:
    ...
```

Yield a tuple with the raw value of each argument. Plain `str` and `bytes` arguments are wrapped as `SecretText` and `SecretBinary`. All values are registered with `registry`, or with a private registry when it is `None`. An exception raised inside the block is passed through `sanitize_exception` before it leaves; a replacement exception is raised without the original as its context.

## sanitize_exception

<!-- fragment -->
```python
sanitize_exception(error, registry) -> BaseException
```

Mask registered values in the exception's `args`, attributes, notes, `__cause__`, `__context__` and exception group members, in place, and return the exception to forward. It returns a replacement instead when the exception cannot be cleaned safely:

| Situation | Returned |
| --- | --- |
| A Pydantic `ValidationError` anywhere in the chain | A replacement |
| A built-in exception field that would have to change | A replacement |
| A cleaned exception that still displays a registered value | A replacement |
| Any error while cleaning | A replacement |

The replacement is `RedactedError("Exception detail omitted")` for an `Exception`, a group of replacements for an exception group, and a bare instance of the same class for `CancelledError`, `GeneratorExit` and `KeyboardInterrupt`. `SystemExit` keeps an integer exit code. Values that are not text, bytes, numbers or exceptions become `"[opaque value]"`.

## RedactedError

The `Exception` subclass used as the replacement above.

## reveal_structure

<!-- fragment -->
```python
reveal_structure(value) -> copy
```

Return a plain copy of `value` with every secret wrapper replaced by its raw value. Dictionaries, lists, tuples, named tuples, sets and deques are copied; aliases and cycles are preserved. Use it at a deliberate serialization boundary.

[Guide: clean exceptions before they leave](../how-to/error-reporters.md) · [Guide: validate and register settings](../how-to/settings.md)
