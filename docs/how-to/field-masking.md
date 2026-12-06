# Mask fields by name

Sometimes you know the field, not the value: a request payload with a `password` key, an `Authorization` header in a dictionary, a JSON body from a library. `mask_extra` masks those fields by name, even for values that were never registered. It works with or without a registry.

## Without a registry

A formatter with no registry keeps only the field names and the replacement text. It never stores the values it sees.

```python
import json
import logging
import sys

from hushfang import RedactingFormatter

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(
    RedactingFormatter(mask_extra={"password", "authorization"}, mask="[redacted]")
)
log = logging.getLogger("signup")
log.addHandler(handler)

event = {"request_id": "r-17", "user": "ann", "password": "sample-pass"}
log.warning("retry %s", event)
log.warning("retry %s", json.dumps(event))
log.warning("headers %s", {"Authorization": "Bearer abc", "Accept": "application/json"})
log.warning("retry", extra={"request_id": "r-17", "password": "sample-pass"})
```

```output
retry {'request_id': 'r-17', 'user': 'ann', 'password': '[redacted]'}
retry {"request_id": "r-17", "user": "ann", "password": "[redacted]"}
headers {'Authorization': '[redacted]', 'Accept': 'application/json'}
retry
```

The last line shows that `extra` fields only appear in the output if your format names them, or if a JSON formatter writes them. When they do appear, a named field is replaced.

## What a field rule covers

- Custom `LogRecord` fields passed with `extra`.
- Keys of dictionaries, at any depth, in the message and its arguments.
- Members of complete JSON objects in the rendered line. The spelling, order and spacing of other members are kept.
- Field names match regardless of case, so `Authorization` also covers the lowercase `authorization` that HTTP/2 clients log.
- A name that only contains a configured name, such as `password_hint`, stays public.
- Malformed JSON has no field-level guarantee.

`mask_extra` cannot name standard record attributes such as `msg` or `name`; the formatter raises `ValueError`.

## When the field name is gone

A field rule needs the field name. An SDK that logs `rejected sample-pass` has already discarded it, and the field rule writes that line as it is. For that case, [register the value](settings.md): the registry recognizes it in any text.

```python
import logging
import sys

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry

registry = SecretRegistry()
registry.register(SecretStr("sample-pass"))

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, mask_extra={"password"}))
log = logging.getLogger("signup")
log.addHandler(handler)

log.warning("retry %s", {"password": "unregistered-value"})  # field rule
log.warning("rejected %s", "sample-pass")  # registered value
```

```output
retry {'password': '***'}
rejected ***
```

## structlog

Use `MaskFields` before the renderer for the same rule in structlog. [structlog guide](structlog.md)

[Compare dictionary and JSON output in Hushbench](../../benchmark/RUNTIMES.md#password-field)
