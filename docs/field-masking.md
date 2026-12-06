# Logging without a runtime registry

If you own the event, log the fields the on-call engineer needs. For an HTTP retry that can be the request ID, attempt and status. A credential that stays out of the event needs no redaction. A Pydantic `SecretStr` also hides its value in ordinary string formatting while the wrapper is intact.

If a library supplies a dictionary or serialized JSON object, use the field names you know. Hushfang 0.2.1 supports a formatter with no registry. It retains the configured field names and replacement text. It never registers the values it sees.

```python
import json
import logging

from hushfang import RedactingFormatter

handler = logging.StreamHandler()
handler.setFormatter(RedactingFormatter(mask_extra={"password"}, mask="[redacted]"))
logger = logging.getLogger("field-demo")
logger.addHandler(handler)
logger.propagate = False

event = {"request_id": "r-17", "password": "sample-pass"}
logger.warning("retry %s", event)
# retry {'request_id': 'r-17', 'password': '[redacted]'}
logger.warning("retry %s", json.dumps(event))
# retry {"request_id": "r-17", "password": "[redacted]"}
```

Field names match regardless of case, so `Authorization` also covers `authorization`. A name that merely contains a configured name, such as `password_hint`, stays public. The rule covers custom LogRecord fields, nested mappings in message arguments and members of valid JSON objects in rendered output. Attach the formatter to each text handler that writes these events.

An SDK that logs `rejected sample-pass` has discarded the field name. The field-only formatter emits that line as received. Keep the value out of the message at its source, or register it before handing it to the SDK. The same applies to an unlabelled token in a URL path or traceback.

With a registry, set the marker once with `SecretRegistry(mask="[redacted]")`. Text output uses that string and binary output uses its UTF-8 encoding. A formatter can override the registry marker for its own handler. A wrapper printed directly uses its own display convention.

[Compare dictionary and JSON output in Hushbench](../benchmark/RUNTIMES.md#password-field) · [Follow a credential through an SDK](runtime-registry.md)
