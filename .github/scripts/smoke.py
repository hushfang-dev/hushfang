import json
import logging
from importlib.util import find_spec

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry

registry = SecretRegistry(mask="[redacted]")
registry.register(SecretStr("prod"), SecretStr("example-token-42"))
assert registry.redact("production prod example-tok") == "production [redacted] [redacted]"
record = logging.makeLogRecord({"msg": '{"password":"synthetic","status":403}'})
formatter = RedactingFormatter(mask_extra={"password"}, mask="[redacted]")
assert json.loads(formatter.format(record)) == {"password": "[redacted]", "status": 403}
assert find_spec("hushbench") is None
