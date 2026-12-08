# Standard logging

`RedactingFormatter` is a `logging.Formatter`. It formats a record the usual way, including the message arguments and the traceback, and then masks registered values in the finished text. Anything you can do with a formatter, you can do with this one.

The rule: **every handler that writes text needs a redacting formatter.** A handler without one writes the record as it is.

## A single handler

```python
import logging
import sys

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(
    RedactingFormatter(registry, "%(asctime)s %(levelname)s %(name)s %(message)s", datefmt="%H:%M")
)
logging.basicConfig(level=logging.INFO, handlers=[handler])

logging.getLogger("sdk").warning("retry with token=%s", "tok_live_8f3K29xQm4Lp7Vb2")
```

```output
...:... WARNING sdk retry with token=***
```

`RedactingFormatter(registry, fmt, datefmt)` takes the same `fmt` and `datefmt` as `logging.Formatter`, plus two keyword arguments: `mask_extra` for [field names](field-masking.md) and `mask` for the replacement text.

## Several handlers

Share one registry and give each handler its own formatter. The console and the file can use different formats.

```python
import logging
import sys
import tempfile
from pathlib import Path

from hushfang import RedactingFormatter, SecretRegistry, SecretText

registry = SecretRegistry()
registry.register(SecretText("Tr0ub4dor&3-horse"))

logfile = Path(tempfile.mkdtemp()) / "service.log"
console = logging.StreamHandler(sys.stdout)
console.setFormatter(RedactingFormatter(registry, "%(levelname)s %(message)s"))
disk = logging.FileHandler(logfile)
disk.setFormatter(RedactingFormatter(registry, "%(levelname)s %(name)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[console, disk])

logging.getLogger("db").error("login failed password=%s", "Tr0ub4dor&3-horse")
print(logfile.read_text(), end="")
```

```output
ERROR login failed password=***
ERROR db login failed password=***
```

## dictConfig

`logging.config.dictConfig` builds a formatter from a factory with the `()` key. Pass the registry with an `ext://` reference to the module that owns it.

<!-- fragment -->
```python
# myapp/secrets.py
from hushfang import SecretRegistry

registry = SecretRegistry()
```

<!-- fragment -->
```python
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "redacted": {
            "()": "hushfang.RedactingFormatter",
            "registry": "ext://myapp.secrets.registry",
            "fmt": "%(asctime)s %(levelname)s %(name)s %(message)s",
            "mask_extra": ["password", "authorization"],
        },
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "redacted"},
    },
    "root": {"handlers": ["console"], "level": "INFO"},
}
```

The registry has to exist when `dictConfig` runs, but it can be empty. Register credentials afterwards; the formatter always reads the current registrations.

A complete, runnable version:

```python
import logging
import logging.config
import sys

from hushfang import SecretRegistry, SecretToken

registry = SecretRegistry()

logging.config.dictConfig(
    {
        "version": 1,
        "formatters": {
            "redacted": {
                "()": "hushfang.RedactingFormatter",
                "registry": "ext://__main__.registry",
                "fmt": "%(levelname)s %(name)s %(message)s",
                "mask_extra": ["password"],
            }
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "formatter": "redacted",
                "stream": "ext://sys.stdout",
            }
        },
        "root": {"handlers": ["console"], "level": "INFO"},
    }
)

registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))  # after logging is configured
log = logging.getLogger("billing")
log.warning("retry token=%s", "tok_live_8f3K29xQm4Lp7Vb2")
log.warning("login payload %s", {"user": "ann", "password": "never-registered"})
```

```output
WARNING billing retry token=***
WARNING billing login payload {'user': 'ann', 'password': '***'}
```

### Django

Django reads the same dictionary from the `LOGGING` setting. Create the registry in a module that settings can import without importing your models, register credentials in `settings.py` right after you read them, and point the formatter at it:

<!-- fragment -->
```python
# settings.py
import os

from pydantic import SecretStr

from myproject.secrets import registry

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DATABASE_PASSWORD = os.environ["DATABASE_PASSWORD"]
registry.register(SecretStr(SECRET_KEY), SecretStr(DATABASE_PASSWORD))

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "redacted": {
            "()": "hushfang.RedactingFormatter",
            "registry": "ext://myproject.secrets.registry",
            "fmt": "%(levelname)s %(name)s %(message)s",
        },
    },
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "redacted"}},
    "root": {"handlers": ["console"], "level": "INFO"},
}
```

Django's own `django.request` and `django.db.backends` loggers propagate to the root handler, so they are covered.

`RedactingFormatter` takes `%`-style format strings. For `{`-style fields, wrap a `logging.Formatter(fmt, style="{")` as shown in [Keep your existing formatter](#keep-your-existing-formatter).

### FastAPI and Uvicorn

Uvicorn configures logging from a dictionary too. Pass your configuration with `log_config`, and replace Uvicorn's formatters so its access log and error log are masked:

<!-- fragment -->
```python
import uvicorn

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "redacted": {
            "()": "hushfang.RedactingFormatter",
            "registry": "ext://myapp.secrets.registry",
            "fmt": "%(levelname)s %(name)s %(message)s",
        },
    },
    "handlers": {"default": {"class": "logging.StreamHandler", "formatter": "redacted"}},
    "loggers": {
        "uvicorn": {"handlers": ["default"], "level": "INFO", "propagate": False},
        "uvicorn.access": {"handlers": ["default"], "level": "INFO", "propagate": False},
    },
    "root": {"handlers": ["default"], "level": "INFO"},
}

uvicorn.run("myapp.main:app", log_config=LOGGING)
```

An access log line contains the request path and query, so a token passed in a query string is masked there as well once it is registered.

## Keep your existing formatter

To keep a formatter you already use, such as a JSON formatter or one with `{`-style fields, wrap it. `RedactingFormatter.wrap` renders the record with your formatter and masks the result.

```python
import logging
import sys

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))

inner = logging.Formatter("{levelname} {name} {message}", style="{")
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter.wrap(registry, inner))
logging.basicConfig(level=logging.INFO, handlers=[handler])

logging.getLogger("sdk").warning("retry token=%s", "tok_live_8f3K29xQm4Lp7Vb2")
```

```output
WARNING sdk retry token=***
```

With python-json-logger, a registered value inside a JSON string is matched in its escaped form, so the line stays valid JSON:

```python
import logging
import sys

from pythonjsonlogger.json import JsonFormatter

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(
    RedactingFormatter.wrap(
        registry, JsonFormatter("%(levelname)s %(message)s"), mask_extra={"password"}
    )
)
log = logging.getLogger("api")
log.addHandler(handler)

log.warning(
    "retry token=%s",
    "tok_live_8f3K29xQm4Lp7Vb2",
    extra={"request_id": "r-17", "password": "never-registered"},
)
```

```output
{"levelname": "WARNING", "message": "retry token=***", "request_id": "r-17", "password": "***"}
```

The wrapped formatter renders a copy of each record, so its cached traceback text never reaches other handlers. A formatter that returns `bytes`, such as python-logstash's, gets `bytes` back: see [ECS logging and Logstash](destinations.md#ecs-logging-and-logstash).

## Change the mask

The default replacement is `***`. Set it once on the registry, or per handler on the formatter:

```python
import logging
import sys

from hushfang import RedactingFormatter, SecretRegistry, SecretText

registry = SecretRegistry(mask="[redacted]")
registry.register(SecretText("Tr0ub4dor&3-horse"))

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(message)s"))
logging.basicConfig(handlers=[handler])
logging.warning("password=%s", "Tr0ub4dor&3-horse")

handler.setFormatter(RedactingFormatter(registry, "%(message)s", mask="<hidden>"))
logging.warning("password=%s", "Tr0ub4dor&3-horse")
```

```output
password=[redacted]
password=<hidden>
```

## Catch output that bypasses your handlers

Some output never reaches a handler you configured:

- `warnings.warn` writes to stderr. Call `logging.captureWarnings(True)` to route warnings through the `py.warnings` logger.
- A library that adds its own handler, such as SQLAlchemy with `echo=True`, writes with its own formatter. Set the logger level instead of using `echo`.
- `print()`, `http.client` debug output (`HTTPConnection.debuglevel = 1`) and direct writes to `sys.stderr` are not logging at all.

```python
import logging
import sys
import warnings

from hushfang import RedactingFormatter, SecretRegistry, SecretToken

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(message)s"))
logging.basicConfig(handlers=[handler])
logging.captureWarnings(True)

warnings.warn("token tok_live_8f3K29xQm4Lp7Vb2 expires soon", stacklevel=1)
```

```output
py.warnings .../example.py:14: UserWarning: token *** expires soon
  warnings.warn("token *** expires soon", stacklevel=1)
```

To clean text that goes to the standard streams directly, wrap them with `redact_std_streams` at startup, before libraries create their own handlers. It redacts each line written to `sys.stdout` and `sys.stderr`, including a value that `print()` writes in pieces, and returns a function that restores the original streams.

```python
from hushfang import SecretRegistry, SecretToken, redact_std_streams

registry = SecretRegistry()
registry.register(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))
restore = redact_std_streams(registry)

print("header: Authorization: Bearer", "tok_live_8f3K29xQm4Lp7Vb2", "request_id=r-9")
restore()
```

```output
header: Authorization: Bearer *** request_id=r-9
```

Bytes written to `sys.stdout.buffer` or to the file descriptor, as C extensions such as librdkafka do, bypass the wrapper. Wrap any other text stream with `RedactingStream(registry, stream)`.

More in [Limits](../concepts/limits.md#output-that-bypasses-logging).
