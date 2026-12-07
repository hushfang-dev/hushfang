# Databases

Database drivers keep the password out of their own error messages more often than HTTP clients do. The exposure is elsewhere:

- **Frame variables.** The DSN or the parsed password is a local variable in the driver's connect function. Sentry, rich, structlog's `dict_tracebacks` and loguru's `diagnose=True` print those variables.
- **Bound parameters.** An ORM logs query parameters, and the database error repeats them. A token you store in a table is a parameter.
- **A malformed URL.** A password with an unescaped `/`, `#` or `@` breaks URL parsing, and part of the password ends up in a "port" or "host" error.

Register the connection string as `SecretDSN`. Hushfang learns the password, its percent-encoded and libpq-escaped forms, the `user:password` pair, and the pieces a URL parser splits off. The host, port, database name and user stay visible, and `str(dsn)` shows only the origin.

The examples that print frame variables use a three-line `LocalsFormatter`, a `RedactingFormatter` that renders tracebacks with `capture_locals=True`, to show what an error reporter would see.

## psycopg

A refused connection leaves the DSN and the parsed connection parameters in the frame variables of `psycopg.connect`. libpq's conninfo escaping (`it\'s\\...`) is covered too.

<!-- example: psycopg_demo -->
[psycopg example](../../examples/libraries/psycopg_demo.py)

## asyncpg

The DSN and asyncpg's `ConnectionParameters`, which print the password, sit in the frame variables of every connect attempt.

<!-- example: asyncpg_demo -->
[asyncpg example](../../examples/libraries/asyncpg_demo.py)

## SQLAlchemy

With the `sqlalchemy.engine` logger at INFO, each statement is logged with its parameters, and an `OperationalError` repeats them in `[parameters: (...)]`. Use the logger level, not `create_engine(echo=True)`: `echo` adds SQLAlchemy's own stderr handler, which your formatter never sees. SQLAlchemy already hides the password in `URL` and `Engine` reprs.

<!-- example: sqlalchemy_demo -->
[SQLAlchemy example](../../examples/libraries/sqlalchemy_demo.py)

## PyMySQL

The password is a local variable in `pymysql.connect` when the connection is refused.

<!-- example: pymysql_demo -->
[PyMySQL example](../../examples/libraries/pymysql_demo.py)

## redis-py

An unescaped `/` in the password ends the authority part of the URL early, and redis-py reports the piece before it as an invalid port. Hushfang masks the pieces of a registered password that a URL parser splits off, when they are at least six characters long and mix letters and digits.

<!-- example: redis_demo -->
[redis-py example](../../examples/libraries/redis_demo.py)

## PyMongo

An unescaped `@` or `#` makes PyMongo raise `InvalidURI`. The message is safe, but the URL and its parsed pieces are in the frame variables.

<!-- example: pymongo_demo -->
[PyMongo example](../../examples/libraries/pymongo_demo.py)

## Percent-encode passwords in URLs

The split-password masking is a safety net with limits: a piece shorter than six characters can stay visible. Build connection URLs with `urllib.parse.quote(password, safe="")`, or with the driver's keyword arguments, so the password stays in one piece.
