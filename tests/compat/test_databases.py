"""Database drivers and ORMs: DSNs, conninfo strings, bound parameters and parse errors."""

import logging
import unittest
from urllib.parse import quote

from pydantic import SecretStr

from hushfang import SecretRegistry, SecretURL, redact_std_streams

from .harness import LeakAssertions, installed, observe
from .servers import CLOSED_PORT, Loopback

PASSWORD = "Tr0ub4dor&3-horse"
SPECIAL = "p@ss:w/rd%Zq7xK9"  # every URL delimiter, so drivers must percent-encode it
QUOTED = "it's\\Kq8-Zr4mLx"  # libpq escapes the quote and the backslash in conninfo strings
DSN = f"postgresql://app:{PASSWORD}@127.0.0.1:{CLOSED_PORT}/orders"
ENCODED_DSN = f"postgresql://app:{quote(SPECIAL, safe='')}@127.0.0.1:{CLOSED_PORT}/orders"
NEEDLES = (PASSWORD, SPECIAL, quote(SPECIAL, safe=""), quote(PASSWORD, safe=""))


def registry() -> SecretRegistry:
    secrets = SecretRegistry()
    # Register the DSN the way settings load it. Hushfang learns the password and its encodings.
    secrets.register(SecretURL(DSN), SecretURL(ENCODED_DSN), SecretStr(QUOTED))
    return secrets


@unittest.skipUnless(installed("psycopg"), "psycopg is not installed")
class PsycopgTests(LeakAssertions):
    def test_refused_connection_keeps_the_dsn_in_locals(self):
        import psycopg

        for dsn in (DSN, ENCODED_DSN):
            with self.subTest(dsn=dsn.split("@")[0][:20]):
                seen = observe(registry(), lambda dsn=dsn: psycopg.connect(dsn, connect_timeout=1))
                self.assertMasked(seen, NEEDLES, keep=("Connection refused",), channels=("locals",))

    def test_conninfo_parse_error(self):
        import psycopg

        seen = observe(
            registry(), lambda: psycopg.connect(f"host=127.0.0.1 password={PASSWORD} port=abc")
        )
        self.assertMasked(seen, NEEDLES, keep=('connection option "port"',), channels=("locals",))

    def test_conninfo_escapes_quote_and_backslash(self):
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        conninfo = make_conninfo(host="db.internal", user="app", password=QUOTED)
        self.assertIn("\\'", conninfo)  # libpq escaping, not the literal value
        seen = observe(
            registry(),
            lambda: None,
            expect_error=False,
            show=lambda: {"conninfo": conninfo, "parsed": conninfo_to_dict(conninfo)},
        )
        escaped = QUOTED.replace("\\", "\\\\").replace("'", "\\'")
        self.assertMasked(seen, (QUOTED, escaped, "Kq8-Zr4mLx"), keep=("host=db.internal",))


@unittest.skipUnless(installed("asyncpg"), "asyncpg is not installed")
class AsyncpgTests(LeakAssertions):
    def test_refused_and_invalid_port(self):
        import asyncpg

        for dsn in (DSN, ENCODED_DSN, DSN.replace(f":{CLOSED_PORT}/", ":abc/")):
            with self.subTest(dsn=dsn[-20:]):
                seen = observe(registry(), lambda dsn=dsn: asyncpg.connect(dsn, timeout=1))
                self.assertMasked(seen, NEEDLES, channels=("locals",))


@unittest.skipUnless(installed("sqlalchemy"), "SQLAlchemy is not installed")
class SqlalchemyTests(LeakAssertions):
    def test_engine_log_shows_bound_parameters(self):
        import sqlalchemy as sa

        # echo=True would add SQLAlchemy's own stderr handler, which no formatter of yours sees.
        # The logger level gives the same lines through your handlers.
        def call():
            engine = sa.create_engine("sqlite://")
            with engine.begin() as connection:
                connection.execute(sa.text("create table users (name text, secret text)"))
                insert = sa.text("insert into users values (:name, :secret)")
                connection.execute(insert, {"name": "app", "secret": PASSWORD})
                connection.execute(sa.text("insert into missing values (:p)"), {"p": SPECIAL})

        engine_log = logging.getLogger("sqlalchemy.engine")
        engine_log.setLevel(logging.INFO)
        try:
            seen = observe(registry(), call)
        finally:
            engine_log.setLevel(logging.NOTSET)
        # The OperationalError repeats the parameters: "[parameters: ('***',)]".
        self.assertMasked(
            seen, NEEDLES, keep=("no such table: missing", "('app', '***')"), channels=("log",)
        )

    def test_echo_handler_on_a_redacting_stdout(self):
        import io
        import sys

        import sqlalchemy as sa

        # echo=True adds SQLAlchemy's own handler on sys.stdout. Wrapped first, it redacts.
        saved, sys.stdout = sys.stdout, io.StringIO()
        captured = sys.stdout
        restore = redact_std_streams(registry())
        try:
            engine = sa.create_engine("sqlite://", echo=True)
            with engine.begin() as connection:
                connection.execute(sa.text("create table users (name text, secret text)"))
                insert = sa.text("insert into users values (:name, :secret)")
                connection.execute(insert, {"name": "app", "secret": PASSWORD})
            engine.dispose()
        finally:
            restore()
            sys.stdout = saved
            engine_log = logging.getLogger("sqlalchemy.engine.Engine")
            for handler in engine_log.handlers[:]:
                engine_log.removeHandler(handler)
            engine_log.setLevel(logging.NOTSET)
        output = captured.getvalue()
        self.assertIn("('app', '***')", output)
        self.assertNotIn(PASSWORD, output)

    def test_unparsable_url_and_rendered_password(self):
        import sqlalchemy as sa
        from sqlalchemy.engine import URL

        seen = observe(registry(), lambda: sa.create_engine(f"postgres ql://app:{PASSWORD}@db/x"))
        self.assertMasked(seen, NEEDLES, keep=("Could not parse",), channels=("locals",))

        url = URL.create("postgresql", username="app", password=SPECIAL, host="db.internal")
        rendered = url.render_as_string(hide_password=False)
        seen = observe(registry(), lambda: None, expect_error=False, show=lambda: {"url": rendered})
        self.assertMasked(seen, NEEDLES, keep=("@db.internal",), channels=("repr",))


@unittest.skipUnless(installed("pymysql"), "PyMySQL is not installed")
class PymysqlTests(LeakAssertions):
    def test_refused_connection(self):
        import pymysql

        def call():
            pymysql.connect(
                host="127.0.0.1", port=CLOSED_PORT, user="app", password=PASSWORD, connect_timeout=1
            )

        seen = observe(registry(), call)
        self.assertMasked(seen, NEEDLES, keep=("Can't connect",), channels=("locals",))


@unittest.skipUnless(installed("redis"), "redis-py is not installed")
class RedisTests(LeakAssertions):
    def test_rejected_auth_and_pool_repr(self):
        import redis

        with Loopback("redis") as server:
            url = f"redis://:{PASSWORD}@127.0.0.1:{server.port}/0"
            secrets = registry()
            secrets.register(SecretURL(url))
            seen = observe(
                secrets,
                lambda: redis.Redis.from_url(url, protocol=2).ping(),
                show=lambda: {
                    "kwargs": redis.Redis.from_url(url).connection_pool.connection_kwargs
                },
            )
        self.assertMasked(seen, NEEDLES, keep=("invalid username-password",), channels=("repr",))

    def test_unescaped_slash_moves_the_password_into_a_port_error(self):
        import redis

        password = "Zr9!xK2/wq8Lm-Pf3"
        url = f"redis://:{password}@127.0.0.1:6379/0"
        secrets = SecretRegistry()
        secrets.register(SecretURL(url))
        seen = observe(secrets, lambda: redis.Redis.from_url(url))
        # redis-py: "Port could not be cast to integer value as 'Zr9!xK2'"
        self.assertMasked(
            seen, (password, "Zr9!xK2", "wq8Lm-Pf3"), keep=("Port could not be cast",)
        )


@unittest.skipUnless(installed("pymongo"), "PyMongo is not installed")
class PymongoTests(LeakAssertions):
    def test_unescaped_hash_and_at(self):
        import pymongo

        url = f"mongodb://app:Qx7@kL9#mPz2vW8@127.0.0.1:{CLOSED_PORT}/?serverSelectionTimeoutMS=100"
        secrets = SecretRegistry()
        secrets.register(SecretURL(url))
        seen = observe(secrets, lambda: pymongo.MongoClient(url))
        self.assertMasked(seen, ("Qx7@kL9#mPz2vW8", "kL9#mPz2vW8"), keep=("InvalidURI",))

    def test_server_selection_timeout(self):
        import pymongo

        def call():
            dsn = f"mongodb://app:{quote(SPECIAL, safe='')}@127.0.0.1:{CLOSED_PORT}/"
            client = pymongo.MongoClient(dsn, serverSelectionTimeoutMS=100)
            client.admin.command("ping")

        seen = observe(registry(), call)
        self.assertMasked(
            seen, NEEDLES, keep=("ServerSelectionTimeoutError",), channels=("locals",)
        )


if __name__ == "__main__":
    unittest.main()
