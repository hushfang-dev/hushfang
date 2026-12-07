# Load and register secrets

Register a credential at the place where your code first has it: when settings are validated, when a token arrives from an OAuth exchange, when a key is generated. At that point you know what the value is, so you can pick the right kind and register it before any client, retry wrapper or logger sees the plain string.

## Register a validated settings model

`register_model` walks an already validated Pydantic model and registers every secret it finds: fields, excluded fields, extras, nested models and secrets inside lists, tuples, sets and dictionaries. It handles cycles and skips computed properties.

```python
from pydantic import BaseModel, SecretStr

from hushfang import SecretRegistry, SecretToken


class Database(BaseModel):
    host: str
    password: SecretStr


class Settings(BaseModel):
    api_token: SecretToken
    databases: list[Database]


settings = Settings(
    api_token="tok_live_8f3K29xQm4Lp7Vb2",
    databases=[{"host": "db1.internal", "password": "Tr0ub4dor&3-horse"}],
)
registry = SecretRegistry()
registry.register_model(settings)
print(
    registry.redact("token tok_live_8f3K29xQm4Lp7Vb2 for db1.internal password Tr0ub4dor&3-horse")
)
```

```output
token *** for db1.internal password ***
```

## Validate and register in one step

`validate_model(Model, data, registry)` validates first and registers only on success. If validation fails it raises `RedactedValidationError`, which carries field names and error codes but no input, so a half-valid secret cannot leak through the error. Pair it with `SecretModel`, a `BaseModel` that validates defaults and drops secret defaults and examples from the JSON schema.

```python
from hushfang import (
    RedactedValidationError,
    SecretDSN,
    SecretModel,
    SecretRegistry,
    validate_model,
)


class Settings(SecretModel):
    database_url: SecretDSN
    pool_size: int = 5


registry = SecretRegistry()
try:
    validate_model(
        Settings, {"database_url": "postgresql://app:pw@db/x", "pool_size": "many"}, registry
    )
except RedactedValidationError as error:
    print(error)
    print(error.problems)
```

```output
pool_size (int_parsing)
(('pool_size', 'int_parsing'),)
```

## pydantic-settings

`BaseSettings` reads environment variables and `.env` files. Declare secret fields with a Hushfang kind and register the instance after it is created.

```python
import os

from pydantic_settings import BaseSettings, SettingsConfigDict

from hushfang import SecretDSN, SecretRegistry, SecretToken

os.environ["APP_API_TOKEN"] = "tok_live_8f3K29xQm4Lp7Vb2"
os.environ["APP_DATABASE_URL"] = "postgresql://app:Tr0ub4dor&3-horse@db.internal:5432/orders"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_")

    api_token: SecretToken
    database_url: SecretDSN


settings = Settings()
registry = SecretRegistry()
registry.register_model(settings)
print(settings)
print(registry.redact("dsn=postgresql://app:Tr0ub4dor&3-horse@db.internal:5432/orders"))
```

```output
api_token=SecretToken('**********') database_url=SecretDSN('postgresql://db.internal:5432')
dsn=***
```

## Register individual values

`register` takes any number of Pydantic secret wrappers: Hushfang kinds, `SecretStr`, `SecretBytes` and `Secret[...]`. Registration of one call is atomic. A plain `str` is refused, so you cannot register a value without saying it is secret.

```python
from pydantic import HttpUrl, Secret

from hushfang import SecretKey, SecretRegistry, SecretToken

registry = SecretRegistry()
registry.register(
    SecretToken("tok_live_8f3K29xQm4Lp7Vb2"),
    SecretKey(bytes.fromhex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")),
    Secret[HttpUrl](HttpUrl("https://hooks.example.com/T000/B000/xQ7mL2pZ9vK4")),
)
try:
    registry.register("plain-string")
except TypeError as error:
    print(error)
```

```output
Expected a Pydantic secret wrapper
```

## Choose a kind

The kind tells the registry which spellings to look for and which parts to leave readable. Plain `SecretStr` works everywhere; a specific kind masks more spellings and keeps more context.

| Kind | Use it for | Also masked | Stays visible |
| --- | --- | --- | --- |
| `SecretText`, `SecretBinary` | A password or any secret without structure | Unicode normalizations, JSON, `repr` and HTML escapes, UTF-8 and Latin-1 bytes as hex, Base64, Base32, URL encoding | Everything around the value |
| `SecretToken` | An API key with a vendor prefix, an OAuth token or a JWT | As `SecretText`, plus upper- and lowercase spellings of a token of 16 characters or more. A JWT is matched by its claims and signature | A vendor prefix on its own; the JWT header shared by every token of an issuer |
| `SecretURL` | A URL carrying a secret: presigned, webhook, token in the query | Userinfo password, Basic `user:password`, token-like path segments, credential query parameters | Scheme, host, port |
| `SecretDSN` | A connection string as a URL or as libpq, ODBC, ADO.NET or JDBC properties | As `SecretURL`, plus `password`, `Pwd`, `AccountKey`, `SharedAccessKey` and similar properties with their quoting, and passwords in upper and lower case | Host, port, database, user, file paths |
| `SecretCredentials` | An identifier and its secret: user and password, access key ID and secret key | The secret in any case and `identifier:secret` in each encoding, including HTTP Basic | The identifier |
| `SecretKey` | Private key material | Integers, hex, Base64, Base58, WIF, PEM, DER and OpenSSH envelopes, byte reprs | Public keys and addresses |
| `SecretSeed` | A 64-byte BIP-39 seed | Every byte of the seed | |
| `SecretMnemonic` | A recovery phrase | Runs of three or more words in any case and spacing; the BIP-39 seed (no passphrase), BIP32 and SLIP-10 master keys and the master xprv | Single words, public keys, xpub |

Each kind prints a mask instead of its value, refuses pickling and `len()`, and serializes to a mask in `model_dump_json`:

```python
from hushfang import SecretCredentials, SecretDSN, SecretToken, SecretURL

print(SecretToken("tok_live_8f3K29xQm4Lp7Vb2"))
print(SecretURL("https://hooks.example.com/T000/B000/xQ7mL2pZ9vK4"))
print(SecretDSN("postgresql://app:Tr0ub4dor&3-horse@db.internal:5432/orders"))
pair = SecretCredentials.from_pair(
    "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)
print(pair, pair.identifier)
```

```output
**********
https://hooks.example.com
postgresql://db.internal:5432
AKIAIOSFODNN7EXAMPLE:********** AKIAIOSFODNN7EXAMPLE
```

The details of each kind's matching are in [Secret kinds](../concepts/secret-kinds.md).

## Add spellings the kind cannot know

If your code transforms a secret in a way no kind covers, pass the extra spellings as `aliases`:

```python
from hushfang import SecretRegistry, SecretText

registry = SecretRegistry()
registry.register(SecretText("alpha-Beta-42", aliases=("ALPHA_BETA_42",)))
print(registry.redact("env ALPHA_BETA_42, file alpha-Beta-42"))
```

```output
env ***, file ***
```

## Register derived secrets

Hushfang recognizes registered values and their encodings, and some values derived from them:

- A recovery phrase or a seed covers its entropy, seed, master keys and the child keys on common wallet paths. Pass `passphrase=` and `paths=` for the rest. [Wallet derivations](../reference/kinds.md#wallet-derivations)
- A 32-byte key covers its X25519 conversion and its Ed25519 key pair.
- A JWT is masked when a registered secret signed it with HMAC, or a registered RSA key with RS256, RS384 or RS512. The first 1024 registered secrets are checked.

Other derived values are new: an HMAC of a message, a session token returned by a login, a key derived on a path you did not pass. Register each one in the line that creates it:

```python
import hashlib
import hmac

from hushfang import SecretRegistry, SecretText, SecretToken

registry = SecretRegistry()
signing_key = SecretText("hmac-S3cret-Qx7Lm9-2026-Kp4w")
registry.register(signing_key)

signature = hmac.new(
    signing_key.get_secret_value().encode(), b"order-42", hashlib.sha256
).hexdigest()
print(registry.redact(f"sig={signature}"))  # not known yet

registry.register(SecretToken(signature))
print(registry.redact(f"sig={signature}"))
```

```output
sig=...
sig=***
```

## Rotate a credential

- Register the new value **before** the first request that uses it.
- Keep the old value registered while queued records, retries or long requests can still mention it.
- `clear()` removes **every** registration from that registry. To drop old values, build a new registry with the current set and swap it into your formatters at a quiet moment, or keep the old values until the process restarts.

## One registry per process

Create the registry once, at startup, in a module that both your settings code and your logging configuration can import. Every handler that should mask shares that one instance. Registrations are atomic and readers see an immutable snapshot, so threads and asyncio tasks can register and log concurrently. A forked child keeps the parent's registrations and can register its own after the fork.

The registry holds the secret values and their reversible encodings in memory for as long as it lives. Treat it like the secrets themselves.
