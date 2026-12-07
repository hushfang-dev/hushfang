# Library compatibility

Hushfang is tested against the clients that most Python services hand credentials to: HTTP clients, database drivers, cloud SDKs, message brokers and signing libraries. Each test runs the real package, makes it fail against a loopback endpoint or with a broken input, and records every place the credential could be written. The test first proves that the library exposes the value, then proves that Hushfang masks it and that the public context, such as a request ID or an error reason, is still there.

Run `task test:libraries` to repeat the tests with the pinned versions in [`tests/compat/requirements.txt`](../../tests/compat/requirements.txt). They are optional. The library itself still depends only on Pydantic, and the default test run skips a test whose library is not installed. `task bench:libraries` compares all Hushbench adapters on lines captured from these libraries.

## Where a credential appears

A client rarely logs a password on purpose. It shows up in five channels, and each test checks all of them.

| Channel | How the value gets there | Example |
| --- | --- | --- |
| Library log | A retry warning, a debug request line or a bound parameter | urllib3 `Retrying ... /v1/items?api_key=...`, botocore `x-amz-security-token:...`, SQLAlchemy `('app', '...')` |
| Exception text | The message repeats a URL, a parsed piece of a DSN or the input | requests `401 Client Error ... for url: ...?api_key=...`, redis-py `Port could not be cast to integer value as '...'`, eth-account `Provided words: '...'` |
| Frame locals | A traceback renderer prints the variables of every frame | structlog `dict_tracebacks` and rich (`show_locals=True`), Sentry, `traceback.TracebackException(capture_locals=True)` |
| loguru `diagnose=True` | loguru's default prints the value of each name on the failing lines | `password = 'kafka-...'` under the frame |
| `repr()` of a library object | A key or credential object prints its value | eth-keys `PrivateKey` repr is the hex key, aiohttp `BasicAuth(..., password='...')`, minio `Credentials(secret_key='...')` |

Hushfang masks text at the formatter, so all five are covered when the text passes through a `RedactingFormatter`, a structlog `RedactingProcessor` or a loguru `RedactingSink`. A library that prints to stdout or stderr itself is covered by `redact_std_streams`; see [Output that bypasses logging](#output-that-bypasses-logging).

## What to register

Register the value in the form your settings load it. Hushfang derives the other spellings from the type.

| Credential | Register | Hushfang also covers |
| --- | --- | --- |
| API token, password, AWS secret key, session token | `SecretStr` | JSON and Python escapes, URL encodings, Base64 and hex of the bytes, Basic headers, libpq conninfo escaping, token prefixes, runs of a truncated Base64 key and the JWTs it signed with HMAC |
| DSN or broker URL with a password | `SecretURL` or `SecretStr` with the URL | The password, its percent-encoded forms, the user and password pair in Basic headers, tokens in the path and query, and the pieces an unescaped `/ ? # @ :` splits off |
| Private key: hex, `0x` hex, WIF, xprv, PEM, Base58 keypair, JSON byte array, raw bytes | `SecretKey` | Big- and little-endian integers with or without digit groups, the negated scalar, hex in any case and with separators, Base64 and Base58, bit and octal strings, `bytes` and list reprs, WIF, the key inside PEM, DER and OpenSSH envelopes, pieces of at least 15 characters, the X25519 conversion and Ed25519 key pair of a 32-byte key, and JWTs an RSA key signed |
| Seed | `SecretSeed` | All 64 bytes of a BIP-39 seed, its master keys and the child keys on common wallet paths. A registered phrase covers its own seed |
| Recovery phrase | `SecretMnemonic` | Any three consecutive words, with any separator, case, accents or escapes. The entropy and its bits, the BIP-39 seed with or without the passphrase you pass, the master private keys, the master and account extended private keys and the child keys on common wallet paths |

A phrase or seed covers the keys on the [wallet paths](kinds.md#wallet-derivations) it knows and on the paths you pass. A key on another path, an HMAC of a message and a JWT signed with ES256, PS256 or EdDSA are new values: register each one when your code creates it.

## Compatibility matrix

**Masked** means the test saw the value in at least one channel without Hushfang and in none with it. **Safe by itself** means the library did not expose the value in its own messages; the frame-locals channel still holds it when your code keeps it in a variable, and Hushfang masks that.

### HTTP clients

| Library | What exposes the credential | Result |
| --- | --- | --- |
| requests 2.34 | URL query in `ConnectionError` and `HTTPError`, echoed `Authorization` in a response body, Basic header in locals | Masked; status line and request ID kept |
| httpx 0.29 | `HTTP Request:` log line with the query, `HTTPStatusError`, userinfo in locals. httpx masks the password in `URL` and `Headers` reprs itself | Masked |
| aiohttp 3.14 | `BasicAuth` named-tuple repr with the raw password, query in `ClientResponseError` | Masked |
| urllib3 2.8 | `Retrying ... after connection broken by ...: /path?api_key=...` at WARNING, `MaxRetryError` | Masked; retry counters kept |

[Test source · `test_http.py`](../../tests/compat/test_http.py)

### Databases

| Library | What exposes the credential | Result |
| --- | --- | --- |
| psycopg 3.3 | DSN in locals after a refused connection or a conninfo parse error, `make_conninfo` output with libpq escaping (`it\'s\\...`) | Masked, including the escaped form (new in this release) |
| asyncpg 0.32 | DSN and parsed password in locals, invalid port error | Masked |
| SQLAlchemy 2.1 | Engine log `[generated in ...] ('app', '...')`, `[parameters: (...)]` in `OperationalError`, unparsable URL in locals, `render_as_string(hide_password=False)` | Masked. SQLAlchemy hides the password in `URL` and `Engine` reprs itself |
| PyMySQL 1.2 | Password in locals after a refused connection | Masked |
| redis-py 8.2 | `connection_kwargs` repr, AUTH failure locals, and an unescaped `/` that turns part of the password into a port error | Masked, including the split piece (new) |
| PyMongo 4.20 | An unescaped `#` or `@` that turns part of the password into the host in `InvalidURI` and server errors | Masked (new). Selection timeouts are safe by themselves |

[Test source · `test_databases.py`](../../tests/compat/test_databases.py)

### Object storage and cloud SDKs

| Library | What exposes the credential | Result |
| --- | --- | --- |
| boto3 / botocore 1.44 | DEBUG canonical request with `x-amz-security-token`, secret key in locals | Masked; endpoint error kept |
| minio 7.2 | `Credentials(secret_key=...)` repr, secret key in locals. Its own HTTP trace hides the `Authorization` credential | Masked |
| azure-storage-blob 12.31 | A truncated account key in a signing error's locals. azure-core redacts headers in its own HTTP log | Masked (new: runs of a cut Base64 key) |
| google-auth 2.63 | Service-account JSON in locals when the key is damaged: every undamaged PEM line of the RSA key | Masked from the private exponent on (new: lines of large PEM keys). Lines holding only the header, modulus and public exponent stay visible |

[Test source · `test_cloud.py`](../../tests/compat/test_cloud.py)

The AWS access key ID and the minio access key are identifiers and stay visible unless you register them.

### Message brokers

| Library | What exposes the credential | Result |
| --- | --- | --- |
| kafka-python 3.0 | SASL configuration in locals when bootstrap fails | Masked |
| confluent-kafka 2.16 | Configuration dictionary in the caller's locals. librdkafka redacts `sasl.password` in its own debug output | Masked |
| pika 1.5 | `URLParameters` URL in locals. `PlainCredentials` has no value in its repr | Masked |

[Test source · `test_messaging.py`](../../tests/compat/test_messaging.py)

### Signing and key libraries

| Library | What exposes the key | Result |
| --- | --- | --- |
| eth-account 0.14 / eth-keys 0.8 | `PrivateKey` repr and `str` are the hex key, `HexBytes` key, the whole mnemonic in `Provided words: '...'`, key in locals on a signing error | Masked |
| web3 8.0 | Provider URL with the project key in DEBUG request lines and connection errors | Masked; method name kept |
| coincurve 21 | `to_int()`, `to_hex()`, `to_der()`, `to_pem()` | Masked |
| ecdsa 0.19 | `secret_multiplier`, SEC1 PEM and DER | Not checked in CI. CVE-2024-23342 has no fixed release, so ecdsa is left out of the pinned set; coincurve and cryptography cover the same integer and SEC1 forms. The test runs if you install ecdsa yourself |
| cryptography 51 | `private_numbers().private_value`, SEC1, PKCS#8 and OpenSSH PEM, Ed25519 raw bytes | Masked (new: SEC1, Ed25519 PKCS#8 and OpenSSH envelopes) |
| PyNaCl 1.6 | `bytes(SigningKey)`, the 64-byte libsodium keypair, Hex and Base64 encoders, the X25519 key from `to_curve25519_private_key()`, a typo'd hex seed in locals | Masked |
| bip-utils 2.14 | The phrase and its bits in locals on checksum and word errors, WIF of a registered key, derived seeds and keys | Masked, with the entropy, seed, master keys, account xprv and child keys on common paths of a registered phrase. Other paths and a passphrase are covered when passed at registration |
| PyJWT 2.15, `hmac` | The signing secret in locals on unsupported algorithms, key type errors and `hmac.new` with text; HS256, HS512 and RS256 tokens it signed | Masked; the token header stays |

[Test source · `test_crypto.py`](../../tests/compat/test_crypto.py)

## Transformations

Libraries and application code rarely print a key the way it was loaded. These forms are covered for a registered `SecretKey` (and for bytes that are not UTF-8):

| Form | Example source | Status |
| --- | --- | --- |
| hex, `0x` hex, upper case, with spaces or colons | `bytes.hex()`, eth-keys, OpenSSL dumps | Masked |
| `hex(int)` with leading zeros dropped | `hex(secret_exponent)` | Masked as a piece of the hex form |
| Big-endian decimal integer | `int.from_bytes(key)`, ecdsa `secret_multiplier`, cryptography `private_value`, coincurve `to_int()` | Masked |
| Little-endian integer and reversed hex | Ed25519, X25519, Monero and Cardano scalars | Masked (new) |
| Bit and octal strings | `bin(n)`, `format(n, "0256b")`, `oct(n)` in checksum and entropy code | Masked (new) |
| `bytes`, `bytearray`, list and tuple reprs | `repr(key)`, `list(key)` | Masked |
| Base64, URL-safe Base64, Base58, WIF | JWK `d`, Solana, Bitcoin | Masked |
| Key inside a PEM, DER or OpenSSH envelope | SEC1 `EC PRIVATE KEY`, PKCS#8, OpenSSH | Masked at every alignment, including the Base64 characters that mix key and header bits and a key split by PEM line breaks |
| Lines of a large PEM key (RSA) | Service-account JSON, a damaged or truncated key | Masked from the private exponent on (new). The shared algorithm header and the modulus are public, so public-key PEMs of this or any other key stay intact |
| Digits grouped with `,` or `_` | `f"{n:,}"`, `f"{n:_x}"`, `f"{n:_b}"` | Masked |
| `float(n)` | `repr(float(n))`, 17 significant digits | Masked. Shorter `%e` and `%g` spellings stay visible: they would match unrelated numbers |
| Negated scalar | `order - n` and `n - order` for secp256k1 (BIP340), P-256 and Ed25519 | Masked |

For text secrets, a random Base64 value such as an AWS secret key is masked by any run of 15 characters, and the pieces of a password that a URL parser split are masked from four characters on.

## Known gaps

- **Derived secrets outside the supported set.** Hushfang derives what wallets and signers derive most often: see [wallet derivations](kinds.md#wallet-derivations) and [derived secrets](../how-to/settings.md#register-derived-secrets). A child key on a path you did not pass, the entropy of a phrase in a language other than English, an HMAC of a message, a JWT signed with ES256, PS256 or EdDSA, and a session token returned by a login are new values. Register each of them.
- **Pieces of three characters or fewer.** When an unescaped `/`, `?`, `#`, `@` or `:` splits a password, a piece of four or five characters is masked as a whole word and a longer one anywhere. A shorter piece can stay visible. Percent-encode the password in the DSN.
- **Truncated Base64 shorter than 15 characters.** A random Base64 value of 20 to 128 characters with `+` or `/` is masked by any run of 15 characters. A shorter cut stays visible, and so do runs of Base64 that is a DER structure, whose header other keys share.
- **Unregistered credentials.** A wrong password, an access key ID and a value an SDK read from the environment are not in the registry.

## Output that bypasses logging

Hushfang sees only text that reaches a configured formatter, processor, sink or stream. `redact_std_streams(registry)` wraps `sys.stdout` and `sys.stderr` and covers the first three cases below when you call it at startup.

- **SQLAlchemy `echo=True`** adds SQLAlchemy's own handler on stdout. Wrap the streams first, or set the level of the `sqlalchemy.engine` logger instead, or pass `hide_parameters=True`.
- **`http.client` debug output** (`HTTPConnection.debuglevel = 1`, used to trace requests and urllib3) is printed with `print()`, including headers.
- **Warnings** go to stderr unless `logging.captureWarnings(True)` routes them into logging.
- **librdkafka** (confluent-kafka) writes its logs to the stderr file descriptor from C, which no Python stream sees. Pass a Python logger in the `logger` setting.
- **loguru's default sink** keeps the stderr it found at import and prints unredacted tracebacks with `diagnose=True`. Call `logger.remove()` before adding a `RedactingSink`.
- **Error reporters** such as Sentry send their own event. Add the [hook for your destination](../how-to/destinations.md), or turn off local-variable capture.
