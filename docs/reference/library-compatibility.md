# Library compatibility

Hushfang is tested against the clients that most Python services hand credentials to: HTTP clients, database drivers, cloud SDKs, message brokers and signing libraries. Each test runs the real package, makes it fail against a loopback endpoint or with a broken input, and records every place the credential could be written. The test first proves that the library exposes the value, then proves that Hushfang masks it and that the public context, such as a request ID or an error reason, is still there.

Run `task test:libraries` to repeat the tests with the pinned versions in [`tests/compat/requirements.txt`](../../tests/compat/requirements.txt). They are optional. The library itself still depends only on Pydantic, and the default test run skips a test whose library is not installed. `task bench:libraries` compares all Hushbench adapters on 16 lines captured from these libraries.

## Where a credential appears

A client rarely logs a password on purpose. It shows up in five channels, and each test checks all of them.

| Channel | How the value gets there | Example |
| --- | --- | --- |
| Library log | A retry warning, a debug request line or a bound parameter | urllib3 `Retrying ... /v1/items?api_key=...`, botocore `x-amz-security-token:...`, SQLAlchemy `('app', '...')` |
| Exception text | The message repeats a URL, a parsed piece of a DSN or the input | requests `401 Client Error ... for url: ...?api_key=...`, redis-py `Port could not be cast to integer value as '...'`, eth-account `Provided words: '...'` |
| Frame locals | A traceback renderer prints the variables of every frame | structlog `dict_tracebacks` and rich (`show_locals=True`), Sentry, `traceback.TracebackException(capture_locals=True)` |
| loguru `diagnose=True` | loguru's default prints the value of each name on the failing lines | `password = 'kafka-...'` under the frame |
| `repr()` of a library object | A key or credential object prints its value | eth-keys `PrivateKey` repr is the hex key, aiohttp `BasicAuth(..., password='...')`, minio `Credentials(secret_key='...')` |

Hushfang masks text at the formatter, so all five are covered when the text passes through a `RedactingFormatter`, a structlog `RedactingProcessor` or a loguru `RedactingSink`. A library that writes to stderr itself is outside that path; see [Output that bypasses logging](#output-that-bypasses-logging).

## What to register

Register the value in the form your settings load it. Hushfang derives the other spellings from the type.

| Credential | Register | Hushfang also covers |
| --- | --- | --- |
| API token, password, AWS secret key, session token | `SecretStr` | JSON and Python escapes, URL encodings, Base64 and hex of the bytes, Basic headers, libpq conninfo escaping, token prefixes and runs of a truncated Base64 key |
| DSN or broker URL with a password | `SecretURL` or `SecretStr` with the URL | The password, its percent-encoded forms, the user and password pair in Basic headers, tokens in the path and query, and the pieces an unescaped `/ ? # @ :` splits off |
| Private key: hex, `0x` hex, WIF, xprv, PEM, Base58 keypair, JSON byte array, raw bytes | `SecretKey` | Big- and little-endian integers, hex in any case and with separators, Base64 and Base58, bit and octal strings, `bytes` and list reprs, WIF, the key inside PEM, DER and OpenSSH envelopes, and pieces of at least 15 characters |
| Seed | `SecretSeed` | All 64 bytes of a BIP-39 seed. A registered phrase covers its own seed |
| Recovery phrase | `SecretMnemonic` | Any three consecutive words, with any separator, case, accents or escapes. The BIP-39 seed without a passphrase, the BIP32 and SLIP-10 master private keys and the master xprv |

Register other derived secrets as well. A phrase covers its seed and master keys, but a seed with a passphrase, a child key, a JWT minted with your signing secret and an X25519 key converted from an Ed25519 seed are new values. Register each one when your code creates it.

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
| PyNaCl 1.6 | `bytes(SigningKey)`, the 64-byte libsodium keypair, Hex and Base64 encoders, a typo'd hex seed in locals | Masked |
| bip-utils 2.14 | The phrase in locals on checksum and word errors, WIF of a registered key | Masked, with the seed and master keys of a registered phrase. A child key is not masked until registered |
| PyJWT 2.15, `hmac` | The signing secret in locals on unsupported algorithms, key type errors and `hmac.new` with text | Masked |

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
| Key inside a PEM, DER or OpenSSH envelope | SEC1 `EC PRIVATE KEY`, PKCS#8, OpenSSH | Masked (new for shifted alignments). The Base64 characters shared with the header can keep up to one key byte at each edge |
| Lines of a large PEM key (RSA) | Service-account JSON, a damaged or truncated key | Masked from the private exponent on (new). The shared algorithm header and the modulus are public, so public-key PEMs of this or any other key stay intact |
| Digits grouped with `,` or `_`, `float(n)`, a negative modular form | `f"{n:,}"`, `f"{n:_x}"` | Not masked |

For text secrets, the libpq conninfo escaping, the runs of a truncated Base64 key and the pieces of a password that a URL parser split are new in this release.

## Known gaps

- **Derived secrets.** A registered phrase covers its BIP-39 seed without a passphrase and its master keys. Hushfang does not compute child keys, a seed with a passphrase, a JWT from its signing key or an X25519 key from an Ed25519 seed. Register each of them. `tests/compat/test_crypto.py` keeps an expected-failure test for a child key, so a future change in this policy is visible.
- **Short pieces of a malformed URL.** When an unescaped `/`, `?`, `#`, `@` or `:` splits a password, Hushfang masks the pieces of at least six characters that mix letters and digits. A shorter piece such as `wq8Lm` can stay visible in a host or port error. Percent-encode the password in the DSN.
- **Truncated Base64 with short runs.** A truncated key is masked when its last visible run between `+` and `/` has at least 12 characters with letters and digits. The AWS example secret cut to `wJalrXUtnFEMI/K7MDENG/bPxRfi` stays visible.
- **Edge bytes of an envelope.** Inside a PEM or DER envelope, the Base64 characters that also encode header bytes stay visible and can carry up to one key byte at each edge.
- **Exotic integer renderings** in the table above.
- **Unregistered credentials.** A wrong password, an access key ID and a value an SDK read from the environment are not in the registry.

## Output that bypasses logging

Hushfang sees only text that reaches a configured formatter, processor or sink.

- **SQLAlchemy `echo=True`** adds SQLAlchemy's own stderr handler. Set the level of the `sqlalchemy.engine` logger instead, or pass `hide_parameters=True`.
- **librdkafka** (confluent-kafka) writes its logs to stderr unless you pass a Python logger in the `logger` setting.
- **`http.client` debug output** (`HTTPConnection.debuglevel = 1`, used to trace requests and urllib3) is printed with `print()`, including headers.
- **Warnings** go to stderr unless `logging.captureWarnings(True)` routes them into logging.
- **loguru's default sink** prints unredacted tracebacks with `diagnose=True`. Call `logger.remove()` before adding a `RedactingSink`.
- **Error reporters** such as Sentry send their own event. Redact it in the reporter's hook, or turn off local-variable capture.
