# Changelog

## 0.4.0

This release closes the coverage gaps that 0.3.0 documented as known.

### Changed defaults

These changes can mask text that 0.3.0 left visible. Check them before upgrading if your tests compare log lines.

- **What a wallet derives.** A `SecretMnemonic` or `SecretSeed` also masks:
  - The entropy of an English phrase and its bits with the checksum, as bip-utils keeps them in frame variables.
  - The child keys on common paths: the first five receive and change keys of the Bitcoin BIP44, BIP49, BIP84 and BIP86 accounts with the account xprv, yprv and zprv, the first five Ethereum keys under the BIP44 account and under Ledger Live accounts, and the first five Solana accounts with their Base58 key pairs.
  - With a `SecretSeed`, its master keys.

  Addresses, public keys and extended public keys stay visible. Derivation runs once at registration, about 0.2 seconds per phrase, and adds no cost per record.
- **Ed25519 conversions.** A 32-byte `SecretKey` also masks its X25519 conversion (libsodium, PyNaCl `to_curve25519_private_key()`), the nonce half of the expanded key and the 64-byte key pair in Base58 and as an integer.
- **Signed JWTs.** A JWT is masked when its HMAC signature (HS256, HS384, HS512) verifies with a registered text, token or key value, or its RS256, RS384 or RS512 signature with a registered RSA private key. The claims and signature are masked; the header stays. A header with whitespace in its JSON, which does not start `eyJ`, is recognized too. The first 1024 registered secrets are checked, and each token's result is cached.
- **More integer spellings of a key:** digits grouped with `,` or `_`, the 17-digit `repr(float(n))`, and the negated scalar `order - n` for secp256k1, P-256 and Ed25519.
- **Envelope edges.** Inside a PEM, DER or OpenSSH envelope, the Base64 characters that mix key and header bits are masked too, and a key split by a PEM line break, real or JSON-escaped, is matched across it.
- **Truncated Base64.** A random Base64 value of 20 to 128 characters with `+` or `/`, such as an AWS secret key, is masked by any run of 15 characters. A cut such as `wJalrXUtnFEMI/K7MDENG/bPxRfi` is now masked.
- **Short URL pieces.** A piece of four or five characters that an unescaped `/ ? # @ :` cuts from a password is masked when it stands alone, as in a port or host error. A large registry looks these pieces up by the words of a record, so their cost does not grow with the number of registered URLs.

### Added

- `SecretMnemonic(value, passphrase=..., paths=...)` and `SecretSeed(value, paths=...)` for a passphrase seed and derivation paths beyond the common ones. The passphrase itself is masked too.
- `RedactingStream` and `redact_std_streams(registry)`: redact what libraries print to the standard streams, such as `http.client` debug output, the default `warnings` display and SQLAlchemy's `echo=True` handler.
- Hushbench library cases for a child key, a signed JWT, an X25519 conversion and a short URL piece.

### Fixed

- With `token_mode="delimited"`, a URL registered as text is no longer learned as one token, so the public host after a masked password piece stays visible.

## 0.3.0

Hushfang 0.3.0 chooses masks by the kind of a secret and follows a value into structlog, loguru, error trackers and 24 tested client libraries. Register a credential where your code reads, receives or generates it. Its kind then says which spellings to mask and which public parts to keep.

### Changed defaults

These changes can mask text that 0.2.1 left visible. Check them before upgrading if your tests compare log lines.

- **Field names in `mask_extra` match in any case.** `mask_extra={"Authorization"}` now also masks `authorization`, as HTTP/2 clients log it. This applies to record fields, nested mappings, JSON members and structlog `MaskFields`. A name that only contains a configured name stays visible.
- **More spellings of registered values.** These spellings are now masked:
  - Pieces of a password that an unescaped `/ ? # @ :` splits off inside a URL.
  - libpq conninfo escapes.
  - Runs of a truncated Base64 key.
  - The Base64 body of large PEM keys.
  - Keys at every Base64 alignment inside SEC1, PKCS#8 and OpenSSH envelopes.
  - Little-endian integers, reversed hex, and bit and octal strings of a key.
- **A recovery phrase covers what a wallet derives from it.** A `SecretMnemonic` of 12 to 24 words also masks:
  - Its BIP-39 seed without a passphrase.
  - The BIP32 and SLIP-10 master private keys for secp256k1, P-256 and Ed25519.
  - The master xprv and tprv.

  A phrase in upper or mixed case also covers the lowercase derivation that bip-utils uses. Public keys and the xpub stay visible. The derivation uses only `hashlib` and `hmac`.
- **License.** Hushfang and Hushbench are published under the MIT License.

### Added

- **Secret kinds:**
  - `SecretDSN` for connection strings: URLs and libpq, ODBC, ADO.NET, Azure and JDBC properties. Password and key properties are masked with their quoting, and passwords also in upper and lower case with their encodings. Hosts, ports, databases, users, file paths and endpoints stay visible.
  - `SecretToken` for API keys, OAuth tokens and JWTs. A token of 16 or more characters is also masked after a change of case. The JWT header shared by an issuer's tokens stays visible.
  - `SecretCredentials` for an identifier and its secret, with `from_pair()`. The secret is masked in any case, along with its encodings, the joined pair and HTTP Basic. The identifier stays visible.
- **Logging integrations:**
  - `hushfang.structlog`: `RedactingProcessor` and `MaskFields`.
  - `hushfang.loguru`: `RedactingSink`.
  - `RedactingFormatter.wrap` masks the output of any `logging.Formatter`, including formatters that return bytes, such as python-logstash's.
- **Error trackers, APM agents and log shippers:** hooks for Sentry, OpenTelemetry, Elastic APM, Logfire, Datadog, Rollbar, Bugsnag and Honeybadger. Each hook drops an event rather than send it unredacted. Install one with an extra such as `hushfang[sentry]`.
- **Hushbench cases** for the new behavior. The kinds supplement checks a public storage endpoint and an upper-case DSN password. The wallet suite checks the seed, the master key and the xpub of a registered phrase.
- **Library compatibility tests.** The tests make 24 real clients fail offline and prove that each credential is masked while the request ID or error reason stays.
- **Documentation:**
  - The documentation is rewritten as Get started, How-to guides, Concepts and Reference.
  - It has runnable examples for each of the 24 tested libraries.
  - Every code block in the documentation runs in CI.

### Fixed

- `SecretDSN` no longer masks the public endpoint of a connection string, such as `BlobEndpoint=http://127.0.0.1:10000/devacct`. It also no longer masks a database host with `token_mode="delimited"`.
- `RedactingSink` no longer lets loguru print the original record to stderr when the destination fails.
- The libpq password that a client decodes from backslash escapes is registered.

[Documentation](https://hushfang.dev/docs/) · [Examples](https://hushfang.dev/examples/) · [Error trackers](https://hushfang.dev/docs/how-to/destinations/) · [Library compatibility](https://hushfang.dev/docs/reference/library-compatibility/)

## 0.2.1

- Truncated registered credentials in common log messages are masked. Public words such as `production` stay visible when the registered value is `prod`. To keep exact substring matching, use `SecretRegistry(token_mode="exact")`.
- Set the replacement text with `mask="[redacted]"`. Field-name masking works on structured records and serialized JSON with no registry.
- An optional ast-grep profile limits which modules may call `.get_secret_value()`.

## 0.2.0 and earlier

See the [GitHub releases](https://github.com/hushfang-dev/hushfang/releases).
