"""Mask profiles: which spellings each kind of secret can take, decided at registration.

The code that reads, receives or generates a credential knows its kind. A profile turns that
knowledge into the set of representations to search for and the parts to leave visible, such
as a database host or the public half of a key pair. Matching in log records stays generic.
"""

import base64
import binascii
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, quote, unquote, unquote_to_bytes, urlsplit

from pydantic import AnyUrl, Secret, SecretBytes, SecretStr

from .crypto import (
    MASTER_HEADER_CHARS,
    envelope_edges,
    key_encodings,
    key_material,
    mnemonic_secrets,
    phrase_triples,
)
from .matching import (
    Registration,
    _add_bytes,
    _add_text,
    _encoded,
    _looks_like_token,
    add_pieces,
    random_base64,
)
from .types import (
    SecretCredentials,
    SecretDSN,
    SecretKey,
    SecretMnemonic,
    SecretSeed,
    SecretToken,
    _aliases,
    _Guarded,
)

SupportedSecret = SecretStr | SecretBytes | Secret[AnyUrl] | SecretKey
Step = Callable[[str | bytes, Registration], None]

_SECRET_PARAMETER = re.compile(r"key|token|secret|pass|auth|sig", re.IGNORECASE)
_URL_SCHEME = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
_JDBC = re.compile(r"^jdbc:(?=[a-z][a-z0-9+.\-]*:)", re.IGNORECASE)
# A libpq property: `name = value`, separated by whitespace. A backslash quotes the next
# character in both value forms, whitespace included, and a quoted value may also contain
# spaces. Each attempt fails within a few characters, so scans stay linear.
_LIBPQ_PROPERTY = re.compile(
    r"(?<!\S)([A-Za-z_][\w.\-]*)\s*=\s*('(?:[^'\\]|\\[\s\S])*'|(?:[^\s\\]|\\[\s\S])*)"
)
_SECRET_PROPERTY = re.compile(
    r"(?:password|passwd|pwd|pass|secret|token|accountkey|accesskey|secretkey"
    r"|sharedaccesskey|sharedaccesssignature|apikey|clientsecret)$"
)
_USER_PROPERTY = frozenset({"user", "uid", "username", "userid"})
_JWT = re.compile(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}")
_MIN_CASE_VARIANT = 16
_MIN_CASE_CHANGE = 8
_MAX_INDEXED_ENVELOPE = 16384


@dataclass(frozen=True, slots=True)
class Profile:
    """Steps that add spellings for one kind of secret.

    `fragments` decides whether distinctive prefixes, suffixes and internal fragments of the
    value can match a truncated spelling. Key material keeps fragments off, because a generic
    fragment of a key pair could match its public half.
    """

    steps: tuple[Step, ...]
    fragments: bool = True

    def apply(self, value: str | bytes, batch: Registration) -> None:
        target = batch if self.fragments else replace(batch, tokens=set(), fragment_forms=set())
        for step in self.steps:
            step(value, target)
        batch.han |= target.han


def _binary_envelopes(value: str | bytes, batch: Registration) -> None:
    """Binary data that is not UTF-8 text can appear as a key dump."""
    if not isinstance(value, bytes):
        return
    try:
        value.decode("utf-8")
    except UnicodeDecodeError:
        encodings = key_encodings(value)
        batch.forms.update(encodings)
        if len(value) <= 256:
            batch.key_forms.update(encodings)
            batch.edges.update(envelope_edges(value))


def _literal(value: str | bytes, batch: Registration) -> None:
    """The value, its escapes and encodings, trimmed and split into token-like parts."""
    if isinstance(value, bytes):
        _add_bytes(value, batch.forms, batch.passwords, batch.tokens)
        return
    if _URL_SCHEME.match(value.strip()) or _JDBC.match(value.strip()):
        # A URL is matched whole. Its host and path are public, so a fragment of it must not
        # match; the URL step learns its userinfo and credential parameters as tokens.
        batch = replace(batch, tokens=set())
    _add_text(value, batch.forms, batch.passwords, batch.tokens)
    stripped = value.strip()
    if stripped and stripped != value:
        _add_text(stripped, batch.forms, batch.passwords, batch.tokens)
    if random_base64(stripped) and not _der_envelope(stripped):
        # A truncated key can end in short runs between + and /, which no token rule matches.
        batch.fragment_forms.add(stripped.rstrip("="))
    for part in stripped.split():
        if part != stripped and _looks_like_token(part):
            _add_text(part, batch.forms, batch.passwords, batch.tokens)


def _case_variants(text: str) -> set[str]:
    """Upper- and lower-case spellings of a password or token, as an error message or a
    case-insensitive store prints it. Only for the password of a connection string or a
    credential pair, and for long tokens: a plain SecretStr keeps its exact case, because a
    public slug can share its lowercase spelling. Only values with letters and digits."""
    if not (
        _MIN_CASE_CHANGE <= len(text) <= 256
        and any(c.isalpha() for c in text)
        and any(c.isdigit() for c in text)
        and not any(c.isspace() for c in text)
    ):
        return set()
    return {text.lower(), text.upper()} - {text}


def _password_pieces(value: str | bytes, batch: Registration) -> None:
    """A password used inside a URL reaches parser errors cut at a raw / ? # @ or :."""
    if not isinstance(value, str) or _URL_SCHEME.match(value) or _JDBC.match(value):
        return
    stripped = value.strip()
    if not any(char.isspace() for char in stripped):
        add_pieces(stripped, batch)


def _url_parts(value: str | bytes, batch: Registration) -> None:
    """Userinfo, token-like path segments and credential query parameters of a URL."""
    if not isinstance(value, str) or not _URL_SCHEME.match(value):
        return
    forms, passwords, tokens = batch.forms, batch.passwords, batch.tokens
    rest = value.partition("://")[2]
    authority = re.split(r"[/#?]", rest, maxsplit=1)[0]
    candidates: set[str] = set()
    if "@" in authority:
        candidates.add(authority.rpartition("@")[0])
    elif ":" in authority and "@" in rest:
        # A raw delimiter can split a malformed password across URL components.
        candidates.add(rest.rpartition("@")[0])
    # A second @ in a legal URL path, query or fragment is not part of userinfo.
    # Recover an ambiguous database password only for the malformed forms drivers report.
    scheme = value.partition(":")[0].lower()
    prefix = rest.rpartition("@")[0]
    if "@" in authority and len(prefix) > len(authority) and "?" not in prefix:
        userinfo, _, endpoint = authority.rpartition("@")
        delimiter = rest[len(authority)]
        mongo_fragment = scheme in {"mongodb", "mongodb+srv"} and delimiter == "#"
        # libpq URIs have no fragment, so a # after the authority is part of the password.
        invalid_pg_host = scheme in {"postgres", "postgresql"} and (
            delimiter == "#" or re.search(r"[^\w.:%\[\]-]", endpoint)
        )
        if ":" in userinfo and (mongo_fragment or invalid_pg_host):
            candidates.add(prefix)
    try:
        url = urlsplit(value)
    except ValueError:
        if "@" in rest:
            candidates.add(rest.rpartition("@")[0])
        url = urlsplit("https://example.invalid" + rest[len(authority) :])
    # Register userinfo before the host check: a malformed URL can still carry a password.
    for candidate in candidates:
        _add_userinfo(candidate, batch)
        add_pieces(candidate.partition(":")[2], batch)
    if not url.hostname:
        return
    for segment in url.path.split("/"):
        decoded = unquote_to_bytes(segment)
        if _looks_like_token(decoded.decode("ascii", "ignore")):
            _add_bytes(decoded, forms, passwords, tokens)
    for key, component in parse_qsl(url.query, errors="surrogateescape"):
        if (
            _SECRET_PARAMETER.search(key)
            or (len(component) >= 16 and not any(c.isspace() for c in component))
            or _looks_like_token(component)
        ):
            _add_bytes(
                component.encode("utf-8", errors="surrogateescape"),
                forms,
                passwords,
                tokens,
            )


def _add_userinfo(userinfo: str, batch: Registration) -> None:
    forms, passwords, tokens = batch.forms, batch.passwords, batch.tokens
    raw_user, _, raw_password = userinfo.partition(":")
    user = unquote_to_bytes(raw_user)
    password = unquote_to_bytes(raw_password)
    _add_bytes(password or user, forms, passwords, tokens)
    if password and _looks_like_token(user.decode("ascii", "ignore")):
        _add_bytes(user, forms, passwords, tokens)
    if raw_password:
        forms.add(raw_password)
    pair = user + b":" + password
    for data in {
        pair,
        unquote_to_bytes(userinfo),
        (raw_user + ":" + raw_password).encode("utf-8", errors="surrogatepass"),
        userinfo.encode("utf-8", errors="surrogatepass"),
    }:
        forms.add(base64.b64encode(data).decode("ascii"))
    try:
        latin1 = pair.decode("utf-8").encode("latin-1")
    except UnicodeError:
        return
    forms.add(base64.b64encode(latin1).decode("ascii"))


def _phrase_runs(value: str | bytes, batch: Registration) -> None:
    if isinstance(value, str):
        phrases, han = phrase_triples(value)
        batch.phrases.update(phrases)
        batch.han |= han


def _mnemonic_derivations(value: str | bytes, batch: Registration) -> None:
    """Wallet code logs what it derives from a phrase: the BIP-39 seed, the master private
    keys and the extended private key. Mask them like registered keys. Wallets such as
    bip-utils lowercase the words before they derive, so a phrase in another case also covers
    the lowercase derivation."""
    if not isinstance(value, str):
        return
    lowercase = value.lower()
    if lowercase != value:
        _mnemonic_derivations(lowercase, batch)
    seed, keys, extended = mnemonic_secrets(value)
    if seed is None:
        return
    _key_envelopes(seed, batch, whole=True)
    for key in keys:
        _key_envelopes(key, batch)
    batch.forms.update(extended)
    # A truncated xprv is matched by its key part. The shared header would match the start of
    # any other master xprv, so it is not indexed.
    batch.key_forms.update(text[MASTER_HEADER_CHARS:] for text in extended)


def _key_envelopes(value: str | bytes, batch: Registration, *, whole: bool = False) -> None:
    """Parsed key bytes in every known encoding. A 64-byte key pair also indexes its private
    half alone; with `whole`, every byte is private and only the full value is indexed."""
    raw = key_material(value)
    if raw:
        batch.passwords.add(raw)
        key_forms = key_encodings(raw) | _encoded(raw)
        batch.forms.update(key_forms)
        edges = envelope_edges(raw)
        if len(raw) == 64 and not whole:
            batch.passwords.add(raw[:32])
            key_forms = key_encodings(raw[:32]) | _encoded(raw[:32])
            batch.forms.update(key_forms)
            edges = envelope_edges(raw[:32])
        if len(raw) <= 256:
            batch.key_forms.update(key_forms)
            batch.edges.update(edges)
        elif len(raw) <= _MAX_INDEXED_ENVELOPE and (start := _rsa_private_start(raw)):
            # PEM lines, JSON service-account files and truncated locals show an RSA key
            # in pieces. Index its Base64 from the private exponent on, at the alignment
            # the PEM body uses: the header, modulus and exponent before it are public.
            body = base64.b64encode(raw).decode("ascii")
            batch.key_forms.add(body[-(-start // 3) * 4 :])
    if isinstance(value, str) and raw and len(raw) != 64 and len(value) <= 512:
        batch.key_forms.add(value)


def _der_envelope(text: str) -> bool:
    """Base64 of a DER structure, such as a key file body. Its header and public fields are
    shared with other keys, so its runs must not match on their own."""
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        return raw[:1] == b"\x30" and len(_der_items(raw, 0, len(raw))) == 1
    except (ValueError, binascii.Error):
        return False


def _der_items(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """Tag, header offset, content offset and content end of each DER item in a range."""
    items = []
    pos = start
    while pos < end:
        if pos + 2 > end:
            raise ValueError("truncated DER")
        tag, length = data[pos], data[pos + 1]
        content = pos + 2
        if length & 0x80:
            size = length & 0x7F
            if not 0 < size <= 4 or content + size > end:
                raise ValueError("unsupported DER length")
            length = int.from_bytes(data[content : content + size])
            content += size
        if content + length > end:
            raise ValueError("truncated DER")
        items.append((tag, pos, content, content + length))
        pos = content + length
    return items


def _rsa_private_start(raw: bytes) -> int | None:
    """Offset of the private exponent in a PKCS#1 or PKCS#8 RSA private key, else None."""
    try:
        ((tag, _, content, end),) = _der_items(raw, 0, len(raw))
        if tag != 0x30:
            return None
        fields = _der_items(raw, content, end)
        if len(fields) >= 3 and fields[2][0] == 0x04:  # PKCS#8 wraps PKCS#1 in an OCTET STRING
            ((tag, _, content, end),) = _der_items(raw, fields[2][2], fields[2][3])
            if tag != 0x30:
                return None
            fields = _der_items(raw, content, end)
    except ValueError:
        return None
    # RSAPrivateKey: version, modulus, publicExponent, privateExponent, primes, CRT values.
    if len(fields) < 9 or any(tag != 0x02 for tag, *_ in fields[:9]):
        return None
    return fields[3][1]


def _seed_envelopes(value: str | bytes, batch: Registration) -> None:
    _key_envelopes(value, batch, whole=True)


def _properties(value: str) -> list[tuple[str, str, str]]:
    """Each property name with its value as written and as the client decodes it, in libpq or
    semicolon-separated syntax.

    ODBC, ADO.NET, Azure and JDBC strings separate properties with semicolons. A value can be
    braced (`}}` escapes a brace) or quoted (a doubled quote escapes it) to contain one.
    """
    libpq = list(_LIBPQ_PROPERTY.finditer(value))
    # A semicolon inside a quoted libpq value does not separate properties.
    quoted = iter([m.span(2) for m in libpq if m[2].startswith("'")])
    span = next(quoted, None)
    for i, char in enumerate(value):
        while span and span[1] <= i:
            span = next(quoted, None)
        if char == ";" and not (span and span[0] <= i):
            break
    else:
        properties = []
        for match in libpq:
            name, raw = match.groups()
            text = raw[1:-1] if raw.startswith("'") and raw.endswith("'") else raw
            decoded = re.sub(r"\\([\s\S])", r"\1", text)
            properties.append((name, raw, decoded))
        return properties
    segments, start, closing, previous = [], 0, "", ""
    i = 0
    while i < len(value):
        char = value[i]
        if closing:
            if char == closing:
                if value[i + 1 : i + 2] == closing:
                    i += 2
                    continue
                closing = ""
        elif previous == "=" and char in "{'\"":
            closing = "}" if char == "{" else char
        elif char == ";":
            segments.append(value[start:i])
            start = i + 1
        if not char.isspace():
            previous = char
        i += 1
    segments.append(value[start:])
    return [
        (name.strip(), raw.strip(), _unquote_property(raw.strip()))
        for name, separator, raw in (segment.partition("=") for segment in segments)
        if separator
    ]


def _unquote_property(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == "{" and raw[-1] == "}":
        return raw[1:-1].replace("}}", "}")
    if len(raw) >= 2 and raw[0] == raw[-1] == "'":
        return re.sub(r"\\(.)", r"\1", raw[1:-1]).replace("''", "'")
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return raw[1:-1].replace('""', '"')
    return raw


def _dsn_literal(value: str | bytes, batch: Registration) -> None:
    """The whole connection string as written, without learning it as a token: most of it is
    public, so a fragment of it, such as a host and path, must not match. The credential steps
    learn the password and key properties as tokens."""
    structured = isinstance(value, str) and bool(
        _URL_SCHEME.match(value) or _JDBC.match(value) or _properties(value)
    )
    _literal(value, replace(batch, tokens=set()) if structured else batch)


def _dsn_password_pieces(value: str | bytes, batch: Registration) -> None:
    """Cut pieces of the credential properties, not of the whole string: a piece of a
    connection string can be a public endpoint such as `BlobEndpoint=http://host/account`."""
    jdbc = _JDBC.match(value) if isinstance(value, str) else None
    url = value[jdbc.end() :] if jdbc else value
    if isinstance(url, str) and _URL_SCHEME.match(url):
        try:
            parts = urlsplit(url)
            # parse_qsl decodes the query; the userinfo password is still percent-encoded.
            passwords = [unquote(parts.password or "")] + [
                secret
                for name, secret in parse_qsl(parts.query)
                if _SECRET_PROPERTY.search(re.sub(r"[\s_.\-]", "", name).lower())
            ]
        except ValueError:
            passwords = []
        for password in passwords:
            for spelling in _case_variants(password):
                _literal(spelling, batch)
    if isinstance(value, str) and not _URL_SCHEME.match(value) and not _JDBC.match(value):
        properties = _properties(value)
        if properties:
            for name, _, secret in properties:
                if secret and _SECRET_PROPERTY.search(re.sub(r"[\s_.\-]", "", name).lower()):
                    _password_pieces(secret, batch)
            return
    _password_pieces(value, batch)


def _connection_properties(value: str | bytes, batch: Registration) -> None:
    """Credential properties of libpq, ODBC, ADO.NET and JDBC strings. Host, port, database
    and user properties stay visible."""
    if not isinstance(value, str):
        return
    if jdbc := _JDBC.match(value):
        _url_parts(value[jdbc.end() :], batch)
    properties = [
        (re.sub(r"[\s_.\-]", "", name).lower(), raw, decoded)
        for name, raw, decoded in _properties(value)
    ]
    user = next((decoded for name, _, decoded in properties if name in _USER_PROPERTY), "")
    for name, raw, secret in properties:
        if not secret or not _SECRET_PROPERTY.search(name):
            continue
        _literal(secret, batch)
        for spelling in _case_variants(secret):
            _literal(spelling, batch)
        # Keep the spelling inside quotes or braces, escapes included, as the string wrote it.
        quoted = len(raw) >= 2 and raw[0] in "{'\""
        batch.forms.update(f for f in (raw, raw[1:-1] if quoted else raw) if f and f != secret)
        if user:
            _joined_pair(user, secret, batch)


def _token_variants(value: str | bytes, batch: Registration) -> None:
    """A bearer token keeps its spelling but not always its case. A JWT shares its header with
    every token from the same issuer, so only the claims and the signature identify it."""
    if not isinstance(value, str):
        return
    for part in {value.strip(), *value.split()}:
        if _JWT.fullmatch(part):
            _, claims, signature = part.split(".")
            # The whole JWT starts with a public header: never let a fragment match it.
            batch.tokens.discard(part)
            for segment in (claims + "." + signature, signature):
                _add_text(segment, batch.forms, batch.passwords, batch.tokens)
        elif len(part) >= _MIN_CASE_VARIANT and _looks_like_token(part):
            batch.forms.update(_case_variants(part))


def _joined_pair(identifier: str, secret: str, batch: Registration) -> None:
    """`identifier:secret` as written, percent-encoded and in each encoding (HTTP Basic)."""
    for pair in {
        identifier + ":" + secret,
        quote(identifier, safe="") + ":" + quote(secret, safe=""),
    }:
        encodings = {pair.encode("utf-8", errors="surrogatepass")}
        try:
            encodings.add(pair.encode("latin-1"))
        except UnicodeError:
            pass
        for data in encodings:
            batch.forms.update(_encoded(data))


def _credential_pair(value: str | bytes, batch: Registration) -> None:
    """Mask the secret half and the forms that join both halves. The identifier stays visible."""
    if not isinstance(value, str):
        return
    identifier, _, secret = value.partition(":")
    _literal(secret, batch)
    for spelling in _case_variants(secret):
        _literal(spelling, batch)
    _joined_pair(identifier, secret, batch)


GENERIC = Profile((_binary_envelopes, _literal, _password_pieces, _url_parts))
MNEMONIC = Profile((_phrase_runs, _binary_envelopes, _literal, _url_parts, _mnemonic_derivations))
KEY = Profile((_key_envelopes, _literal, _url_parts), fragments=False)
SEED = Profile((_seed_envelopes, _literal, _url_parts), fragments=False)
DSN = Profile(
    (_binary_envelopes, _dsn_literal, _dsn_password_pieces, _url_parts, _connection_properties)
)
TOKEN = Profile((_binary_envelopes, _literal, _password_pieces, _url_parts, _token_variants))
CREDENTIALS = Profile((_credential_pair,))

# Looked up along the secret's method resolution order: the most specific kind wins.
PROFILES: dict[type, Profile] = {
    SecretSeed: SEED,
    SecretKey: KEY,
    SecretMnemonic: MNEMONIC,
    SecretDSN: DSN,
    SecretToken: TOKEN,
    SecretCredentials: CREDENTIALS,
}


def profile_for(secret: object) -> Profile:
    for cls in type(secret).__mro__:
        if profile := PROFILES.get(cls):
            return profile
    return GENERIC


def add_secret(secret: SupportedSecret, batch: Registration) -> None:
    if not isinstance(secret, (SecretStr, SecretBytes, Secret)):
        raise TypeError("Expected a Pydantic secret wrapper")
    if isinstance(secret, _Guarded):
        batch.forms.update(alias for alias in _aliases(secret) if alias)
    value = secret.get_secret_value()
    if isinstance(value, AnyUrl):
        value = str(value)
    if not isinstance(value, (str, bytes)):
        raise TypeError("Register an explicit text or bytes representation for this secret")
    profile_for(secret).apply(value, batch)
