"""Pydantic-compatible credentials with deliberately narrow display and serialization behavior."""

from __future__ import annotations

import hmac
from collections.abc import Iterable
from typing import Any, ClassVar, Generic, Self, SupportsIndex, TypeVar
from urllib.parse import urlsplit

from pydantic import GetJsonSchemaHandler, Secret, SecretBytes, SecretStr
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import CoreSchema

_T = TypeVar("_T", str, bytes, str | bytes)


class _Guarded(Generic[_T]):
    __slots__ = ("__payload",)
    _accept: ClassVar[tuple[type, ...]] = (str, bytes)

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if cls.__dict__.get("__slots__") != ():
            raise TypeError("Guarded credential subclasses require empty slots")
        if any(
            not issubclass(base, _Guarded) and base not in (SecretStr, SecretBytes, Secret)
            for base in cls.__bases__
        ):
            raise TypeError("Guarded credentials cannot inherit unrelated mixins")

    def __init__(self, value: _T | _Guarded[_T], *, aliases: Iterable[str] = ()) -> None:
        try:
            _payload.__get__(self)
        except AttributeError:
            pass
        else:
            raise TypeError("A credential cannot be reinitialized")
        if isinstance(aliases, (str, bytes)):
            raise TypeError("Pass an iterable of text aliases")
        forms = tuple(aliases)
        if isinstance(value, _Guarded):
            forms = (*_aliases(value), *forms)
            value = value.get_secret_value()
        if not isinstance(value, self._accept) or not all(isinstance(f, str) for f in forms):
            raise TypeError("Unsupported credential or alias type")
        if any(
            0xD800 <= ord(c) <= 0xDFFF for v in (value, *forms) if isinstance(v, str) for c in v
        ):
            raise ValueError("Credential text must be valid Unicode")
        _payload.__set__(self, (value, forms))

    def get_secret_value(self) -> _T:
        return _payload.__get__(self)[0]

    @property
    def _secret_value(self) -> Any:
        raise AttributeError("Use the explicit credential accessor")

    def __getattribute__(self, name: str) -> Any:
        if name in {"__dict__", "_secret_value", "_Guarded__payload"}:
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("Credentials are immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("Credentials are immutable")

    def __str__(self) -> str:
        return "**********"

    def __repr__(self) -> str:
        return f"{type(self).__name__}({str(self)!r})"

    def __format__(self, spec: str) -> str:
        return str(self)

    def __bool__(self) -> bool:
        return bool(self.get_secret_value())

    def __len__(self) -> int:
        raise TypeError("Credential lengths are hidden")

    def __hash__(self) -> int:
        return hash(self.get_secret_value())

    def __eq__(self, other: object) -> bool:
        left = self.get_secret_value()
        right = other.get_secret_value() if isinstance(other, _Guarded) else other
        if isinstance(left, str) and isinstance(right, str):
            return hmac.compare_digest(left.encode(), right.encode("utf-8", "surrogatepass"))
        return (
            isinstance(left, bytes)
            and isinstance(right, bytes)
            and hmac.compare_digest(left, right)
        )

    def __copy__(self) -> Self:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Self:
        return self

    def __getstate__(self) -> None:
        return None

    def __reduce__(self):
        raise TypeError("Credentials cannot be pickled")

    def __reduce_ex__(self, protocol: SupportsIndex):
        raise TypeError("Credentials cannot be pickled")

    @classmethod
    def __get_pydantic_json_schema__(
        cls, schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        result = handler(schema)
        result.update(format="password", writeOnly=True)
        return result


def _reject_implicit_access(*args: Any, **kwargs: Any) -> Any:
    raise TypeError("This operation is unavailable on a guarded credential")


def _guard_object_protocol(cls: type, base: type = object) -> None:
    # New Python releases can introduce object-level serializers. Review them before opting in.
    allowed = {
        "__class__",
        "__dir__",
        "__ge__",
        "__gt__",
        "__le__",
        "__lt__",
        "__ne__",
        "__new__",
        "__sizeof__",
        "__subclasshook__",
    }
    for name, method in vars(base).items():
        if name.startswith("__") and name.endswith("__") and callable(method):
            if name not in allowed and name not in vars(cls):
                setattr(cls, name, _reject_implicit_access)


_guard_object_protocol(_Guarded)


# Keep the slot descriptor for intentional access, outside the attributes inspected by serializers.
_payload: Any = vars(_Guarded)["_Guarded__payload"]
delattr(_Guarded, "_Guarded__payload")


def _aliases(value: _Guarded) -> tuple[str, ...]:
    return _payload.__get__(value)[1]


class SecretText(_Guarded[str], SecretStr):  # ty: ignore[incompatible-property-override]  # Hide Pydantic’s writable private storage.
    __slots__ = ()
    _accept = (str,)


class SecretBinary(_Guarded[bytes], SecretBytes):  # ty: ignore[incompatible-property-override]  # Hide Pydantic’s writable private storage.
    __slots__ = ()
    _accept = (bytes,)


class SecretKey(_Guarded[str | bytes], Secret[str | bytes]):  # ty: ignore[incompatible-property-override]  # Hide Pydantic’s writable private storage.
    """Private binary or text key material in a known external representation."""

    __slots__ = ()


def _options(value: _Guarded) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The passphrases and extra derivation paths given with a seed or a recovery phrase."""
    payload = _payload.__get__(value)
    return payload[2] if len(payload) > 2 else ((), ())


def _set_options(
    credential: _Guarded,
    value: object,
    passphrases: tuple[str, ...],
    paths: Iterable[str],
) -> None:
    from .crypto import parse_path

    if isinstance(paths, (str, bytes)):
        raise TypeError("Pass an iterable of derivation paths")
    extra = tuple(paths)
    if not all(isinstance(path, str) for path in extra):
        raise TypeError("Derivation paths are text, such as m/44'/60'/0'/0/0")
    for path in extra:
        parse_path(path)
    if isinstance(value, _Guarded):
        inherited_phrases, inherited_paths = _options(value)
        passphrases, extra = (*inherited_phrases, *passphrases), (*inherited_paths, *extra)
    secret, forms = _payload.__get__(credential)[:2]
    _payload.__set__(credential, (secret, forms, (passphrases, extra)))


class SecretSeed(SecretKey):
    """All bytes of a seed are sensitive, including both halves of a BIP-39 seed.

    The master keys and the child keys on common wallet paths are masked too. Pass `paths`
    to add the derivation paths your code uses, such as `m/44'/60'/0'/0/7`.
    """

    __slots__ = ()

    def __init__(
        self,
        value: str | bytes | SecretKey,
        *,
        paths: Iterable[str] = (),
        aliases: Iterable[str] = (),
    ) -> None:
        super().__init__(value, aliases=aliases)
        _set_options(self, value, (), paths)


class SecretMnemonic(SecretText):
    """A recovery phrase whose consecutive words may appear separately in a log.

    Its entropy, BIP-39 seed, master keys and child keys on common wallet paths are masked
    too. Pass the `passphrase` your wallet adds to the phrase, and `paths` for other
    derivation paths your code uses.
    """

    __slots__ = ()

    def __init__(
        self,
        value: str | SecretText,
        *,
        passphrase: str | SecretStr | None = None,
        paths: Iterable[str] = (),
        aliases: Iterable[str] = (),
    ) -> None:
        super().__init__(value, aliases=aliases)
        if isinstance(passphrase, SecretStr):
            passphrase = passphrase.get_secret_value()
        if passphrase is not None and not isinstance(passphrase, str):
            raise TypeError("The passphrase is text")
        _set_options(self, value, (passphrase,) if passphrase else (), paths)


class SecretURL(SecretText):
    """A guarded URL that displays only a parsed URL origin."""

    __slots__ = ()

    def __str__(self) -> str:
        raw = self.get_secret_value()
        try:
            url = urlsplit(raw)
            host, port = url.hostname, url.port
            if (
                not url.scheme
                or not host
                or "@" in url.path + url.query + url.fragment
                or "\\" in url.netloc
                or any(char.isspace() or ord(char) < 32 for char in raw)
            ):
                return "**********"
            if ":" in host:
                host = f"[{host}]"
            return f"{url.scheme}://{host}" + (f":{port}" if port is not None else "")
        except ValueError:
            return "**********"


class SecretDSN(SecretURL):
    """A connection string as a URL or as properties (libpq, ODBC, ADO.NET, JDBC).

    Credential properties such as `password`, `Pwd` or `AccountKey` are masked in every
    spelling. Host, port, database and user properties stay visible.
    """

    __slots__ = ()


class SecretToken(SecretText):
    """A bearer credential: an API key with a vendor prefix, an OAuth token or a JWT.

    A long token is also masked after a change of case. A JWT is recognized by its claims and
    signature, so a header shared by every token from one issuer stays visible.
    """

    __slots__ = ()


class SecretCredentials(SecretText):
    """A public identifier and its secret, written as `identifier:secret`.

    Use it for a user name and password, or an access key ID and secret access key. The secret
    and the joined pair (as in HTTP Basic authentication) are masked. The identifier is not.
    """

    __slots__ = ()

    def __init__(self, value: str | SecretText, *, aliases: Iterable[str] = ()) -> None:
        raw = value.get_secret_value() if isinstance(value, _Guarded) else value
        if isinstance(raw, str) and not raw.partition(":")[2]:
            raise ValueError("Credentials require the form identifier:secret")
        super().__init__(value, aliases=aliases)

    @classmethod
    def from_pair(cls, identifier: str, secret: str | SecretText) -> Self:
        if not isinstance(identifier, str) or ":" in identifier:
            raise ValueError("The identifier must be text without a colon")
        raw = secret.get_secret_value() if isinstance(secret, _Guarded) else secret
        if not isinstance(raw, str):
            raise TypeError("Unsupported credential or alias type")
        return cls(f"{identifier}:{raw}")

    @property
    def identifier(self) -> str:
        """The public half. It is not masked."""
        return self.get_secret_value().partition(":")[0]

    def __str__(self) -> str:
        return f"{self.identifier}:**********"
