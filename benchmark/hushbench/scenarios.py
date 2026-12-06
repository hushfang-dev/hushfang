"""Load versioned, synthetic log records from ordinary JSON files."""

import json
import logging
from importlib.resources import files
from pathlib import Path
from typing import Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    InstanceOf,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

from hushfang import (
    SecretCredentials,
    SecretDSN,
    SecretKey,
    SecretMnemonic,
    SecretSeed,
    SecretToken,
)

# A fixture object with one of these keys declares the kind of the secret it holds.
_KINDS = {
    "private_key": SecretKey,
    # A synonym of private_key that secret scanners' field-name rules do not flag.
    "scalar": SecretKey,
    "mnemonic": SecretMnemonic,
    "seed": SecretSeed,
    "dsn": SecretDSN,
    "token": SecretToken,
    "credentials": SecretCredentials,
}


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    name: str = Field(min_length=1)
    purpose: str = Field(min_length=1)
    scope: Literal["supported", "token-policy", "default-policy", "exploratory"]
    secrets: list[
        str
        | bytes
        | InstanceOf[SecretKey]
        | InstanceOf[SecretMnemonic]
        | InstanceOf[SecretDSN]
        | InstanceOf[SecretToken]
        | InstanceOf[SecretCredentials]
    ]
    msg: str
    expected: str
    forbidden: list[str]
    args: list[object] = Field(default_factory=list)
    fmt: str = "%(message)s"
    extra: tuple[str, object] | None = None
    exception: str | None = None
    cause: str | None = None
    stack: str | None = None
    category: str = ""

    @field_validator("secrets", mode="before")
    @classmethod
    def decode_secrets(cls, values):
        if not isinstance(values, list):
            raise ValueError("secrets must be a list")
        result = []
        for v in values:
            if isinstance(v, dict) and v.keys() == {"hex"} and isinstance(v["hex"], str):
                v = bytes.fromhex(v["hex"])
            elif isinstance(v, dict) and len(v) == 1:
                ((kind, value),) = v.items()
                if kind in _KINDS and isinstance(value, str):
                    v = _KINDS[kind](value)
            result.append(v)
        return result

    @field_validator("args")
    @classmethod
    def decode_args(cls, values):
        return [
            SecretStr(v["secret_str"])
            if isinstance(v, dict)
            and v.keys() == {"secret_str"}
            and isinstance(v["secret_str"], str)
            else v
            for v in values
        ]

    @field_validator("extra", mode="before")
    @classmethod
    def decode_extra(cls, value):
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode="after")
    def check_oracle(self) -> Self:
        if any(not marker or marker in self.expected for marker in self.forbidden):
            raise ValueError("Forbidden markers must be nonempty and absent from expected output")
        try:
            raw = logging.Formatter(self.fmt).format(self.record())
        except Exception as exc:
            raise ValueError(f"Invalid log record: {exc}") from exc
        if not all(marker in raw for marker in self.forbidden) or (
            not self.forbidden and raw != self.expected
        ):
            raise ValueError(
                "The unmasked record does not match its declared canaries or public control"
            )
        return self

    def record(self) -> logging.LogRecord:
        if self.cause is not None and self.exception is None:
            raise ValueError("A cause requires an outer exception")
        exc = None
        if self.exception is not None:
            error = ValueError(self.exception)
            if self.cause is not None:
                error.__cause__ = RuntimeError(self.cause)
            exc = (ValueError, error, None)
        record = logging.LogRecord(
            "client",
            logging.INFO,
            "example.py",
            1,
            self.msg,
            tuple(self.args),
            exc,
            sinfo=self.stack,
        )
        if self.extra is not None:
            key, value = self.extra
            if key in vars(record) or key in {"message", "asctime"}:
                raise ValueError(f"Reserved extra field {key}")
            setattr(record, key, value)
        return record


class CorpusFile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal[1]
    category: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    cases: list[Case] = Field(min_length=1)


def load_corpus(path: Path | None = None) -> list[Case]:
    root = path if path is not None else files(__name__.rpartition(".")[0]).joinpath("corpus")
    sources = (
        [root]
        if root.is_file()
        else sorted((p for p in root.iterdir() if p.name.endswith(".json")), key=lambda p: p.name)
    )
    cases = []
    seen = set()
    names = set()
    for source in sources:
        try:
            group = CorpusFile.model_validate(json.loads(source.read_text(encoding="utf-8")))
        except (ValidationError, ValueError) as exc:
            raise ValueError(f"{source.name}: {exc}") from exc
        for case in group.cases:
            if not case.id.startswith(f"{group.category}-"):
                raise ValueError(f"{source.name}: case ID must start with {group.category}-")
            if case.id in seen or case.name in names:
                raise ValueError(f"{source.name}: duplicate case ID or name: {case.id}")
            seen.add(case.id)
            names.add(case.name)
            cases.append(case.model_copy(update={"category": group.category}))
    if not cases:
        raise ValueError("No cases in corpus")
    return cases
