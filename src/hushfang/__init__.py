"""Value-based redaction for text log handlers."""

from .boundaries import (
    RedactedError,
    RedactedValidationError,
    SecretModel,
    revealing,
    sanitize_exception,
    validate_model,
)
from .registry import RedactingFormatter, SecretRegistry
from .streams import RedactingStream, redact_std_streams
from .structure import reveal_structure
from .types import (
    SecretBinary,
    SecretCredentials,
    SecretDSN,
    SecretKey,
    SecretMnemonic,
    SecretSeed,
    SecretText,
    SecretToken,
    SecretURL,
)

__all__ = [
    "RedactedError",
    "RedactedValidationError",
    "SecretModel",
    "revealing",
    "reveal_structure",
    "sanitize_exception",
    "validate_model",
    "SecretText",
    "SecretSeed",
    "SecretBinary",
    "SecretURL",
    "SecretDSN",
    "SecretToken",
    "SecretCredentials",
    "RedactingFormatter",
    "RedactingStream",
    "redact_std_streams",
    "SecretRegistry",
    "SecretKey",
    "SecretMnemonic",
]
