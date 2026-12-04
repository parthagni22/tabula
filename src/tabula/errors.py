"""Errors raised by Tabula.

Every error carries a short machine-readable ``code``. Messages never contain
personal data: they name ids, counts and entity types, never values.
"""

from __future__ import annotations

from typing import Any


class TabulaError(Exception):
    """Base class. ``str(err)`` is ``"[CODE] message"``."""

    code = "TABULA_ERROR"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(f"[{self.code}] {message}")
        self.message = message
        self.details = details or {}


class InvalidInputError(TabulaError):
    code = "INVALID_INPUT"


class NotFoundError(TabulaError):
    code = "NOT_FOUND"


class DisabledError(TabulaError):
    """A tool that exposes or destroys data was called while switched off."""

    code = "DISABLED"


class ManifestMismatchError(TabulaError):
    """``forget`` was confirmed against a preview that is no longer current."""

    code = "MANIFEST_MISMATCH"


class KeyMaterialError(TabulaError):
    """Root key missing, malformed, or not the key this store was created with."""

    code = "KEY_ERROR"


class IntegrityError(TabulaError):
    """Audit chain, receipt or ciphertext failed verification."""

    code = "INTEGRITY_ERROR"


class AccessDeniedError(TabulaError):
    code = "ACCESS_DENIED"
