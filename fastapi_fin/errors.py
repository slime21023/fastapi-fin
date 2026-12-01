"""Public contract composition and integration errors."""

from collections.abc import Sequence
from typing import Self


class FastAPIFinError(Exception):
    """Base class for all FastAPI-Fin errors."""


class DefinitionError(FastAPIFinError):
    """Raised when a definition contains an invalid value."""


class AssemblyError(FastAPIFinError):
    """Raised when modules cannot form a valid dependency graph."""

    def __init__(self, message: str, *, errors: Sequence[str] = ()) -> None:
        """Store a primary message together with collected validation errors.

        Args:
            message: Human-readable summary message for the exception.
            errors: Individual validation messages; defaults to ``(message,)``.
        """
        self._errors = tuple(errors) if errors else (message,)
        super().__init__(message)

    @property
    def errors(self) -> tuple[str, ...]:
        """Individual assembly error messages collected before failing."""
        return self._errors

    @classmethod
    def from_errors(cls, errors: Sequence[str]) -> Self:
        """Build an ``AssemblyError`` from one or more validation messages.

        Args:
            errors: Non-empty sequence of individual validation error strings.

        Returns:
            An ``AssemblyError`` carrying all messages in ``errors``.

        Raises:
            ValueError: If ``errors`` is empty.
        """
        items = tuple(errors)
        if not items:
            raise ValueError("AssemblyError.from_errors requires at least one error")
        if len(items) == 1:
            return cls(items[0], errors=items)
        summary = "\n".join(f"- {item}" for item in items)
        return cls(f"found {len(items)} assembly errors:\n{summary}", errors=items)


class AdapterError(FastAPIFinError):
    """Raised when FastAPI boundary configuration is invalid."""


__all__ = [
    "AdapterError",
    "AssemblyError",
    "DefinitionError",
    "FastAPIFinError",
]
