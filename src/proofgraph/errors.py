"""Fail-closed exception hierarchy for the ProofGraph runtime."""

from __future__ import annotations


class ProofGraphError(Exception):
    """Base class for errors that are safe to expose as diagnostics."""


class SchemaError(ProofGraphError, ValueError):
    """A value does not conform to its versioned record schema."""


class DigestError(ProofGraphError, ValueError):
    """A digest is malformed or does not identify the supplied bytes."""


class IntegrityError(ProofGraphError):
    """Immutable persisted state failed an integrity check."""


class ConflictError(ProofGraphError):
    """An append would conflict with already persisted immutable state."""


class PolicyError(ProofGraphError):
    """An action is not eligible under the frozen acceptance policy."""


class IsolationError(ProofGraphError):
    """The executor cannot enforce the requested isolation policy."""


class ClosureError(ProofGraphError):
    """A proposed mathematical claim closure is invalid or ineligible."""

