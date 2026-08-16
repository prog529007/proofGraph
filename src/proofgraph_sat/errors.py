"""Typed failures for the isolated SAT evidence adapter."""


class SATError(ValueError):
    """Base class for rejected SAT-adapter input."""


class SATSchemaError(SATError):
    """Raised when a SAT wire value is malformed or non-canonical."""


class SATDimacsError(SATSchemaError):
    """Raised when canonical DIMACS input violates its exact wire profile."""


class SATModelError(SATSchemaError):
    """Raised when a SAT model certificate violates its exact schema."""


class SATSafetyLimitError(SATError):
    """Raised before parsing would cross an explicit positive resource cap."""


__all__ = [
    "SATDimacsError",
    "SATError",
    "SATModelError",
    "SATSafetyLimitError",
    "SATSchemaError",
]
