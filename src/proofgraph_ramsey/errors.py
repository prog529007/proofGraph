"""Errors raised at the boundary of the incubating Ramsey calibration pack."""


class RamseyError(ValueError):
    """Base class for Ramsey-pack validation failures."""


class RamseySchemaError(RamseyError):
    """Raised when a Ramsey wire value is malformed or non-canonical."""


class RamseySafetyLimitError(RamseyError):
    """Raised before a bounded operation would exceed its declared scope."""


__all__ = ["RamseyError", "RamseySafetyLimitError", "RamseySchemaError"]
