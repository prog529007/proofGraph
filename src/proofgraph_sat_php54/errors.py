"""Typed failures for the isolated PHP(5,4) SAT domain."""

from __future__ import annotations


class PHP54Error(ValueError):
    """Base class for failures at the PHP(5,4) domain boundary."""


class PHP54SchemaError(PHP54Error):
    """A PHP(5,4) scope or raw-LRAT wire value is malformed."""


class PHP54SafetyLimitError(PHP54Error):
    """A PHP(5,4) raw-LRAT candidate crossed an explicit bound."""


__all__ = ["PHP54Error", "PHP54SafetyLimitError", "PHP54SchemaError"]
