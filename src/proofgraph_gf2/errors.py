"""Errors raised by the isolated GF(2) calibration domain."""

from __future__ import annotations


class GF2Error(ValueError):
    """Base class for GF(2) calibration failures."""


class GF2SchemaError(GF2Error):
    """A GF(2) wire value is malformed or exceeds its closed bounds."""


class GF2GenerationError(GF2Error):
    """The deterministic known-answer generator could not produce its batch."""


__all__ = ["GF2Error", "GF2GenerationError", "GF2SchemaError"]
