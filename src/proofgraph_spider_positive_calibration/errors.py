"""Typed failures for the isolated exact-positive spider calibration."""

from __future__ import annotations

from proofgraph_sat.errors import SATSchemaError


class SpiderPositiveCalibrationSchemaError(SATSchemaError):
    """An exact-positive calibration adapter value is malformed or inexact."""


__all__ = ["SpiderPositiveCalibrationSchemaError"]
