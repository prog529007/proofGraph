"""Typed failures for the isolated SAT/LRAT receipt calibration domain."""


class SATReceiptError(ValueError):
    """Base class for rejected receipt-calibration input."""


class SATReceiptSchemaError(SATReceiptError):
    """Raised when a receipt-calibration value is malformed or inexact."""


__all__ = ["SATReceiptError", "SATReceiptSchemaError"]
