"""Primary producer-neutral replay of complete SAT model certificates.

Passing this local check grants no ProofGraph claim authority.  The genuinely
separate implementation is in :mod:`proofgraph_sat.independent`, which does
not import this module or the primary DIMACS module.
"""

from __future__ import annotations

from .dimacs import (
    DEFAULT_DIMACS_LIMITS,
    CanonicalDimacsCNF,
    DimacsLimits,
    parse_dimacs_cnf,
)
from .errors import SATDimacsError, SATModelError
from .models import SATModelCertificate
from .wire import CanonicalJSONLimits, DEFAULT_JSON_LIMITS


def _primary_values(values: str, variable_count: int) -> None:
    if type(values) is not str:
        raise SATModelError("assignment values must be exactly a string")
    if len(values) != variable_count:
        raise SATModelError("assignment must be complete and have exact length")
    if any(bit not in "01" for bit in values):
        raise SATModelError("assignment values may contain only '0' and '1'")


def _primary_evaluate_parsed(
    formula: CanonicalDimacsCNF, values: str
) -> bool:
    if type(formula) is not CanonicalDimacsCNF:
        raise SATDimacsError("formula must be exactly CanonicalDimacsCNF")
    _primary_values(values, formula.variable_count)
    for clause in formula.clauses:
        satisfied = False
        for literal in clause:
            bit_is_true = values[abs(literal) - 1] == "1"
            if bit_is_true == (literal > 0):
                satisfied = True
                break
        if not satisfied:
            return False
    return True


def evaluate_assignment(
    formula_payload: bytes,
    values: str,
    *,
    limits: DimacsLimits = DEFAULT_DIMACS_LIMITS,
) -> bool:
    """Strictly parse and evaluate one complete assignment (primary path)."""

    if type(formula_payload) is not bytes:
        raise SATDimacsError("formula payload must be exactly bytes")
    if type(values) is not str:
        raise SATModelError("assignment values must be exactly a string")
    formula = parse_dimacs_cnf(formula_payload, limits=limits)
    return _primary_evaluate_parsed(formula, values)


def verify_sat_model_certificate(
    formula_payload: bytes,
    certificate_payload: bytes,
    *,
    dimacs_limits: DimacsLimits = DEFAULT_DIMACS_LIMITS,
    json_limits: CanonicalJSONLimits = DEFAULT_JSON_LIMITS,
) -> bool:
    """Replay a complete model against the exact formula (primary path)."""

    if type(formula_payload) is not bytes:
        raise SATDimacsError("formula payload must be exactly bytes")
    if type(certificate_payload) is not bytes:
        raise SATModelError("certificate payload must be exactly bytes")
    formula = parse_dimacs_cnf(formula_payload, limits=dimacs_limits)
    certificate = SATModelCertificate.from_bytes(
        certificate_payload, limits=json_limits
    )
    if certificate.formula_payload_digest != formula.payload_digest:
        return False
    if certificate.variable_count != formula.variable_count:
        return False
    return _primary_evaluate_parsed(formula, certificate.values)


__all__ = [
    "evaluate_assignment",
    "verify_sat_model_certificate",
]
