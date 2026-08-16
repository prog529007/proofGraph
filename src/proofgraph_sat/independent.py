"""Independent DIMACS/model replay for the isolated SAT incubator.

This module does not import or execute :mod:`proofgraph_sat.dimacs` or
:mod:`proofgraph_sat.sat`.  It shares only semantics-free resource-limit
records and the strict SAT-model wire decoder.  It separately parses the raw
formula, recomputes its digest, checks completeness, and evaluates every
clause.  Acceptance here is local certificate evidence and grants no
ProofGraph claim authority.
"""

from __future__ import annotations

import hashlib
import re

from .errors import SATDimacsError, SATModelError, SATSafetyLimitError
from .models import SATModelCertificate
from .wire import (
    CanonicalJSONLimits,
    DEFAULT_DIMACS_LIMITS,
    DEFAULT_JSON_LIMITS,
    DimacsLimits,
    require_dimacs_limits,
)


_HEADER_RE = re.compile(r"\Ap cnf (0|[1-9][0-9]*) (0|[1-9][0-9]*)\Z")
_CLAUSE_RE = re.compile(r"\A(?:-?[1-9][0-9]* )*0\Z")


def _bounded_number(token: str, maximum: int, label: str) -> int:
    maximum_text = str(maximum)
    if len(token) > len(maximum_text) or (
        len(token) == len(maximum_text) and token > maximum_text
    ):
        raise SATSafetyLimitError(f"{label} exceeds safety limit {maximum}")
    return int(token)


def _parse(
    payload: bytes, limits: DimacsLimits
) -> tuple[int, tuple[tuple[int, ...], ...]]:
    """Parse strict DIMACS using an implementation independent of the primary."""

    checked = require_dimacs_limits(limits)
    if type(payload) is not bytes:
        raise SATDimacsError("independent formula payload must be exactly bytes")
    if len(payload) > checked.max_bytes:
        raise SATSafetyLimitError("independent DIMACS byte limit exceeded")
    if not payload or payload[-1:] != b"\n" or payload[-2:] == b"\n\n":
        raise SATDimacsError("independent DIMACS requires exactly one final LF")
    if any(forbidden in payload for forbidden in (b"\r", b"\t", b"\x00")):
        raise SATDimacsError("independent DIMACS forbids CR, tab, and NUL")
    newline_count = 0
    line_byte_count = 0
    for byte in payload:
        if byte == 10:
            newline_count += 1
            if newline_count > checked.max_clauses + 1:
                raise SATSafetyLimitError(
                    "independent DIMACS clause-line limit exceeded"
                )
            if line_byte_count == 0:
                raise SATDimacsError("independent DIMACS forbids blank lines")
            line_byte_count = 0
        else:
            line_byte_count += 1
            if line_byte_count > checked.max_line_bytes:
                raise SATSafetyLimitError(
                    "independent DIMACS line-byte limit exceeded"
                )
    try:
        text = payload.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise SATDimacsError("independent DIMACS requires ASCII") from exc

    logical_lines = text[:-1].split("\n")
    if any(not line for line in logical_lines):
        raise SATDimacsError("independent DIMACS forbids blank lines")
    header_match = _HEADER_RE.fullmatch(logical_lines[0])
    if header_match is None:
        raise SATDimacsError("independent DIMACS header is non-canonical")
    variable_count = _bounded_number(
        header_match.group(1), checked.max_variables, "variable count"
    )
    declared_clauses = _bounded_number(
        header_match.group(2), checked.max_clauses, "clause count"
    )
    clause_lines = logical_lines[1:]
    if len(clause_lines) != declared_clauses:
        raise SATDimacsError("independent DIMACS clause count mismatch")

    result: list[tuple[int, ...]] = []
    literal_total = 0
    for clause_id, line in enumerate(clause_lines, start=1):
        if _CLAUSE_RE.fullmatch(line) is None:
            raise SATDimacsError(
                f"independent DIMACS clause {clause_id} is non-canonical"
            )
        width = line.count(" ")
        if width > checked.max_clause_width:
            raise SATSafetyLimitError("independent DIMACS clause-width limit exceeded")
        literal_total += width
        if literal_total > checked.max_total_literals:
            raise SATSafetyLimitError("independent DIMACS literal limit exceeded")
        tokens = line.split(" ")[:-1]
        clause: list[int] = []
        observed: set[int] = set()
        for token in tokens:
            unsigned = token[1:] if token[0] == "-" else token
            magnitude = _bounded_number(
                unsigned, checked.max_variables, f"clause {clause_id} literal"
            )
            if magnitude > variable_count:
                raise SATDimacsError(
                    f"independent DIMACS clause {clause_id} literal is outside "
                    "the declared variable range"
                )
            literal = -magnitude if token[0] == "-" else magnitude
            if literal in observed:
                raise SATDimacsError(
                    f"independent DIMACS clause {clause_id} repeats a literal"
                )
            if -literal in observed:
                raise SATDimacsError(
                    f"independent DIMACS clause {clause_id} has complements"
                )
            observed.add(literal)
            clause.append(literal)
        result.append(tuple(clause))
    return variable_count, tuple(result)


def _evaluate(
    variable_count: int,
    clauses: tuple[tuple[int, ...], ...],
    values: str,
) -> bool:
    if type(values) is not str:
        raise SATModelError("independent assignment must be exactly a string")
    if len(values) != variable_count:
        raise SATModelError("independent assignment must be complete")
    for bit in values:
        if bit != "0" and bit != "1":
            raise SATModelError("independent assignment contains a non-bit")
    for clause in clauses:
        clause_true = False
        for literal in clause:
            assigned = values[(literal if literal > 0 else -literal) - 1]
            if (literal > 0 and assigned == "1") or (
                literal < 0 and assigned == "0"
            ):
                clause_true = True
                break
        if not clause_true:
            return False
    return True


def independent_evaluate_assignment(
    formula_payload: bytes,
    values: str,
    *,
    limits: DimacsLimits = DEFAULT_DIMACS_LIMITS,
) -> bool:
    """Strictly parse and evaluate through the independent implementation."""

    if type(formula_payload) is not bytes:
        raise SATDimacsError("independent formula payload must be exactly bytes")
    if type(values) is not str:
        raise SATModelError("independent assignment must be exactly a string")
    variable_count, clauses = _parse(formula_payload, limits)
    return _evaluate(variable_count, clauses, values)


def independent_verify_sat_model_certificate(
    formula_payload: bytes,
    certificate_payload: bytes,
    *,
    dimacs_limits: DimacsLimits = DEFAULT_DIMACS_LIMITS,
    json_limits: CanonicalJSONLimits = DEFAULT_JSON_LIMITS,
) -> bool:
    """Replay a model without importing the primary parser or evaluator."""

    if type(formula_payload) is not bytes:
        raise SATDimacsError("independent formula payload must be exactly bytes")
    if type(certificate_payload) is not bytes:
        raise SATModelError("independent certificate payload must be exactly bytes")
    variable_count, clauses = _parse(formula_payload, dimacs_limits)
    # Sharing ends after this strict, semantics-free wire/model decode.
    certificate = SATModelCertificate.from_bytes(
        certificate_payload, limits=json_limits
    )
    digest = f"sha256:{hashlib.sha256(formula_payload).hexdigest()}"
    if certificate.formula_payload_digest != digest:
        return False
    if certificate.variable_count != variable_count:
        return False
    return _evaluate(variable_count, clauses, certificate.values)


__all__ = [
    "independent_evaluate_assignment",
    "independent_verify_sat_model_certificate",
]
