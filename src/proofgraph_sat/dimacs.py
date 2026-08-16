"""Canonical ``strict-dimacs-cnf-v1`` parsing and identity.

Clause order and literal order are data.  The parser never sorts, deduplicates,
or otherwise repairs an input formula because initial LRAT identifiers depend
on the exact line order.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import SATDimacsError, SATSafetyLimitError
from .wire import (
    DEFAULT_DIMACS_LIMITS,
    DimacsLimits,
    require_dimacs_limits,
    sha256_digest,
)


DIMACS_WIRE_PROFILE = "strict-dimacs-cnf-v1"
CANONICAL_DIMACS_KIND = "proofgraph.sat/CanonicalDimacsCNF@1"


def _bounded_decimal(
    token: bytes, *, maximum: int, label: str, allow_zero: bool
) -> int:
    if not token or any(byte < 48 or byte > 57 for byte in token):
        raise SATDimacsError(f"{label}: expected unsigned decimal digits")
    if len(token) > 1 and token[0] == 48:
        raise SATDimacsError(f"{label}: leading zeroes are forbidden")
    if token == b"0" and not allow_zero:
        raise SATDimacsError(f"{label}: zero is forbidden")
    maximum_token = str(maximum).encode("ascii")
    if len(token) > len(maximum_token) or (
        len(token) == len(maximum_token) and token > maximum_token
    ):
        raise SATSafetyLimitError(f"{label}: exceeds safety limit {maximum}")
    return int(token)


def _precheck_lines(payload: bytes, limits: DimacsLimits) -> int:
    if type(payload) is not bytes:
        raise SATDimacsError("DIMACS payload must be exactly bytes")
    if len(payload) > limits.max_bytes:
        raise SATSafetyLimitError(
            f"DIMACS payload exceeds byte limit {limits.max_bytes}"
        )
    if not payload:
        raise SATDimacsError("DIMACS payload must not be empty")
    if not payload.endswith(b"\n"):
        raise SATDimacsError("DIMACS payload must end in exactly one LF")
    if len(payload) >= 2 and payload[-2:] == b"\n\n":
        raise SATDimacsError("DIMACS payload must end in exactly one LF")
    if b"\r" in payload or b"\t" in payload or b"\x00" in payload:
        raise SATDimacsError("DIMACS forbids CR, tab, and NUL bytes")
    if any(byte > 0x7F for byte in payload):
        raise SATDimacsError("DIMACS payload must be ASCII")

    newline_count = payload.count(b"\n")
    if newline_count > limits.max_clauses + 1:
        raise SATSafetyLimitError(
            f"DIMACS has more than {limits.max_clauses} clause lines"
        )

    line_length = 0
    for byte in payload:
        if byte == 10:
            if line_length == 0:
                raise SATDimacsError("DIMACS blank lines are forbidden")
            line_length = 0
        else:
            line_length += 1
            if line_length > limits.max_line_bytes:
                raise SATSafetyLimitError(
                    f"DIMACS line exceeds byte limit {limits.max_line_bytes}"
                )
    return newline_count


def _parse_parts(
    payload: bytes, limits: DimacsLimits
) -> tuple[int, tuple[tuple[int, ...], ...]]:
    line_count = _precheck_lines(payload, limits)
    lines = payload[:-1].split(b"\n")
    if line_count != len(lines):
        raise SATDimacsError("DIMACS line accounting is inconsistent")

    header = lines[0]
    header_fields = header.split(b" ")
    if (
        len(header_fields) != 4
        or header_fields[0] != b"p"
        or header_fields[1] != b"cnf"
        or any(not field for field in header_fields)
        or b" ".join(header_fields) != header
    ):
        raise SATDimacsError("first line must be exactly 'p cnf V C'")
    variable_count = _bounded_decimal(
        header_fields[2],
        maximum=limits.max_variables,
        label="DIMACS variable count",
        allow_zero=True,
    )
    clause_count = _bounded_decimal(
        header_fields[3],
        maximum=limits.max_clauses,
        label="DIMACS clause count",
        allow_zero=True,
    )
    if len(lines) - 1 != clause_count:
        raise SATDimacsError(
            "DIMACS header clause count does not equal the number of clause lines"
        )

    clauses: list[tuple[int, ...]] = []
    total_literals = 0
    for clause_index, line in enumerate(lines[1:], start=1):
        if line.startswith(b" ") or line.endswith(b" ") or b"  " in line:
            raise SATDimacsError(
                f"DIMACS clause {clause_index}: spaces must be single and internal"
            )
        # In the canonical grammar, every literal contributes one space before
        # the final 0.  Bound width before splitting or allocating a clause.
        width = line.count(b" ")
        if width > limits.max_clause_width:
            raise SATSafetyLimitError(
                f"DIMACS clause {clause_index}: width exceeds "
                f"{limits.max_clause_width}"
            )
        if total_literals + width > limits.max_total_literals:
            raise SATSafetyLimitError(
                "DIMACS total literal count exceeds "
                f"{limits.max_total_literals}"
            )
        tokens = line.split(b" ")
        if not tokens or tokens[-1] != b"0":
            raise SATDimacsError(
                f"DIMACS clause {clause_index}: requires one final 0"
            )
        if any(token == b"0" for token in tokens[:-1]):
            raise SATDimacsError(
                f"DIMACS clause {clause_index}: contains an early terminator"
            )
        if len(tokens) - 1 != width:
            raise SATDimacsError(
                f"DIMACS clause {clause_index}: token accounting is invalid"
            )

        literals: list[int] = []
        seen: set[int] = set()
        for literal_index, token in enumerate(tokens[:-1], start=1):
            negative = token.startswith(b"-")
            magnitude_token = token[1:] if negative else token
            magnitude = _bounded_decimal(
                magnitude_token,
                maximum=limits.max_variables,
                label=(
                    f"DIMACS clause {clause_index} literal {literal_index}"
                ),
                allow_zero=False,
            )
            if magnitude > variable_count:
                raise SATDimacsError(
                    f"DIMACS clause {clause_index} literal {literal_index} "
                    "is outside the declared variable range"
                )
            literal = -magnitude if negative else magnitude
            if literal in seen:
                raise SATDimacsError(
                    f"DIMACS clause {clause_index}: duplicate literal {literal}"
                )
            if -literal in seen:
                raise SATDimacsError(
                    f"DIMACS clause {clause_index}: complementary literals"
                )
            seen.add(literal)
            literals.append(literal)
        total_literals += len(literals)
        clauses.append(tuple(literals))
    return variable_count, tuple(clauses)


def _render_parts(
    variable_count: int,
    clauses: tuple[tuple[int, ...], ...],
    limits: DimacsLimits,
) -> bytes:
    if type(variable_count) is not int or variable_count < 0:
        raise SATDimacsError("DIMACS variable_count must be an exact nonnegative int")
    if variable_count > limits.max_variables:
        raise SATSafetyLimitError(
            f"DIMACS variable count exceeds {limits.max_variables}"
        )
    if type(clauses) is not tuple:
        raise SATDimacsError("DIMACS clauses must be exactly a tuple")
    if len(clauses) > limits.max_clauses:
        raise SATSafetyLimitError(
            f"DIMACS clause count exceeds {limits.max_clauses}"
        )

    header = f"p cnf {variable_count} {len(clauses)}".encode("ascii")
    if len(header) > limits.max_line_bytes:
        raise SATSafetyLimitError("DIMACS header exceeds the line-byte limit")
    byte_count = len(header) + 1
    if byte_count > limits.max_bytes:
        raise SATSafetyLimitError(
            f"DIMACS payload exceeds byte limit {limits.max_bytes}"
        )
    encoded_lines = [header]
    total_literals = 0
    for clause_index, clause in enumerate(clauses, start=1):
        if type(clause) is not tuple:
            raise SATDimacsError(
                f"DIMACS clause {clause_index} must be exactly a tuple"
            )
        if len(clause) > limits.max_clause_width:
            raise SATSafetyLimitError(
                f"DIMACS clause {clause_index}: width exceeds "
                f"{limits.max_clause_width}"
            )
        total_literals += len(clause)
        if total_literals > limits.max_total_literals:
            raise SATSafetyLimitError(
                "DIMACS total literal count exceeds "
                f"{limits.max_total_literals}"
            )
        seen: set[int] = set()
        literal_tokens: list[bytes] = []
        # The final terminator contributes one byte.  Every literal adds its
        # decimal token plus one separating space.  Keep both the line and the
        # whole payload below their caps before retaining tokens or joining a
        # potentially over-limit byte string.
        line_byte_count = 1
        for literal_index, literal in enumerate(clause, start=1):
            if type(literal) is not int or literal == 0:
                raise SATDimacsError(
                    f"DIMACS clause {clause_index} literal {literal_index} "
                    "must be an exact nonzero int"
                )
            if abs(literal) > variable_count:
                raise SATDimacsError(
                    f"DIMACS clause {clause_index} literal {literal_index} "
                    "is out of bounds"
                )
            if literal in seen:
                raise SATDimacsError(
                    f"DIMACS clause {clause_index}: duplicate literal {literal}"
                )
            if -literal in seen:
                raise SATDimacsError(
                    f"DIMACS clause {clause_index}: complementary literals"
                )
            seen.add(literal)
            literal_token = str(literal).encode("ascii")
            line_byte_count += len(literal_token) + 1
            if line_byte_count > limits.max_line_bytes:
                raise SATSafetyLimitError(
                    f"DIMACS clause {clause_index} exceeds the line-byte limit"
                )
            if byte_count + line_byte_count + 1 > limits.max_bytes:
                raise SATSafetyLimitError(
                    f"DIMACS payload exceeds byte limit {limits.max_bytes}"
                )
            literal_tokens.append(literal_token)
        if byte_count + line_byte_count + 1 > limits.max_bytes:
            raise SATSafetyLimitError(
                f"DIMACS payload exceeds byte limit {limits.max_bytes}"
            )
        literal_tokens.append(b"0")
        line = b" ".join(literal_tokens)
        if len(line) != line_byte_count:
            raise SATDimacsError("DIMACS encoder line accounting is inconsistent")
        byte_count += line_byte_count + 1
        encoded_lines.append(line)
    return b"\n".join(encoded_lines) + b"\n"


@dataclass(frozen=True, slots=True)
class CanonicalDimacsCNF:
    """One byte-identical canonical DIMACS formula and its parsed clauses."""

    variable_count: int
    clauses: tuple[tuple[int, ...], ...]
    payload: bytes

    def __post_init__(self) -> None:
        self._validate_exact()

    def _validate_exact(self) -> None:
        if type(self.payload) is not bytes:
            raise SATDimacsError("CanonicalDimacsCNF.payload must be exactly bytes")
        rendered = _render_parts(
            self.variable_count, self.clauses, DEFAULT_DIMACS_LIMITS
        )
        if rendered != self.payload:
            raise SATDimacsError(
                "CanonicalDimacsCNF payload must exactly match its fields"
            )

    @classmethod
    def from_clauses(
        cls,
        *,
        variable_count: int,
        clauses: tuple[tuple[int, ...], ...],
        limits: DimacsLimits = DEFAULT_DIMACS_LIMITS,
    ) -> "CanonicalDimacsCNF":
        checked_limits = require_dimacs_limits(limits)
        payload = _render_parts(variable_count, clauses, checked_limits)
        # Reparse the emitted bytes at the same boundary; construction never
        # repairs an invalid or lossy input representation.
        parsed_variables, parsed_clauses = _parse_parts(payload, checked_limits)
        if parsed_variables != variable_count or parsed_clauses != clauses:
            raise SATDimacsError("DIMACS construction failed exact round-trip")
        return cls(
            variable_count=variable_count,
            clauses=clauses,
            payload=payload,
        )

    @property
    def clause_count(self) -> int:
        self._validate_exact()
        return len(self.clauses)

    @property
    def total_literal_count(self) -> int:
        self._validate_exact()
        return sum(len(clause) for clause in self.clauses)

    @property
    def initial_clause_ids(self) -> tuple[int, ...]:
        self._validate_exact()
        return tuple(range(1, len(self.clauses) + 1))

    @property
    def payload_digest(self) -> str:
        self._validate_exact()
        return sha256_digest(self.payload)

    def to_dimacs_bytes(self) -> bytes:
        self._validate_exact()
        return self.payload


def parse_dimacs_cnf(
    payload: bytes, *, limits: DimacsLimits = DEFAULT_DIMACS_LIMITS
) -> CanonicalDimacsCNF:
    """Parse canonical bytes without changing clause or literal order."""

    checked_limits = require_dimacs_limits(limits)
    variable_count, clauses = _parse_parts(payload, checked_limits)
    formula = CanonicalDimacsCNF(
        variable_count=variable_count,
        clauses=clauses,
        payload=payload,
    )
    # The constructor uses the absolute in-memory limits; check exact identity
    # once more under the caller's tighter profile.
    if _render_parts(variable_count, clauses, checked_limits) != payload:
        raise SATDimacsError("DIMACS bytes are not canonical")
    return formula


def encode_dimacs_cnf(
    formula: CanonicalDimacsCNF,
    *,
    limits: DimacsLimits = DEFAULT_DIMACS_LIMITS,
) -> bytes:
    """Return exact validated bytes; never normalize a formula-like object."""

    if type(formula) is not CanonicalDimacsCNF:
        raise SATDimacsError(
            "encode_dimacs_cnf requires exactly CanonicalDimacsCNF"
        )
    formula._validate_exact()
    reparsed = parse_dimacs_cnf(formula.payload, limits=limits)
    if (
        reparsed.variable_count != formula.variable_count
        or reparsed.clauses != formula.clauses
    ):
        raise SATDimacsError("DIMACS object does not round-trip exactly")
    return formula.payload


__all__ = [
    "CANONICAL_DIMACS_KIND",
    "DEFAULT_DIMACS_LIMITS",
    "DIMACS_WIRE_PROFILE",
    "CanonicalDimacsCNF",
    "DimacsLimits",
    "encode_dimacs_cnf",
    "parse_dimacs_cnf",
]
