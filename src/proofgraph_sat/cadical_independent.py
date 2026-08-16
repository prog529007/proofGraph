"""Independent CaDiCaL-native LRAT wire checker and normalizer.

This module deliberately does not import the primary CaDiCaL adapter, either
DIMACS parser, or either LRAT replay implementation.  It independently parses
the bounded native text profile with byte/regex machinery, tracks dense clause
ids and the active database, and rewrites only native deletion records.  Its
output remains an untrusted candidate until a semantic LRAT replay accepts it.

CaDiCaL 3.0.1 emits dense RUP additions in the target strict LRAT syntax, but
uses the latest addition id as a deletion prefix and may list deletion targets
in arbitrary order.  The normalized profile instead requires ``1 d``, sorted
unique active targets, and otherwise byte-identical addition records.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

from .errors import SATDimacsError, SATSafetyLimitError, SATSchemaError
from .lrat_models import (
    DEFAULT_LRAT_LIMITS,
    LRATLimits,
    LRAT_WIRE_PROFILE,
    require_lrat_limits,
)


CADICAL_NATIVE_LRAT_PROFILE = "cadical-3.0.1-native-text-lrat-v1"

_CNF_HEADER = re.compile(rb"p cnf (0|[1-9][0-9]*) (0|[1-9][0-9]*)\Z")
_CNF_CLAUSE = re.compile(rb"(?:-?[1-9][0-9]* )*0\Z")
_NATIVE_ACTION = re.compile(
    rb"(?:d|0|-?[1-9][0-9]*)(?: (?:d|0|-?[1-9][0-9]*))*\Z"
)


@dataclass(frozen=True, slots=True)
class IndependentCadicalLRATNormalizationFacts:
    """Exact identities and counts from one accepted native rewrite."""

    formula_payload_digest: str
    raw_proof_payload_digest: str
    normalized_proof_payload_digest: str
    raw_proof_byte_count: int
    normalized_proof_byte_count: int
    formula_variable_count: int
    formula_clause_count: int
    proof_step_count: int
    addition_count: int
    deletion_count: int
    final_empty_clause_id: int
    source_proof_format: str = CADICAL_NATIVE_LRAT_PROFILE
    normalized_proof_format: str = LRAT_WIRE_PROFILE


@dataclass(frozen=True, slots=True)
class _FormulaShape:
    variable_count: int
    clause_count: int
    largest_initial_variable: int


@dataclass(slots=True)
class _NativeCounters:
    actions: int = 0
    additions: int = 0
    deletions: int = 0
    tokens: int = 0
    literals: int = 0
    hints: int = 0
    deletion_ids: int = 0


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _precheck_lines(
    payload: bytes,
    *,
    byte_cap: int,
    line_cap: int,
    line_count_cap: int,
    context: str,
) -> int:
    """Validate raw framing before decode/split or token allocation."""

    if type(payload) is not bytes:
        raise SATSchemaError(f"{context} must be exactly bytes")
    if len(payload) > byte_cap:
        raise SATSafetyLimitError(f"{context} exceeds its byte cap")
    if not payload or not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise SATSchemaError(f"{context} must end in exactly one LF")

    line_count = 0
    line_width = 0
    for value in payload:
        if value == 10:
            if line_width == 0:
                raise SATSchemaError(f"{context} contains a blank line")
            line_count += 1
            if line_count > line_count_cap:
                raise SATSafetyLimitError(f"{context} exceeds its line/action cap")
            line_width = 0
            continue
        if value in (0, 9, 13):
            raise SATSchemaError(f"{context} forbids CR, tab, and NUL bytes")
        if value > 0x7F:
            raise SATSchemaError(f"{context} must be ASCII")
        line_width += 1
        if line_width > line_cap:
            raise SATSafetyLimitError(f"{context} exceeds its line-byte cap")
    return line_count


def _natural(
    token: bytes,
    maximum: int,
    context: str,
    *,
    allow_zero: bool = False,
) -> int:
    """Parse a canonical bounded decimal without first constructing an int."""

    if not token or any(value < 48 or value > 57 for value in token):
        raise SATSchemaError(f"{context} must be canonical decimal digits")
    if len(token) > 1 and token[0] == 48:
        raise SATSchemaError(f"{context} has a forbidden leading zero")
    if token == b"0" and not allow_zero:
        raise SATSchemaError(f"{context} must be positive")
    ceiling = str(maximum).encode("ascii")
    if len(token) > len(ceiling) or (
        len(token) == len(ceiling) and token > ceiling
    ):
        raise SATSafetyLimitError(f"{context} exceeds safety limit {maximum}")
    return int(token)


def _literal(token: bytes, maximum: int, context: str) -> int:
    negative = token.startswith(b"-")
    magnitude_token = token[1:] if negative else token
    magnitude = _natural(magnitude_token, maximum, context)
    return -magnitude if negative else magnitude


def _parse_formula(payload: bytes, limits: LRATLimits) -> _FormulaShape:
    """Independently parse the exact canonical DIMACS subset."""

    try:
        line_count = _precheck_lines(
            payload,
            byte_cap=limits.max_formula_bytes,
            line_cap=limits.max_formula_line_bytes,
            line_count_cap=limits.max_initial_clauses + 1,
            context="independent CaDiCaL formula",
        )
        lines = payload[:-1].split(b"\n")
        if len(lines) != line_count or any(not line for line in lines):
            raise SATSchemaError("independent CaDiCaL formula has blank material")

        header = _CNF_HEADER.fullmatch(lines[0])
        if header is None:
            raise SATSchemaError("independent CaDiCaL DIMACS header is non-canonical")
        variables = _natural(
            header.group(1),
            limits.max_variables,
            "independent DIMACS variable count",
            allow_zero=True,
        )
        declared = _natural(
            header.group(2),
            limits.max_initial_clauses,
            "independent DIMACS clause count",
            allow_zero=True,
        )
        if declared > limits.max_clause_id:
            raise SATSafetyLimitError(
                "independent CaDiCaL initial clause-id cap exceeded"
            )
        if declared > limits.max_live_clauses:
            raise SATSafetyLimitError(
                "independent CaDiCaL initial live-clause cap exceeded"
            )
        clauses = lines[1:]
        if len(clauses) != declared:
            raise SATSchemaError("independent CaDiCaL DIMACS clause count differs")

        literal_total = 0
        largest = 0
        for clause_id, line in enumerate(clauses, start=1):
            # A canonical clause has one space after every literal and before
            # its final zero, so this is its exact width before tokenization.
            width = line.count(b" ")
            if width > limits.max_initial_clause_width:
                raise SATSafetyLimitError(
                    "independent CaDiCaL DIMACS clause-width cap exceeded"
                )
            if literal_total > limits.max_initial_literals - width:
                raise SATSafetyLimitError(
                    "independent CaDiCaL DIMACS literal cap exceeded"
                )
            if _CNF_CLAUSE.fullmatch(line) is None:
                raise SATSchemaError(
                    f"independent CaDiCaL DIMACS clause {clause_id} is malformed"
                )
            members: set[int] = set()
            for ordinal, token in enumerate(line.split(b" ")[:-1], start=1):
                literal = _literal(
                    token,
                    variables,
                    f"independent DIMACS clause {clause_id} literal {ordinal}",
                )
                if literal in members:
                    raise SATSchemaError(
                        "independent CaDiCaL DIMACS repeats a literal"
                    )
                if -literal in members:
                    raise SATSchemaError(
                        "independent CaDiCaL DIMACS contains a tautology"
                    )
                members.add(literal)
                largest = max(largest, abs(literal))
            literal_total += len(members)
        return _FormulaShape(variables, declared, largest)
    except SATSafetyLimitError:
        raise
    except SATDimacsError:
        raise
    except SATSchemaError as exc:
        raise SATDimacsError(str(exc)) from exc


def _native_lines(payload: bytes, limits: LRATLimits) -> list[bytes]:
    action_count = _precheck_lines(
        payload,
        byte_cap=limits.max_proof_bytes,
        line_cap=limits.max_proof_line_bytes,
        line_count_cap=limits.max_actions,
        context="independent CaDiCaL native LRAT",
    )
    lines = payload[:-1].split(b"\n")
    if len(lines) != action_count or any(not line for line in lines):
        raise SATSchemaError("independent CaDiCaL native LRAT has blank material")
    return lines


def independent_normalize_cadical_lrat(
    formula_payload: bytes,
    raw_proof_payload: bytes,
    *,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> tuple[bytes, IndependentCadicalLRATNormalizationFacts]:
    """Check and normalize one bounded CaDiCaL 3.0.1 native LRAT trace.

    Success establishes only exact wire/profile facts.  In particular, this
    function checks that every referenced id is active but does not replay the
    RUP hints; an independent semantic LRAT checker must consume its result.
    """

    checked = require_lrat_limits(limits)
    shape = _parse_formula(formula_payload, checked)
    lines = _native_lines(raw_proof_payload, checked)

    active = set(range(1, shape.clause_count + 1))
    next_addition_id = shape.clause_count + 1
    counters = _NativeCounters()
    normalized_lines: list[bytes] = []
    normalized_bytes = 0
    final_empty: int | None = None

    for action_number, line in enumerate(lines, start=1):
        counters.actions += 1
        if final_empty is not None:
            raise SATSchemaError(
                "independent CaDiCaL native LRAT has material after empty clause"
            )

        token_count = line.count(b" ") + 1
        if counters.tokens > checked.max_tokens - token_count:
            raise SATSafetyLimitError(
                "independent CaDiCaL native LRAT token cap exceeded"
            )
        counters.tokens += token_count
        if _NATIVE_ACTION.fullmatch(line) is None:
            raise SATSchemaError(
                "independent CaDiCaL native LRAT tokenization is non-canonical"
            )
        tokens = line.split(b" ")

        if len(tokens) >= 2 and tokens[1] == b"d":
            counters.deletions += 1
            if counters.deletions > checked.max_deletions:
                raise SATSafetyLimitError(
                    "independent CaDiCaL deletion-action cap exceeded"
                )
            if (
                len(tokens) < 4
                or tokens[-1] != b"0"
                or tokens.count(b"d") != 1
                or tokens.count(b"0") != 1
            ):
                raise SATSchemaError(
                    "independent CaDiCaL native deletion grammar is invalid"
                )
            prefix = _natural(
                tokens[0],
                checked.max_clause_id,
                "independent CaDiCaL deletion prefix",
            )
            if prefix != next_addition_id - 1:
                raise SATSchemaError(
                    "independent CaDiCaL deletion prefix is not the latest addition id"
                )
            deletion_tokens = tokens[2:-1]
            if counters.deletion_ids > (
                checked.max_deletion_ids - len(deletion_tokens)
            ):
                raise SATSafetyLimitError(
                    "independent CaDiCaL deletion-id cap exceeded"
                )
            counters.deletion_ids += len(deletion_tokens)
            targets = tuple(
                _natural(
                    token,
                    checked.max_clause_id,
                    "independent CaDiCaL deletion target",
                )
                for token in deletion_tokens
            )
            if len(set(targets)) != len(targets):
                raise SATSchemaError(
                    "independent CaDiCaL deletion targets are not unique"
                )
            if any(target not in active for target in targets):
                raise SATSchemaError(
                    "independent CaDiCaL deletion target is future, deleted, "
                    "or inactive"
                )
            active.difference_update(targets)
            normalized_line = (
                b"1 d "
                + b" ".join(
                    str(target).encode("ascii") for target in sorted(targets)
                )
                + b" 0\n"
            )
        else:
            counters.additions += 1
            if counters.additions > checked.max_additions:
                raise SATSafetyLimitError(
                    "independent CaDiCaL addition-action cap exceeded"
                )
            if len(active) >= checked.max_live_clauses:
                raise SATSafetyLimitError(
                    "independent CaDiCaL live-clause cap exceeded"
                )
            if b"d" in tokens:
                raise SATSchemaError(
                    "independent CaDiCaL native LRAT has a misplaced deletion marker"
                )
            if tokens.count(b"0") != 2 or tokens[-1] != b"0":
                raise SATSchemaError(
                    "independent CaDiCaL native addition grammar is invalid"
                )
            clause_end = tokens.index(b"0", 1)
            if clause_end == len(tokens) - 1:
                raise SATSchemaError(
                    "independent CaDiCaL native addition has no proof hints"
                )
            clause_id = _natural(
                tokens[0],
                checked.max_clause_id,
                f"independent CaDiCaL addition {action_number} id",
            )
            if clause_id != next_addition_id:
                raise SATSchemaError(
                    "independent CaDiCaL native addition id is not dense"
                )

            literal_tokens = tokens[1:clause_end]
            if counters.literals > checked.max_literals - len(literal_tokens):
                raise SATSafetyLimitError(
                    "independent CaDiCaL learned-literal cap exceeded"
                )
            counters.literals += len(literal_tokens)
            learned: set[int] = set()
            for ordinal, token in enumerate(literal_tokens, start=1):
                literal = _literal(
                    token,
                    shape.largest_initial_variable,
                    f"independent CaDiCaL addition {action_number} literal {ordinal}",
                )
                if literal in learned or -literal in learned:
                    raise SATSchemaError(
                        "independent CaDiCaL learned clause repeats or "
                        "complements a literal"
                    )
                learned.add(literal)

            hint_tokens = tokens[clause_end + 1 : -1]
            if counters.hints > checked.max_hints - len(hint_tokens):
                raise SATSafetyLimitError("independent CaDiCaL hint cap exceeded")
            counters.hints += len(hint_tokens)
            if not hint_tokens:
                raise SATSchemaError(
                    "independent CaDiCaL native addition has no proof hints"
                )
            for token in hint_tokens:
                if token.startswith(b"-"):
                    raise SATSchemaError(
                        "independent CaDiCaL native LRAT forbids RAT groups"
                    )
                hint = _natural(
                    token,
                    checked.max_clause_id,
                    f"independent CaDiCaL addition {action_number} hint",
                )
                if hint not in active:
                    raise SATSchemaError(
                        "independent CaDiCaL hint is future, deleted, or inactive"
                    )
            active.add(clause_id)
            next_addition_id += 1
            if not literal_tokens:
                final_empty = clause_id
            normalized_line = line + b"\n"

        if normalized_bytes > checked.max_proof_bytes - len(normalized_line):
            raise SATSafetyLimitError(
                "independent CaDiCaL normalized proof exceeds its byte cap"
            )
        normalized_bytes += len(normalized_line)
        normalized_lines.append(normalized_line)

    if counters.actions == 0:
        raise SATSchemaError("independent CaDiCaL native LRAT must not be empty")
    if final_empty is None:
        raise SATSchemaError(
            "independent CaDiCaL native LRAT final action must add an empty clause"
        )

    normalized = b"".join(normalized_lines)
    facts = IndependentCadicalLRATNormalizationFacts(
        formula_payload_digest=_digest(formula_payload),
        raw_proof_payload_digest=_digest(raw_proof_payload),
        normalized_proof_payload_digest=_digest(normalized),
        raw_proof_byte_count=len(raw_proof_payload),
        normalized_proof_byte_count=len(normalized),
        formula_variable_count=shape.variable_count,
        formula_clause_count=shape.clause_count,
        proof_step_count=counters.actions,
        addition_count=counters.additions,
        deletion_count=counters.deletions,
        final_empty_clause_id=final_empty,
    )
    return normalized, facts


__all__ = [
    "CADICAL_NATIVE_LRAT_PROFILE",
    "DEFAULT_LRAT_LIMITS",
    "IndependentCadicalLRATNormalizationFacts",
    "LRATLimits",
    "independent_normalize_cadical_lrat",
]
