"""Authority-inert CaDiCaL result parsing and LRAT normalization.

This module is a producer-side incubator.  It does not register an artifact,
authorize UNSAT evidence, issue a validator receipt, or close a claim.  A
CaDiCaL exit status and this normalizer's output are untrusted until the exact
normalized proof is accepted by the independent strict LRAT routes.

The pinned producer profile is CaDiCaL 3.0.1 textual LRAT.  CaDiCaL emits
dense RUP additions already, but its deletion records use the most recently
added clause id as their prefix and retain internal deletion order.  The
ProofGraph ``dense-full-lrat-text-v1`` profile instead requires the literal
prefix ``1 d`` and ascending unique deletion targets.  Normalization therefore
copies every addition line byte-for-byte and changes only those two deletion
details.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from io import BytesIO
from typing import BinaryIO

from .dimacs import CanonicalDimacsCNF, parse_dimacs_cnf
from .errors import SATSafetyLimitError, SATSchemaError
from .independent import independent_verify_sat_model_certificate
from .lrat_models import (
    DEFAULT_LRAT_LIMITS,
    LRATLimits,
    LRAT_WIRE_PROFILE,
    require_lrat_limits,
)
from .models import SATModelCertificate
from .sat import verify_sat_model_certificate
from .wire import DimacsLimits, sha256_digest


CADICAL_VERSION = "3.0.1"
CADICAL_SOURCE_COMMIT = "c60730422e758ef1cebe7aeddf2dda31c996bf04"
CADICAL_SOURCE_TREE = "9630ba7aaccee77f6fec916e5babd6d1ccedd404"
CADICAL_NATIVE_LRAT_PROFILE = "cadical-3.0.1-native-text-lrat-v1"

OUTCOME_FOUND_ASSIGNMENT = "found_assignment"
OUTCOME_REFUTED_CANDIDATE = "refuted_candidate"
OUTCOME_UNKNOWN = "unknown"

MAX_CADICAL_RESULT_BYTES = 16 * 1024 * 1024
MAX_CADICAL_RESULT_LINE_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class CadicalResultFacts:
    """Strictly parsed local solver facts, never an evidence receipt."""

    outcome: str
    exit_code: int
    formula_payload_digest: str
    result_payload_digest: str
    result_byte_count: int
    model_certificate: SATModelCertificate | None


@dataclass(frozen=True, slots=True)
class CadicalLRATNormalizationFacts:
    """Identities and counts from one successful deletion-only rewrite."""

    formula_payload_digest: str
    raw_proof_payload_digest: str
    normalized_proof_payload_digest: str
    raw_proof_byte_count: int
    normalized_proof_byte_count: int
    proof_step_count: int
    addition_count: int
    deletion_count: int
    final_empty_clause_id: int
    source_proof_format: str = CADICAL_NATIVE_LRAT_PROFILE
    normalized_proof_format: str = LRAT_WIRE_PROFILE


@dataclass(frozen=True, slots=True)
class CadicalRunAnalysis:
    """Untrusted producer output plus any locally normalized candidate proof."""

    result: CadicalResultFacts
    raw_proof_payload_digest: str
    raw_proof_byte_count: int
    normalization: CadicalLRATNormalizationFacts | None
    normalized_proof_payload: bytes | None


@dataclass(slots=True)
class _NativeCounters:
    actions: int = 0
    additions: int = 0
    deletions: int = 0
    tokens: int = 0
    literals: int = 0
    hints: int = 0
    deletion_ids: int = 0


def _formula_limits(limits: LRATLimits) -> DimacsLimits:
    return DimacsLimits(
        max_bytes=limits.max_formula_bytes,
        max_line_bytes=limits.max_formula_line_bytes,
        max_variables=limits.max_variables,
        max_clauses=limits.max_initial_clauses,
        max_total_literals=limits.max_initial_literals,
        max_clause_width=limits.max_initial_clause_width,
    )


def _precheck_result(payload: bytes, *, max_lines: int) -> tuple[bytes, ...]:
    if type(payload) is not bytes:
        raise SATSchemaError("CaDiCaL result payload must be exactly bytes")
    if type(max_lines) is not int or max_lines <= 0:
        raise SATSchemaError("CaDiCaL result line cap must be a positive integer")
    if len(payload) > MAX_CADICAL_RESULT_BYTES:
        raise SATSafetyLimitError("CaDiCaL result payload exceeds its byte cap")
    if not payload or not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise SATSchemaError("CaDiCaL result must end in exactly one LF")
    if b"\r" in payload or b"\t" in payload or b"\x00" in payload:
        raise SATSchemaError("CaDiCaL result forbids CR, tab, and NUL bytes")
    if any(byte > 0x7F for byte in payload):
        raise SATSchemaError("CaDiCaL result must be ASCII")
    # Bound the number of slice objects before ``split`` materializes them.
    # SAT has one status line plus at most V+1 model lines (one literal per
    # line and a final standalone terminator); UNSAT and UNKNOWN are singular.
    if payload.count(b"\n") > max_lines:
        raise SATSafetyLimitError("CaDiCaL result exceeds its line-count cap")
    lines = tuple(payload[:-1].split(b"\n"))
    if any(not line for line in lines):
        raise SATSchemaError("CaDiCaL result forbids blank lines")
    if any(len(line) > MAX_CADICAL_RESULT_LINE_BYTES for line in lines):
        raise SATSafetyLimitError("CaDiCaL result line exceeds its byte cap")
    return lines


def _canonical_positive(token: bytes, *, maximum: int, label: str) -> int:
    if not token or any(byte < 48 or byte > 57 for byte in token):
        raise SATSchemaError(f"{label} must be a canonical positive decimal")
    if token == b"0" or (len(token) > 1 and token[0] == 48):
        raise SATSchemaError(f"{label} must be a canonical positive decimal")
    ceiling = str(maximum).encode("ascii")
    if len(token) > len(ceiling) or (
        len(token) == len(ceiling) and token > ceiling
    ):
        raise SATSafetyLimitError(f"{label} exceeds safety limit {maximum}")
    return int(token)


def _canonical_literal(token: bytes, *, maximum: int, label: str) -> int:
    negative = token.startswith(b"-")
    magnitude_token = token[1:] if negative else token
    magnitude = _canonical_positive(
        magnitude_token,
        maximum=maximum,
        label=label,
    )
    return -magnitude if negative else magnitude


def _parse_sat_assignment(
    formula_payload: bytes,
    lines: tuple[bytes, ...],
    *,
    formula: CanonicalDimacsCNF,
) -> SATModelCertificate:
    if len(lines) < 2:
        raise SATSchemaError("SAT result is missing its complete model")
    # Every model line contains at least one token after ``v ``.  Bound the
    # line count before allocating the flattened token vector.
    if len(lines) - 1 > formula.variable_count + 1:
        raise SATSchemaError("SAT result has too many model lines")
    assignment_tokens: list[bytes] = []
    for line_number, line in enumerate(lines[1:], start=2):
        if not line.startswith(b"v ") or line.startswith(b"v  "):
            raise SATSchemaError(
                f"SAT model line {line_number} must start with exact prefix 'v '"
            )
        body = line[2:]
        if not body or body.startswith(b" ") or body.endswith(b" ") or b"  " in body:
            raise SATSchemaError(f"SAT model line {line_number} spacing is invalid")
        line_token_count = body.count(b" ") + 1
        # A complete model has V literals and one terminator.  Reject excess
        # before ``split`` or ``extend`` can allocate attacker-sized vectors.
        if len(assignment_tokens) > (
            formula.variable_count + 1 - line_token_count
        ):
            raise SATSchemaError("SAT result has too many model tokens")
        assignment_tokens.extend(body.split(b" "))

    if not assignment_tokens or assignment_tokens[-1] != b"0":
        raise SATSchemaError("SAT model must end with one final 0")
    if any(token == b"0" for token in assignment_tokens[:-1]):
        raise SATSchemaError("SAT model contains material after an early 0")
    literal_tokens = assignment_tokens[:-1]
    if len(literal_tokens) != formula.variable_count:
        raise SATSchemaError(
            "SAT model must assign every declared variable exactly once"
        )
    bits: list[str] = []
    for expected_variable, token in enumerate(literal_tokens, start=1):
        literal = _canonical_literal(
            token,
            maximum=formula.variable_count,
            label=f"SAT model variable {expected_variable}",
        )
        if abs(literal) != expected_variable:
            raise SATSchemaError(
                "SAT model literals must occur once in ascending variable order"
            )
        bits.append("1" if literal > 0 else "0")

    certificate = SATModelCertificate(
        formula_payload_digest=formula.payload_digest,
        values="".join(bits),
        variable_count=formula.variable_count,
    )
    certificate_payload = certificate.to_bytes()
    if not verify_sat_model_certificate(
        formula_payload, certificate_payload
    ) or not independent_verify_sat_model_certificate(
        formula_payload, certificate_payload
    ):
        raise SATSchemaError("CaDiCaL SAT model does not satisfy the exact formula")
    return certificate


def parse_cadical_result(
    formula_payload: bytes,
    result_payload: bytes,
    *,
    exit_code: int,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> CadicalResultFacts:
    """Parse an exact competition result and independently check SAT models."""

    if type(formula_payload) is not bytes:
        raise SATSchemaError("CaDiCaL formula payload must be exactly bytes")
    if type(exit_code) is not int:
        raise SATSchemaError("CaDiCaL exit code must be an exact integer")
    checked_limits = require_lrat_limits(limits)
    # Parse even for UNSAT/UNKNOWN so the recorded formula identity is known to
    # name a canonical formula, rather than arbitrary bytes.
    formula = parse_dimacs_cnf(
        formula_payload,
        limits=_formula_limits(checked_limits),
    )
    if exit_code not in (0, 10, 20):
        raise SATSchemaError("CaDiCaL semantic result exit must be 0, 10, or 20")
    max_result_lines = formula.variable_count + 2 if exit_code == 10 else 1
    lines = _precheck_result(result_payload, max_lines=max_result_lines)

    if exit_code == 10:
        if lines[0] != b"s SATISFIABLE":
            raise SATSchemaError("exit 10 requires exactly one SATISFIABLE marker")
        model = _parse_sat_assignment(
            formula_payload,
            lines,
            formula=formula,
        )
        outcome = OUTCOME_FOUND_ASSIGNMENT
    elif exit_code == 20:
        if lines != (b"s UNSATISFIABLE",):
            raise SATSchemaError(
                "exit 20 requires only one exact UNSATISFIABLE marker"
            )
        model = None
        outcome = OUTCOME_REFUTED_CANDIDATE
    elif exit_code == 0:
        if lines != (b"c UNKNOWN",):
            raise SATSchemaError("exit 0 requires only one exact UNKNOWN marker")
        model = None
        outcome = OUTCOME_UNKNOWN
    return CadicalResultFacts(
        outcome=outcome,
        exit_code=exit_code,
        formula_payload_digest=formula.payload_digest,
        result_payload_digest=sha256_digest(result_payload),
        result_byte_count=len(result_payload),
        model_certificate=model,
    )


def _write_exact(sink: BinaryIO, payload: bytes) -> None:
    try:
        written = sink.write(payload)
    except (OSError, ValueError) as exc:
        raise SATSchemaError("normalized LRAT sink write failed") from exc
    if type(written) is not int or written != len(payload):
        raise SATSchemaError("normalized LRAT sink performed a short write")


def normalize_cadical_lrat_stream(
    formula_payload: bytes,
    source: BinaryIO,
    sink: BinaryIO,
    *,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> CadicalLRATNormalizationFacts:
    """Stream one native text proof into the strict deletion syntax.

    The sink is only a staging destination: callers must discard its partial
    contents if this function raises.  A returned value is still only
    producer-side conformance metadata, never proof authority.
    """

    checked_limits = require_lrat_limits(limits)
    if type(formula_payload) is not bytes:
        raise SATSchemaError("CaDiCaL formula payload must be exactly bytes")
    if not callable(getattr(source, "readline", None)):
        raise SATSchemaError("native LRAT source must provide readline")
    if not callable(getattr(sink, "write", None)):
        raise SATSchemaError("normalized LRAT sink must provide write")

    formula = parse_dimacs_cnf(
        formula_payload,
        limits=_formula_limits(checked_limits),
    )
    largest_initial_variable = max(
        (abs(literal) for clause in formula.clauses for literal in clause),
        default=0,
    )
    if formula.clause_count > checked_limits.max_live_clauses:
        raise SATSafetyLimitError(
            "initial formula exceeds native LRAT live-clause cap"
        )
    active = set(formula.initial_clause_ids)
    next_addition_id = formula.clause_count + 1
    if next_addition_id > checked_limits.max_clause_id + 1:
        raise SATSafetyLimitError("initial formula exceeds native LRAT id cap")

    raw_hasher = hashlib.sha256()
    normalized_hasher = hashlib.sha256()
    counters = _NativeCounters()
    raw_bytes = 0
    normalized_bytes = 0
    final_empty_id: int | None = None

    while True:
        try:
            raw_line = source.readline(checked_limits.max_proof_line_bytes + 2)
        except (OSError, ValueError) as exc:
            raise SATSchemaError("native LRAT source read failed") from exc
        if type(raw_line) is not bytes:
            raise SATSchemaError("native LRAT source must yield exact bytes")
        if raw_line == b"":
            break
        if len(raw_line) > checked_limits.max_proof_line_bytes + 1:
            raise SATSafetyLimitError("native LRAT line exceeds its byte cap")
        if not raw_line.endswith(b"\n"):
            raise SATSchemaError("native LRAT actions must end with LF")
        if len(raw_line) - 1 > checked_limits.max_proof_line_bytes:
            raise SATSafetyLimitError("native LRAT line exceeds its byte cap")
        if raw_bytes > checked_limits.max_proof_bytes - len(raw_line):
            raise SATSafetyLimitError("native LRAT proof exceeds its byte cap")
        raw_bytes += len(raw_line)
        raw_hasher.update(raw_line)

        counters.actions += 1
        if counters.actions > checked_limits.max_actions:
            raise SATSafetyLimitError("native LRAT action cap exceeded")
        if final_empty_id is not None:
            raise SATSchemaError("native LRAT contains an action after empty clause")

        line = raw_line[:-1]
        if not line or line.startswith(b" ") or line.endswith(b" ") or b"  " in line:
            raise SATSchemaError("native LRAT action spacing is non-canonical")
        if b"\r" in line or b"\t" in line or b"\x00" in line:
            raise SATSchemaError("native LRAT forbids CR, tab, and NUL bytes")
        if any(byte > 0x7F for byte in line):
            raise SATSchemaError("native LRAT must be ASCII")

        token_count = line.count(b" ") + 1
        if counters.tokens > checked_limits.max_tokens - token_count:
            raise SATSafetyLimitError("native LRAT token cap exceeded")
        counters.tokens += token_count
        tokens = line.split(b" ")

        if len(tokens) >= 2 and tokens[1] == b"d":
            counters.deletions += 1
            if counters.deletions > checked_limits.max_deletions:
                raise SATSafetyLimitError("native LRAT deletion-action cap exceeded")
            if len(tokens) < 4 or tokens[-1] != b"0" or b"0" in tokens[:-1]:
                raise SATSchemaError("native LRAT deletion grammar is invalid")
            prefix = _canonical_positive(
                tokens[0],
                maximum=checked_limits.max_clause_id,
                label="native LRAT deletion prefix",
            )
            expected_prefix = next_addition_id - 1
            if prefix != expected_prefix:
                raise SATSchemaError(
                    "native LRAT deletion prefix is not the latest addition id"
                )
            deletion_tokens = tokens[2:-1]
            if counters.deletion_ids > (
                checked_limits.max_deletion_ids - len(deletion_tokens)
            ):
                raise SATSafetyLimitError("native LRAT deletion-id cap exceeded")
            counters.deletion_ids += len(deletion_tokens)
            deletion_ids = tuple(
                _canonical_positive(
                    token,
                    maximum=checked_limits.max_clause_id,
                    label="native LRAT deletion target",
                )
                for token in deletion_tokens
            )
            if len(set(deletion_ids)) != len(deletion_ids):
                raise SATSchemaError("native LRAT deletion targets repeat")
            if any(clause_id not in active for clause_id in deletion_ids):
                raise SATSchemaError(
                    "native LRAT deletion target is future, deleted, or inactive"
                )
            for clause_id in deletion_ids:
                active.remove(clause_id)
            normalized_line = (
                b"1 d "
                + b" ".join(
                    str(clause_id).encode("ascii")
                    for clause_id in sorted(deletion_ids)
                )
                + b" 0\n"
            )
        else:
            counters.additions += 1
            if counters.additions > checked_limits.max_additions:
                raise SATSafetyLimitError("native LRAT addition-action cap exceeded")
            if len(active) >= checked_limits.max_live_clauses:
                raise SATSafetyLimitError("native LRAT live-clause cap exceeded")
            if tokens.count(b"0") != 2 or tokens[-1] != b"0":
                raise SATSchemaError("native LRAT addition grammar is invalid")
            try:
                clause_end = tokens.index(b"0", 1)
            except ValueError as exc:
                raise SATSchemaError(
                    "native LRAT addition lacks a clause terminator"
                ) from exc
            if clause_end == len(tokens) - 1:
                raise SATSchemaError("native LRAT addition has no proof hints")
            clause_id = _canonical_positive(
                tokens[0],
                maximum=checked_limits.max_clause_id,
                label="native LRAT addition id",
            )
            if clause_id != next_addition_id:
                raise SATSchemaError(
                    f"native LRAT addition id {clause_id} is not dense expected id "
                    f"{next_addition_id}"
                )

            literal_tokens = tokens[1:clause_end]
            if counters.literals > checked_limits.max_literals - len(literal_tokens):
                raise SATSafetyLimitError("native LRAT learned-literal cap exceeded")
            counters.literals += len(literal_tokens)
            seen_literals: set[int] = set()
            for token in literal_tokens:
                literal = _canonical_literal(
                    token,
                    maximum=largest_initial_variable,
                    label="native LRAT learned literal",
                )
                if literal in seen_literals or -literal in seen_literals:
                    raise SATSchemaError(
                        "native LRAT learned clause repeats or complements a literal"
                    )
                seen_literals.add(literal)

            hint_tokens = tokens[clause_end + 1 : -1]
            if counters.hints > checked_limits.max_hints - len(hint_tokens):
                raise SATSafetyLimitError("native LRAT hint cap exceeded")
            counters.hints += len(hint_tokens)
            if not hint_tokens:
                raise SATSchemaError("native LRAT addition has no proof hints")
            for token in hint_tokens:
                # The pinned CaDiCaL tracer emits only RUP chains.  Negative
                # RAT group markers would be a producer/profile mismatch.
                if token.startswith(b"-"):
                    raise SATSchemaError(
                        "pinned CaDiCaL native LRAT must not contain RAT groups"
                    )
                hint_id = _canonical_positive(
                    token,
                    maximum=checked_limits.max_clause_id,
                    label="native LRAT hint",
                )
                if hint_id not in active:
                    raise SATSchemaError(
                        "native LRAT hint is future, deleted, or inactive"
                    )
            active.add(clause_id)
            next_addition_id += 1
            if not literal_tokens:
                final_empty_id = clause_id
            # Exact producer addition bytes, including literal and hint order,
            # are retained.  Only deletion records enter the branch above.
            normalized_line = raw_line

        if normalized_bytes > checked_limits.max_proof_bytes - len(normalized_line):
            raise SATSafetyLimitError("normalized LRAT proof exceeds its byte cap")
        normalized_bytes += len(normalized_line)
        normalized_hasher.update(normalized_line)
        _write_exact(sink, normalized_line)

    if counters.actions == 0:
        raise SATSchemaError("native LRAT proof must not be empty")
    if final_empty_id is None:
        raise SATSchemaError("native LRAT final action must add an empty clause")
    return CadicalLRATNormalizationFacts(
        formula_payload_digest=formula.payload_digest,
        raw_proof_payload_digest="sha256:" + raw_hasher.hexdigest(),
        normalized_proof_payload_digest="sha256:" + normalized_hasher.hexdigest(),
        raw_proof_byte_count=raw_bytes,
        normalized_proof_byte_count=normalized_bytes,
        proof_step_count=counters.actions,
        addition_count=counters.additions,
        deletion_count=counters.deletions,
        final_empty_clause_id=final_empty_id,
    )


def normalize_cadical_lrat(
    formula_payload: bytes,
    raw_proof_payload: bytes,
    *,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> tuple[bytes, CadicalLRATNormalizationFacts]:
    """Bounded in-memory convenience wrapper around the streaming rewrite."""

    checked_limits = require_lrat_limits(limits)
    if type(raw_proof_payload) is not bytes:
        raise SATSchemaError("native LRAT proof payload must be exactly bytes")
    if len(raw_proof_payload) > checked_limits.max_proof_bytes:
        raise SATSafetyLimitError("native LRAT proof exceeds its byte cap")
    source = BytesIO(raw_proof_payload)
    sink = BytesIO()
    facts = normalize_cadical_lrat_stream(
        formula_payload,
        source,
        sink,
        limits=checked_limits,
    )
    return sink.getvalue(), facts


def analyze_cadical_run(
    formula_payload: bytes,
    result_payload: bytes,
    raw_proof_payload: bytes,
    *,
    exit_code: int,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> CadicalRunAnalysis:
    """Classify exact output without granting the producer proof authority."""

    checked_limits = require_lrat_limits(limits)
    result = parse_cadical_result(
        formula_payload,
        result_payload,
        exit_code=exit_code,
        limits=checked_limits,
    )
    if type(raw_proof_payload) is not bytes:
        raise SATSchemaError("CaDiCaL raw proof payload must be exactly bytes")
    if len(raw_proof_payload) > checked_limits.max_proof_bytes:
        raise SATSafetyLimitError("CaDiCaL raw proof exceeds its byte cap")

    raw_digest = sha256_digest(raw_proof_payload)
    if result.outcome == OUTCOME_REFUTED_CANDIDATE:
        normalized, normalization = normalize_cadical_lrat(
            formula_payload,
            raw_proof_payload,
            limits=checked_limits,
        )
    else:
        # SAT and UNKNOWN traces are partial producer logs, not proofs.  They
        # are retained by identity for provenance but deliberately not
        # normalized or interpreted.
        normalized = None
        normalization = None
    return CadicalRunAnalysis(
        result=result,
        raw_proof_payload_digest=raw_digest,
        raw_proof_byte_count=len(raw_proof_payload),
        normalization=normalization,
        normalized_proof_payload=normalized,
    )


__all__ = [
    "CADICAL_NATIVE_LRAT_PROFILE",
    "CADICAL_SOURCE_COMMIT",
    "CADICAL_SOURCE_TREE",
    "CADICAL_VERSION",
    "CadicalLRATNormalizationFacts",
    "CadicalResultFacts",
    "CadicalRunAnalysis",
    "MAX_CADICAL_RESULT_BYTES",
    "MAX_CADICAL_RESULT_LINE_BYTES",
    "OUTCOME_FOUND_ASSIGNMENT",
    "OUTCOME_REFUTED_CANDIDATE",
    "OUTCOME_UNKNOWN",
    "analyze_cadical_run",
    "normalize_cadical_lrat",
    "normalize_cadical_lrat_stream",
    "parse_cadical_result",
]
