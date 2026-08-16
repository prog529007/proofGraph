"""Primary local replay for the strict ``dense-full-lrat-text-v1`` profile.

The implementation deliberately reparses raw DIMACS bytes and never imports
the primary SAT/DIMACS implementation.  Acceptance is only an incubator
conformance result: this module is not registered as ProofGraph evidence and
does not create an UNSAT certificate or a negative claim.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib

from .errors import SATDimacsError, SATSafetyLimitError, SATSchemaError
from .lrat_models import (
    DEFAULT_LRAT_LIMITS,
    LRATLimits,
    LRAT_WIRE_PROFILE,
    require_lrat_limits,
)


@dataclass(frozen=True, slots=True)
class LRATReplayResult:
    """Locally derived replay facts; this is not an evidence certificate."""

    formula_payload_digest: str
    proof_payload_digest: str
    formula_variable_count: int
    formula_clause_count: int
    proof_byte_count: int
    proof_step_count: int
    addition_count: int
    deletion_count: int
    final_empty_clause_id: int
    proof_format: str = LRAT_WIRE_PROFILE


@dataclass(frozen=True, slots=True)
class _Addition:
    clause_id: int
    clause: tuple[int, ...]
    rup_hints: tuple[int, ...]
    rat_groups: tuple[tuple[int, tuple[int, ...]], ...]


@dataclass(frozen=True, slots=True)
class _Deletion:
    clause_ids: tuple[int, ...]


@dataclass(slots=True)
class _Counters:
    actions: int = 0
    additions: int = 0
    deletions: int = 0
    tokens: int = 0
    literals: int = 0
    hints: int = 0
    deletion_ids: int = 0
    replay_literal_visits: int = 0


@dataclass(frozen=True, slots=True)
class _ActionShape:
    is_deletion: bool
    token_count: int
    literal_count: int = 0
    hint_count: int = 0
    deletion_id_count: int = 0


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _bounded_unsigned(
    token: bytes, *, maximum: int, label: str, allow_zero: bool = False
) -> int:
    if not token or any(byte < 48 or byte > 57 for byte in token):
        raise SATSchemaError(f"{label} must be a canonical unsigned decimal")
    if len(token) > 1 and token[0] == 48:
        raise SATSchemaError(f"{label} has a forbidden leading zero")
    if token == b"0" and not allow_zero:
        raise SATSchemaError(f"{label} must be positive")
    ceiling = str(maximum).encode("ascii")
    if len(token) > len(ceiling) or (
        len(token) == len(ceiling) and token > ceiling
    ):
        raise SATSafetyLimitError(f"{label} exceeds safety limit {maximum}")
    return int(token)


def _bounded_signed_literal(
    token: bytes, *, variable_count: int, limits: LRATLimits, label: str
) -> int:
    negative = token.startswith(b"-")
    magnitude_token = token[1:] if negative else token
    magnitude = _bounded_unsigned(
        magnitude_token,
        maximum=limits.max_variables,
        label=label,
    )
    if magnitude > variable_count:
        raise SATSchemaError(f"{label} is outside the declared variable range")
    return -magnitude if negative else magnitude


def _bounded_learned_literal(
    token: bytes,
    *,
    largest_initial_variable: int,
    limits: LRATLimits,
    label: str,
) -> int:
    """Parse a learned literal against Lean's initial-occurrence ceiling."""

    negative = token.startswith(b"-")
    magnitude_token = token[1:] if negative else token
    magnitude = _bounded_unsigned(
        magnitude_token,
        maximum=limits.max_variables,
        label=label,
    )
    if magnitude > largest_initial_variable:
        raise SATSchemaError(
            f"{label} exceeds the largest variable occurring in the "
            "initial DIMACS clauses"
        )
    return -magnitude if negative else magnitude


def _precheck_payload(
    payload: bytes,
    *,
    byte_limit: int,
    line_limit: int,
    line_count_limit: int,
    label: str,
) -> int:
    if type(payload) is not bytes:
        raise SATSchemaError(f"{label} must be exactly bytes")
    if len(payload) > byte_limit:
        raise SATSafetyLimitError(f"{label} exceeds byte limit {byte_limit}")
    if not payload:
        raise SATSchemaError(f"{label} must not be empty")
    if payload[-1:] != b"\n" or payload[-2:] == b"\n\n":
        raise SATSchemaError(f"{label} must end in exactly one LF")
    if b"\r" in payload or b"\t" in payload or b"\x00" in payload:
        raise SATSchemaError(f"{label} forbids CR, tab, and NUL bytes")
    if any(byte > 0x7F for byte in payload):
        raise SATSchemaError(f"{label} must be ASCII")
    line_count = payload.count(b"\n")
    if line_count > line_count_limit:
        raise SATSafetyLimitError(
            f"{label} exceeds line/action limit {line_count_limit}"
        )
    width = 0
    for byte in payload:
        if byte == 10:
            if width == 0:
                raise SATSchemaError(f"{label} forbids blank lines")
            width = 0
        else:
            width += 1
            if width > line_limit:
                raise SATSafetyLimitError(
                    f"{label} line exceeds byte limit {line_limit}"
                )
    return line_count


def _parse_formula(
    payload: bytes, limits: LRATLimits
) -> tuple[int, int, tuple[tuple[int, ...], ...]]:
    line_count = _precheck_payload(
        payload,
        byte_limit=limits.max_formula_bytes,
        line_limit=limits.max_formula_line_bytes,
        line_count_limit=limits.max_initial_clauses + 1,
        label="LRAT formula DIMACS",
    )
    lines = payload[:-1].split(b"\n")
    if len(lines) != line_count:
        raise SATDimacsError("DIMACS line accounting failed")
    header = lines[0]
    fields = header.split(b" ")
    if len(fields) != 4 or fields[:2] != [b"p", b"cnf"]:
        raise SATDimacsError("DIMACS header must be exactly 'p cnf V C'")
    if b" ".join(fields) != header:
        raise SATDimacsError("DIMACS header spaces are non-canonical")
    variable_count = _bounded_unsigned(
        fields[2],
        maximum=limits.max_variables,
        label="DIMACS variable count",
        allow_zero=True,
    )
    clause_count = _bounded_unsigned(
        fields[3],
        maximum=limits.max_initial_clauses,
        label="DIMACS clause count",
        allow_zero=True,
    )
    if clause_count > limits.max_clause_id:
        raise SATSafetyLimitError("initial DIMACS identifiers exceed clause-id cap")
    if clause_count > limits.max_live_clauses:
        raise SATSafetyLimitError("initial DIMACS exceeds live-clause cap")
    if len(lines) != clause_count + 1:
        raise SATDimacsError("DIMACS header clause count mismatch")

    clauses: list[tuple[int, ...]] = []
    total_literals = 0
    largest_initial_variable = 0
    for clause_id, line in enumerate(lines[1:], start=1):
        if line.startswith(b" ") or line.endswith(b" ") or b"  " in line:
            raise SATDimacsError(f"DIMACS clause {clause_id} spacing is invalid")
        token_count = line.count(b" ") + 1
        if token_count - 1 > limits.max_initial_clause_width:
            raise SATSafetyLimitError("DIMACS initial clause-width cap exceeded")
        if total_literals + token_count - 1 > limits.max_initial_literals:
            raise SATSafetyLimitError("DIMACS initial literal cap exceeded")
        tokens = line.split(b" ")
        if not tokens or tokens[-1] != b"0":
            raise SATDimacsError(f"DIMACS clause {clause_id} needs one final 0")
        if any(token == b"0" for token in tokens[:-1]):
            raise SATDimacsError(f"DIMACS clause {clause_id} has an early 0")
        clause: list[int] = []
        observed: set[int] = set()
        for position, token in enumerate(tokens[:-1], start=1):
            try:
                literal = _bounded_signed_literal(
                    token,
                    variable_count=variable_count,
                    limits=limits,
                    label=f"DIMACS clause {clause_id} literal {position}",
                )
            except SATSchemaError as exc:
                raise SATDimacsError(str(exc)) from exc
            if literal in observed:
                raise SATDimacsError(f"DIMACS clause {clause_id} repeats a literal")
            if -literal in observed:
                raise SATDimacsError(f"DIMACS clause {clause_id} is tautological")
            observed.add(literal)
            clause.append(literal)
            largest_initial_variable = max(
                largest_initial_variable, abs(literal)
            )
        total_literals += len(clause)
        clauses.append(tuple(clause))
    return variable_count, largest_initial_variable, tuple(clauses)


def _parse_positive_id(token: bytes, limits: LRATLimits, label: str) -> int:
    return _bounded_unsigned(
        token, maximum=limits.max_clause_id, label=label, allow_zero=False
    )


def _scan_action_shape(line: bytes, *, action_index: int) -> _ActionShape:
    """Classify/count one canonical-space line without token allocation."""

    if line.startswith(b" ") or line.endswith(b" ") or b"  " in line:
        raise SATSchemaError(f"LRAT action {action_index} spacing is non-canonical")
    token_count = line.count(b" ") + 1
    token_index = 0
    cursor = 0
    first_is_one = False
    second_is_d = False
    d_count = 0
    zero_count = 0
    first_zero_index: int | None = None
    last_is_zero = False
    while cursor <= len(line):
        boundary = line.find(b" ", cursor)
        if boundary < 0:
            boundary = len(line)
        width = boundary - cursor
        is_one = width == 1 and line[cursor] == 49
        is_zero = width == 1 and line[cursor] == 48
        is_d = width == 1 and line[cursor] == 100
        if token_index == 0:
            first_is_one = is_one
        elif token_index == 1:
            second_is_d = is_d
        if is_d:
            d_count += 1
        if is_zero:
            zero_count += 1
            if first_zero_index is None:
                first_zero_index = token_index
        last_is_zero = is_zero
        token_index += 1
        if boundary == len(line):
            break
        cursor = boundary + 1
    if token_index != token_count:
        raise SATSchemaError(f"LRAT action {action_index} token accounting failed")

    if second_is_d:
        if not first_is_one or d_count != 1:
            raise SATSchemaError(
                f"LRAT deletion {action_index} must use exact prefix '1 d'"
            )
        if zero_count != 1 or not last_is_zero:
            raise SATSchemaError(
                f"LRAT deletion {action_index} requires one final 0"
            )
        deletion_count = token_count - 3
        if deletion_count <= 0:
            raise SATSchemaError(
                f"LRAT deletion {action_index} must delete at least one active id"
            )
        return _ActionShape(
            is_deletion=True,
            token_count=token_count,
            deletion_id_count=deletion_count,
        )

    if d_count or token_count < 3:
        raise SATSchemaError(f"LRAT action {action_index} has invalid grammar")
    if (
        zero_count != 2
        or not last_is_zero
        or first_zero_index is None
        or first_zero_index == 0
        or first_zero_index == token_count - 1
    ):
        raise SATSchemaError(
            f"LRAT addition {action_index} requires clause and hint terminators"
        )
    return _ActionShape(
        is_deletion=False,
        token_count=token_count,
        literal_count=first_zero_index - 1,
        hint_count=token_count - first_zero_index - 2,
    )


def _materialize_action_tokens(line: bytes) -> list[bytes]:
    """Allocation boundary reached only after all line-shape caps pass."""

    return line.split(b" ")


def _parse_action(
    line: bytes,
    *,
    largest_initial_variable: int,
    limits: LRATLimits,
    counters: _Counters,
    action_index: int,
    live_clause_count: int,
) -> _Addition | _Deletion:
    shape = _scan_action_shape(line, action_index=action_index)
    if counters.tokens + shape.token_count > limits.max_tokens:
        raise SATSafetyLimitError("LRAT token cap exceeded")
    counters.tokens += shape.token_count

    if shape.is_deletion:
        if counters.deletions + 1 > limits.max_deletions:
            raise SATSafetyLimitError("LRAT deletion-action cap exceeded")
        if (
            counters.deletion_ids + shape.deletion_id_count
            > limits.max_deletion_ids
        ):
            raise SATSafetyLimitError("LRAT deletion-id cap exceeded")
        tokens = _materialize_action_tokens(line)
        deletion_tokens = tokens[2:-1]
        ids = tuple(
            _parse_positive_id(
                token, limits, f"LRAT deletion {action_index} target"
            )
            for token in deletion_tokens
        )
        if any(left >= right for left, right in zip(ids, ids[1:])):
            raise SATSchemaError(
                f"LRAT deletion {action_index} targets must be sorted and unique"
            )
        counters.deletion_ids += shape.deletion_id_count
        return _Deletion(ids)

    if counters.additions + 1 > limits.max_additions:
        raise SATSafetyLimitError("LRAT addition-action cap exceeded")
    if live_clause_count >= limits.max_live_clauses:
        raise SATSafetyLimitError("LRAT live-clause cap exceeded")
    if counters.literals + shape.literal_count > limits.max_literals:
        raise SATSafetyLimitError("LRAT learned-literal cap exceeded")
    if counters.hints + shape.hint_count > limits.max_hints:
        raise SATSafetyLimitError("LRAT hint-token cap exceeded")
    tokens = _materialize_action_tokens(line)
    clause_id = _parse_positive_id(
        tokens[0], limits, f"LRAT addition {action_index} identifier"
    )
    try:
        clause_end = tokens.index(b"0", 1)
    except ValueError as exc:
        raise SATSchemaError(
            f"LRAT addition {action_index} has no clause terminator"
        ) from exc
    # Only materialize the two variable-size spans after their caller-tightened
    # caps have passed.  The whole token vector was likewise created only
    # after the global token cap above.
    literal_tokens = tokens[1:clause_end]
    clause: list[int] = []
    seen: set[int] = set()
    for position, token in enumerate(literal_tokens, start=1):
        literal = _bounded_learned_literal(
            token,
            largest_initial_variable=largest_initial_variable,
            limits=limits,
            label=f"LRAT addition {action_index} literal {position}",
        )
        if literal in seen:
            raise SATSchemaError(
                f"LRAT addition {action_index} repeats literal {literal}"
            )
        if -literal in seen:
            raise SATSchemaError(
                f"LRAT addition {action_index} learned clause is tautological"
            )
        seen.add(literal)
        clause.append(literal)
    counters.literals += shape.literal_count

    hint_tokens = tokens[clause_end + 1 : -1]
    counters.hints += shape.hint_count
    prefix: list[int] = []
    groups: list[tuple[int, list[int]]] = []
    for position, token in enumerate(hint_tokens, start=1):
        if token.startswith(b"-"):
            group_id = _parse_positive_id(
                token[1:],
                limits,
                f"LRAT addition {action_index} RAT group {position}",
            )
            groups.append((group_id, []))
        else:
            hint_id = _parse_positive_id(
                token,
                limits,
                f"LRAT addition {action_index} hint {position}",
            )
            if groups:
                groups[-1][1].append(hint_id)
            else:
                prefix.append(hint_id)
    if groups and not clause:
        raise SATSchemaError("an empty LRAT clause cannot use RAT groups")
    return _Addition(
        clause_id=clause_id,
        clause=tuple(clause),
        rup_hints=tuple(prefix),
        rat_groups=tuple((group_id, tuple(hints)) for group_id, hints in groups),
    )


def _literal_value(literal: int, assignment: dict[int, bool]) -> bool | None:
    value = assignment.get(abs(literal))
    if value is None:
        return None
    return value if literal > 0 else not value


def _reserve_literal_visits(
    counters: _Counters,
    limits: LRATLimits,
    amount: int,
    *,
    context: str,
) -> None:
    """Atomically reserve one complete semantic literal scan.

    Replay reserves the full clause width before inspecting its first literal;
    an early conflict does not refund work.  RAT partner processing reserves
    the full stored partner width because locating and skipping ``-pivot`` is
    itself a literal visit.  The partner is then scanned once, without
    materializing and re-scanning a remainder tuple.
    """

    if amount < 0:
        raise SATSchemaError("LRAT replay literal-visit accounting is invalid")
    if amount > limits.max_replay_literal_visits - counters.replay_literal_visits:
        raise SATSafetyLimitError(
            f"{context} exceeds the LRAT replay literal-visit cap"
        )
    counters.replay_literal_visits += amount


def _assume_clause_false(
    assignment: dict[int, bool],
    clause: tuple[int, ...],
    *,
    counters: _Counters,
    limits: LRATLimits,
    context: str,
) -> bool:
    """Add the negation of a clause; return whether assumptions conflict."""

    _reserve_literal_visits(counters, limits, len(clause), context=context)
    for literal in clause:
        required = literal < 0
        variable = abs(literal)
        existing = assignment.get(variable)
        if existing is not None and existing != required:
            return True
        assignment[variable] = required
    return False


def _assume_rat_partner_remainder_false(
    assignment: dict[int, bool],
    partner: tuple[int, ...],
    pivot: int,
    *,
    counters: _Counters,
    limits: LRATLimits,
    context: str,
) -> bool:
    """Negate ``partner`` except ``-pivot`` in one accounted scan."""

    _reserve_literal_visits(counters, limits, len(partner), context=context)
    skipped_pivot = False
    for literal in partner:
        if literal == -pivot:
            if skipped_pivot:
                raise SATSchemaError("LRAT RAT partner repeats the negated pivot")
            skipped_pivot = True
            continue
        required = literal < 0
        variable = abs(literal)
        existing = assignment.get(variable)
        if existing is not None and existing != required:
            return True
        assignment[variable] = required
    if not skipped_pivot:
        raise SATSchemaError("LRAT RAT partner omits the negated pivot")
    return False


def _apply_unit_hint(
    active: dict[int, tuple[int, ...]],
    assignment: dict[int, bool],
    hint_id: int,
    *,
    counters: _Counters,
    limits: LRATLimits,
) -> bool:
    """Apply one active unit/conflict hint; return true exactly on conflict."""

    clause = active.get(hint_id)
    if clause is None:
        raise SATSchemaError(f"LRAT hint {hint_id} is future, deleted, or inactive")
    _reserve_literal_visits(
        counters,
        limits,
        len(clause),
        context=f"LRAT hint {hint_id}",
    )
    unassigned: list[int] = []
    for literal in clause:
        value = _literal_value(literal, assignment)
        if value is True:
            raise SATSchemaError(f"LRAT hint {hint_id} names a satisfied clause")
        if value is None:
            unassigned.append(literal)
            if len(unassigned) > 1:
                raise SATSchemaError(f"LRAT hint {hint_id} is not unit or conflicting")
    if not unassigned:
        return True
    unit = unassigned[0]
    assignment[abs(unit)] = unit > 0
    return False


def _require_guided_conflict(
    active: dict[int, tuple[int, ...]],
    assignment: dict[int, bool],
    hints: tuple[int, ...],
    *,
    label: str,
    counters: _Counters,
    limits: LRATLimits,
) -> None:
    if not hints:
        raise SATSchemaError(f"{label} has no hint proving a conflict")
    for index, hint_id in enumerate(hints):
        conflict = _apply_unit_hint(
            active,
            assignment,
            hint_id,
            counters=counters,
            limits=limits,
        )
        if conflict:
            if index != len(hints) - 1:
                raise SATSchemaError(f"{label} contains hints after its conflict")
            return
    raise SATSchemaError(f"{label} does not derive a conflict")


def _apply_nonconflicting_prefix(
    active: dict[int, tuple[int, ...]],
    assignment: dict[int, bool],
    hints: tuple[int, ...],
    *,
    label: str,
    counters: _Counters,
    limits: LRATLimits,
) -> None:
    for hint_id in hints:
        if _apply_unit_hint(
            active,
            assignment,
            hint_id,
            counters=counters,
            limits=limits,
        ):
            raise SATSchemaError(
                f"{label} already proves RUP and must use the flat RUP grammar"
            )


def _validate_references_active(
    active: dict[int, tuple[int, ...]], addition: _Addition
) -> None:
    references = list(addition.rup_hints)
    for group_id, group_hints in addition.rat_groups:
        references.append(group_id)
        references.extend(group_hints)
    for reference in references:
        if reference not in active:
            raise SATSchemaError(
                f"LRAT reference {reference} is future, deleted, or inactive"
            )


def _index_insert(
    literal_index: dict[int, dict[int, None]],
    clause_id: int,
    clause: tuple[int, ...],
) -> None:
    for literal in clause:
        literal_index.setdefault(literal, {})[clause_id] = None


def _index_delete(
    literal_index: dict[int, dict[int, None]],
    clause_id: int,
    clause: tuple[int, ...],
) -> None:
    for literal in clause:
        identifiers = literal_index.get(literal)
        if identifiers is None or clause_id not in identifiers:
            raise SATSchemaError("LRAT literal index is inconsistent")
        identifiers.pop(clause_id)
        if not identifiers:
            del literal_index[literal]


def _check_addition(
    active: dict[int, tuple[int, ...]],
    literal_index: dict[int, dict[int, None]],
    addition: _Addition,
    counters: _Counters,
    limits: LRATLimits,
) -> None:
    _validate_references_active(active, addition)
    assumptions: dict[int, bool] = {}
    if _assume_clause_false(
        assumptions,
        addition.clause,
        counters=counters,
        limits=limits,
        context=f"LRAT addition {addition.clause_id} assumptions",
    ):
        raise SATSchemaError("LRAT learned clauses must be non-tautological")

    if not addition.rat_groups:
        # Lean 4.32.2's exact text parser maps an action with no negative RAT
        # group to RUP.  The strict v1 subset follows that grammar and thus
        # deliberately excludes vacuous-RAT-only additions.
        _require_guided_conflict(
            active,
            assumptions,
            addition.rup_hints,
            label=f"LRAT RUP addition {addition.clause_id}",
            counters=counters,
            limits=limits,
        )
        return

    pivot = addition.clause[0]
    # Dense clause ids are inserted in ascending order.  Dict keys retain that
    # order across O(1) deletion, so no attacker-amplifiable sort is needed.
    expected_groups = tuple(literal_index.get(-pivot, ()))
    actual_groups = tuple(group_id for group_id, _ in addition.rat_groups)
    if actual_groups != expected_groups:
        raise SATSchemaError(
            f"LRAT RAT addition {addition.clause_id} has incomplete, duplicate, "
            "or out-of-order pivot coverage"
        )

    _apply_nonconflicting_prefix(
        active,
        assumptions,
        addition.rup_hints,
        label=f"LRAT RAT addition {addition.clause_id}",
        counters=counters,
        limits=limits,
    )
    for group_id, hints in addition.rat_groups:
        _reserve_literal_visits(
            counters,
            limits,
            len(assumptions),
            context=f"LRAT RAT group {group_id} assignment copy",
        )
        rat_assignment = dict(assumptions)
        source_clause = active[group_id]
        # LRAT proves AT for C ∪ (D \ {-pivot}).  ``assumptions`` already
        # negates all of C (including the pivot); add the negation of the
        # partner remainder before replaying this group's guided conflict.
        immediate_conflict = _assume_rat_partner_remainder_false(
            rat_assignment,
            source_clause,
            pivot,
            counters=counters,
            limits=limits,
            context=f"LRAT RAT partner {group_id}",
        )
        if immediate_conflict:
            if hints:
                raise SATSchemaError(
                    f"LRAT RAT group {group_id} has hints after immediate conflict"
                )
        else:
            _require_guided_conflict(
                active,
                rat_assignment,
                hints,
                label=f"LRAT RAT group {group_id}",
                counters=counters,
                limits=limits,
            )


def _replay(
    largest_initial_variable: int,
    initial_clauses: tuple[tuple[int, ...], ...],
    proof_payload: bytes,
    limits: LRATLimits,
) -> tuple[_Counters, int]:
    line_count = _precheck_payload(
        proof_payload,
        byte_limit=limits.max_proof_bytes,
        line_limit=limits.max_proof_line_bytes,
        line_count_limit=limits.max_actions,
        label="LRAT proof",
    )
    active = {
        clause_id: clause
        for clause_id, clause in enumerate(initial_clauses, start=1)
    }
    counters = _Counters()
    literal_index: dict[int, dict[int, None]] = {}
    for clause_id, clause in active.items():
        _reserve_literal_visits(
            counters,
            limits,
            len(clause),
            context=f"LRAT initial clause {clause_id} index insertion",
        )
        _index_insert(literal_index, clause_id, clause)
    if len(active) > limits.max_live_clauses:
        raise SATSafetyLimitError("initial formula exceeds LRAT live-clause cap")
    next_addition_id = len(initial_clauses) + 1
    if next_addition_id > limits.max_clause_id + 1:
        raise SATSafetyLimitError("initial formula exceeds LRAT clause-id cap")
    final_empty_id: int | None = None

    lines = proof_payload[:-1].split(b"\n")
    if len(lines) != line_count:
        raise SATSchemaError("LRAT line accounting failed")
    for action_index, line in enumerate(lines, start=1):
        counters.actions += 1
        action = _parse_action(
            line,
            largest_initial_variable=largest_initial_variable,
            limits=limits,
            counters=counters,
            action_index=action_index,
            live_clause_count=len(active),
        )
        if isinstance(action, _Deletion):
            counters.deletions += 1
            if counters.deletions > limits.max_deletions:
                raise SATSafetyLimitError("LRAT deletion-action cap exceeded")
            for clause_id in action.clause_ids:
                if clause_id not in active:
                    raise SATSchemaError(
                        f"LRAT deletion target {clause_id} is not active"
                    )
            for clause_id in action.clause_ids:
                _reserve_literal_visits(
                    counters,
                    limits,
                    len(active[clause_id]),
                    context=f"LRAT clause {clause_id} index deletion",
                )
                _index_delete(literal_index, clause_id, active[clause_id])
                del active[clause_id]
            continue

        counters.additions += 1
        if counters.additions > limits.max_additions:
            raise SATSafetyLimitError("LRAT addition-action cap exceeded")
        if action.clause_id != next_addition_id:
            raise SATSchemaError(
                f"LRAT addition id {action.clause_id} is not dense expected id "
                f"{next_addition_id}"
            )
        if action.clause_id > limits.max_clause_id:
            raise SATSafetyLimitError("LRAT clause-id cap exceeded")
        _check_addition(active, literal_index, action, counters, limits)
        if len(active) + 1 > limits.max_live_clauses:
            raise SATSafetyLimitError("LRAT live-clause cap exceeded")
        _reserve_literal_visits(
            counters,
            limits,
            len(action.clause),
            context=f"LRAT learned clause {action.clause_id} index insertion",
        )
        active[action.clause_id] = action.clause
        _index_insert(literal_index, action.clause_id, action.clause)
        next_addition_id += 1
        if not action.clause:
            if action_index != line_count:
                raise SATSchemaError(
                    "the empty-clause addition must be the final LRAT action"
                )
            final_empty_id = action.clause_id

    if final_empty_id is None:
        raise SATSchemaError("final LRAT action must add a newly verified empty clause")
    return counters, final_empty_id


def replay_lrat(
    formula_payload: bytes,
    proof_payload: bytes,
    *,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> LRATReplayResult:
    """Strictly parse and replay every action against the exact raw formula."""

    checked_limits = require_lrat_limits(limits)
    try:
        variable_count, largest_initial_variable, initial_clauses = _parse_formula(
            formula_payload, checked_limits
        )
        counters, final_empty_id = _replay(
            largest_initial_variable,
            initial_clauses,
            proof_payload,
            checked_limits,
        )
        return LRATReplayResult(
            formula_payload_digest=_digest(formula_payload),
            proof_payload_digest=_digest(proof_payload),
            formula_variable_count=variable_count,
            formula_clause_count=len(initial_clauses),
            proof_byte_count=len(proof_payload),
            proof_step_count=counters.actions,
            addition_count=counters.additions,
            deletion_count=counters.deletions,
            final_empty_clause_id=final_empty_id,
        )
    except RecursionError as exc:
        raise SATSafetyLimitError("LRAT replay exceeded structural safety limits") from exc


def verify_lrat(
    formula_payload: bytes,
    proof_payload: bytes,
    *,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> bool:
    """Return true after strict replay; malformed or invalid evidence is typed."""

    replay_lrat(formula_payload, proof_payload, limits=limits)
    return True


__all__ = [
    "DEFAULT_LRAT_LIMITS",
    "LRATLimits",
    "LRATReplayResult",
    "LRAT_WIRE_PROFILE",
    "replay_lrat",
    "verify_lrat",
]
