"""Second, independent raw DIMACS/LRAT conformance replay.

This path intentionally does not import :mod:`proofgraph_sat.lrat`, the SAT
semantics, or either DIMACS parser.  It uses a regex/text parser and a signed
literal assignment set instead of the primary checker's byte parser and
boolean map.  Like the primary path, success is local and unregistered.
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


_CNF_HEADER = re.compile(r"p cnf (0|[1-9][0-9]*) (0|[1-9][0-9]*)\Z")
_CNF_CLAUSE = re.compile(r"(?:-?[1-9][0-9]* )*0\Z")
_PROOF_LINE = re.compile(r"(?:d|0|-?[1-9][0-9]*)(?: (?:d|0|-?[1-9][0-9]*))*\Z")


@dataclass(frozen=True, slots=True)
class IndependentLRATReplayResult:
    """Facts recomputed by the independent local implementation."""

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


def _raw_lines_precheck(
    raw: bytes,
    *,
    byte_cap: int,
    line_cap: int,
    line_count_cap: int,
    context: str,
) -> int:
    """Validate/count raw lines before decode or split allocation."""

    if type(raw) is not bytes:
        raise SATSchemaError(f"{context} must be exactly bytes")
    if len(raw) > byte_cap:
        raise SATSafetyLimitError(f"{context} byte cap exceeded")
    if not raw or not raw.endswith(b"\n") or raw.endswith(b"\n\n"):
        raise SATSchemaError(f"{context} needs exactly one final LF")
    line_count = 0
    line_width = 0
    for byte in raw:
        if byte == 10:
            if line_width == 0:
                raise SATSchemaError(f"{context} contains a blank line")
            line_count += 1
            if line_count > line_count_cap:
                raise SATSafetyLimitError(f"{context} line/action cap exceeded")
            line_width = 0
            continue
        if byte in (0, 9, 13):
            raise SATSchemaError(f"{context} forbids CR, tab, and NUL")
        if byte > 0x7F:
            raise SATSchemaError(f"{context} is not ASCII")
        line_width += 1
        if line_width > line_cap:
            raise SATSafetyLimitError(f"{context} line-byte cap exceeded")
    return line_count


def _hash(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _natural(text: str, ceiling: int, context: str, zero_ok: bool = False) -> int:
    if not text or not text.isascii() or not text.isdecimal():
        raise SATSchemaError(f"{context}: expected canonical decimal digits")
    if len(text) != 1 and text[0] == "0":
        raise SATSchemaError(f"{context}: leading zero is forbidden")
    if text == "0" and not zero_ok:
        raise SATSchemaError(f"{context}: zero is forbidden")
    cap = str(ceiling)
    if len(text) > len(cap) or (len(text) == len(cap) and text > cap):
        raise SATSafetyLimitError(f"{context}: exceeds cap {ceiling}")
    return int(text)


def _signed_literal(
    text: str, variables: int, limits: LRATLimits, context: str
) -> int:
    is_negative = text.startswith("-")
    unsigned = text[1:] if is_negative else text
    magnitude = _natural(unsigned, limits.max_variables, context)
    if magnitude > variables:
        raise SATSchemaError(f"{context}: variable is outside DIMACS header")
    return -magnitude if is_negative else magnitude


def _learned_literal(
    text: str,
    largest_initial_variable: int,
    limits: LRATLimits,
    context: str,
) -> int:
    """Parse a learned literal using the independently derived Lean bound."""

    is_negative = text.startswith("-")
    unsigned = text[1:] if is_negative else text
    magnitude = _natural(unsigned, limits.max_variables, context)
    if magnitude > largest_initial_variable:
        raise SATSchemaError(
            f"{context}: variable did not occur in the initial DIMACS clauses"
        )
    return -magnitude if is_negative else magnitude


def _formula_parts(
    raw: bytes, limits: LRATLimits
) -> tuple[int, int, tuple[tuple[int, ...], ...]]:
    try:
        newline_count = _raw_lines_precheck(
            raw,
            byte_cap=limits.max_formula_bytes,
            line_cap=limits.max_formula_line_bytes,
            line_count_cap=limits.max_initial_clauses + 1,
            context="independent LRAT formula",
        )
    except SATSchemaError as exc:
        raise SATDimacsError(str(exc)) from exc
    try:
        source = raw.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise SATDimacsError("independent LRAT formula is not ASCII") from exc
    lines = source[:-1].split("\n")
    if len(lines) != newline_count or any(line == "" for line in lines):
        raise SATDimacsError("independent LRAT formula contains a blank line")

    matched = _CNF_HEADER.fullmatch(lines[0])
    if matched is None:
        raise SATDimacsError("independent DIMACS header is non-canonical")
    try:
        variables = _natural(
            matched.group(1), limits.max_variables, "DIMACS variable count", True
        )
        declared = _natural(
            matched.group(2),
            limits.max_initial_clauses,
            "DIMACS clause count",
            True,
        )
    except SATSchemaError as exc:
        raise SATDimacsError(str(exc)) from exc
    if declared > limits.max_clause_id:
        raise SATSafetyLimitError("independent initial clause-id cap exceeded")
    if declared > limits.max_live_clauses:
        raise SATSafetyLimitError("independent initial live-clause cap exceeded")
    clause_lines = lines[1:]
    if len(clause_lines) != declared:
        raise SATDimacsError("independent DIMACS clause count mismatch")

    answer: list[tuple[int, ...]] = []
    literal_count = 0
    largest_initial_variable = 0
    for clause_id, line in enumerate(clause_lines, start=1):
        # Count the prospective semantic span before regex work or token-list
        # allocation.  On a canonical clause, one space precedes each literal
        # terminator and this count is exactly the clause width.
        width = line.count(" ")
        if width > limits.max_initial_clause_width:
            raise SATSafetyLimitError("independent DIMACS clause-width cap exceeded")
        if literal_count + width > limits.max_initial_literals:
            raise SATSafetyLimitError("independent DIMACS literal cap exceeded")
        if _CNF_CLAUSE.fullmatch(line) is None:
            raise SATDimacsError(f"independent DIMACS clause {clause_id} malformed")
        members: list[int] = []
        membership: set[int] = set()
        for ordinal, token in enumerate(line.split(" ")[:-1], start=1):
            try:
                literal = _signed_literal(
                    token,
                    variables,
                    limits,
                    f"DIMACS clause {clause_id} literal {ordinal}",
                )
            except SATSchemaError as exc:
                raise SATDimacsError(str(exc)) from exc
            if literal in membership:
                raise SATDimacsError("independent DIMACS repeats a literal")
            if -literal in membership:
                raise SATDimacsError("independent DIMACS contains a tautology")
            membership.add(literal)
            members.append(literal)
            magnitude = -literal if literal < 0 else literal
            if magnitude > largest_initial_variable:
                largest_initial_variable = magnitude
        literal_count += len(members)
        answer.append(tuple(members))
    return variables, largest_initial_variable, tuple(answer)


def _proof_lines(raw: bytes, limits: LRATLimits) -> list[str]:
    action_count = _raw_lines_precheck(
        raw,
        byte_cap=limits.max_proof_bytes,
        line_cap=limits.max_proof_line_bytes,
        line_count_cap=limits.max_actions,
        context="independent LRAT proof",
    )
    try:
        text = raw.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise SATSchemaError("independent LRAT proof is not ASCII") from exc
    lines = text[:-1].split("\n")
    if len(lines) != action_count or any(not line for line in lines):
        raise SATSchemaError("independent LRAT proof contains a blank line")
    return lines


@dataclass(frozen=True, slots=True)
class _LineShape:
    deletion: bool
    tokens: int
    literals: int = 0
    hints: int = 0
    deletion_ids: int = 0


@dataclass(slots=True)
class _SemanticWork:
    """Independently account complete semantic clause scans."""

    literal_visits: int = 0

    def reserve(self, width: int, maximum: int, context: str) -> None:
        """Reserve ``width`` visits before scanning; early exits are not refunded."""

        if width < 0:
            raise SATSchemaError(
                "independent LRAT literal-visit accounting is invalid"
            )
        if width > maximum - self.literal_visits:
            raise SATSafetyLimitError(
                f"{context}: independent LRAT replay literal-visit cap exceeded"
            )
        self.literal_visits += width


def _line_shape(line: str, action_number: int) -> _LineShape:
    """Count/classify a line before allocating its token vector."""

    token_total = line.count(" ") + 1
    token_index = 0
    cursor = 0
    first_one = False
    second_d = False
    d_total = 0
    zero_total = 0
    first_zero: int | None = None
    last_zero = False
    while cursor <= len(line):
        boundary = line.find(" ", cursor)
        if boundary < 0:
            boundary = len(line)
        width = boundary - cursor
        is_one = width == 1 and line[cursor] == "1"
        is_zero = width == 1 and line[cursor] == "0"
        is_d = width == 1 and line[cursor] == "d"
        if token_index == 0:
            first_one = is_one
        elif token_index == 1:
            second_d = is_d
        if is_d:
            d_total += 1
        if is_zero:
            zero_total += 1
            if first_zero is None:
                first_zero = token_index
        last_zero = is_zero
        token_index += 1
        if boundary == len(line):
            break
        cursor = boundary + 1
    if token_index != token_total:
        raise SATSchemaError("independent LRAT token accounting failed")
    if second_d:
        if not first_one or d_total != 1 or zero_total != 1 or not last_zero:
            raise SATSchemaError("independent deletion prefix/terminator invalid")
        count = token_total - 3
        if count <= 0:
            raise SATSchemaError(
                "independent LRAT deletion must name an active id"
            )
        return _LineShape(True, token_total, deletion_ids=count)
    if (
        d_total
        or token_total < 3
        or zero_total != 2
        or not last_zero
        or first_zero is None
        or first_zero == 0
        or first_zero == token_total - 1
    ):
        raise SATSchemaError(
            f"independent LRAT addition {action_number} grammar is invalid"
        )
    return _LineShape(
        False,
        token_total,
        literals=first_zero - 1,
        hints=token_total - first_zero - 2,
    )


def _tokenize_line(line: str) -> list[str]:
    """Allocation boundary used only after every applicable span cap passes."""

    return line.split(" ")


def _id(token: str, limits: LRATLimits, context: str) -> int:
    return _natural(token, limits.max_clause_id, context)


def _clause_false_assumptions(
    truths: set[int],
    clause: tuple[int, ...],
    work: _SemanticWork,
    limits: LRATLimits,
    context: str,
) -> bool:
    """Record signed literals known true while negating ``clause``."""

    work.reserve(len(clause), limits.max_replay_literal_visits, context)
    for literal in clause:
        wanted = -literal
        if -wanted in truths:
            return True
        truths.add(wanted)
    return False


def _partner_remainder_false(
    truths: set[int],
    partner: tuple[int, ...],
    pivot: int,
    work: _SemanticWork,
    limits: LRATLimits,
    context: str,
) -> bool:
    """Negate a RAT partner remainder in one complete accounted scan.

    The reservation includes the stored ``-pivot`` literal because locating
    and skipping it is work.  No remainder tuple is allocated or scanned a
    second time.
    """

    work.reserve(len(partner), limits.max_replay_literal_visits, context)
    opposite = -pivot
    found_opposite = False
    for literal in partner:
        if literal == opposite:
            if found_opposite:
                raise SATSchemaError(
                    "independent LRAT RAT partner repeats the opposite pivot"
                )
            found_opposite = True
            continue
        wanted = -literal
        if -wanted in truths:
            return True
        truths.add(wanted)
    if not found_opposite:
        raise SATSchemaError(
            "independent LRAT RAT partner omits the opposite pivot"
        )
    return False


def _one_hint(
    database: dict[int, tuple[int, ...]],
    truths: set[int],
    hint: int,
    work: _SemanticWork,
    limits: LRATLimits,
) -> bool:
    candidate = database.get(hint)
    if candidate is None:
        raise SATSchemaError(
            f"independent LRAT hint {hint} is future, deleted, or inactive"
        )
    work.reserve(
        len(candidate),
        limits.max_replay_literal_visits,
        f"independent LRAT hint {hint}",
    )
    unknown: int | None = None
    for literal in candidate:
        if literal in truths:
            raise SATSchemaError(
                f"independent LRAT hint {hint} is already satisfied"
            )
        if -literal not in truths:
            if unknown is not None:
                raise SATSchemaError(
                    f"independent LRAT hint {hint} is not unit/conflicting"
                )
            unknown = literal
    if unknown is None:
        return True
    truths.add(unknown)
    return False


def _conflict_trace(
    database: dict[int, tuple[int, ...]],
    truths: set[int],
    hints: tuple[int, ...],
    context: str,
    work: _SemanticWork,
    limits: LRATLimits,
) -> None:
    if len(hints) == 0:
        raise SATSchemaError(f"{context} omits its conflict trace")
    last_index = len(hints) - 1
    for index, hint in enumerate(hints):
        if _one_hint(database, truths, hint, work, limits):
            if index != last_index:
                raise SATSchemaError(f"{context} has ignored trailing hints")
            return
    raise SATSchemaError(f"{context} never reaches conflict")


def _rat_prefix(
    database: dict[int, tuple[int, ...]],
    truths: set[int],
    hints: tuple[int, ...],
    context: str,
    work: _SemanticWork,
    limits: LRATLimits,
) -> None:
    for hint in hints:
        if _one_hint(database, truths, hint, work, limits):
            raise SATSchemaError(f"{context} is RUP but was encoded as RAT")


def _parse_addition(
    words: list[str],
    action_number: int,
    largest_initial_variable: int,
    limits: LRATLimits,
    *,
    remaining_literals: int,
    remaining_hints: int,
) -> tuple[int, tuple[int, ...], tuple[int, ...], tuple[tuple[int, tuple[int, ...]], ...]]:
    clause_id = _id(words[0], limits, f"addition {action_number} id")
    first_zero: int | None = None
    zero_count = 0
    for index, word in enumerate(words):
        if word == "0":
            zero_count += 1
            if first_zero is None:
                first_zero = index
    if (
        zero_count != 2
        or words[-1] != "0"
        or first_zero is None
        or first_zero == 0
    ):
        raise SATSchemaError(
            f"independent LRAT addition {action_number} needs exactly two 0s"
        )
    split = first_zero
    literal_span = split - 1
    hint_span = len(words) - split - 2
    if literal_span > remaining_literals:
        raise SATSafetyLimitError("independent LRAT learned-literal cap exceeded")
    if hint_span > remaining_hints:
        raise SATSafetyLimitError("independent LRAT hint cap exceeded")
    clause_members: list[int] = []
    membership: set[int] = set()
    for ordinal, word in enumerate(words[1:split], start=1):
        literal = _learned_literal(
            word,
            largest_initial_variable,
            limits,
            f"addition {action_number} literal {ordinal}",
        )
        if literal in membership or -literal in membership:
            raise SATSchemaError(
                f"independent LRAT addition {action_number} is duplicate/tautological"
            )
        membership.add(literal)
        clause_members.append(literal)

    prefix: list[int] = []
    collected: list[tuple[int, list[int]]] = []
    for ordinal, word in enumerate(words[split + 1 : -1], start=1):
        if word.startswith("-"):
            collected.append(
                (
                    _id(
                        word[1:],
                        limits,
                        f"addition {action_number} RAT group {ordinal}",
                    ),
                    [],
                )
            )
        else:
            reference = _id(
                word, limits, f"addition {action_number} hint {ordinal}"
            )
            if collected:
                collected[-1][1].append(reference)
            else:
                prefix.append(reference)
    if collected and len(clause_members) == 0:
        raise SATSchemaError("independent empty addition cannot be RAT")
    return (
        clause_id,
        tuple(clause_members),
        tuple(prefix),
        tuple((target, tuple(hints)) for target, hints in collected),
    )


def _prove_addition(
    database: dict[int, tuple[int, ...]],
    occurrence_index: dict[int, dict[int, None]],
    clause_id: int,
    learned: tuple[int, ...],
    prefix: tuple[int, ...],
    groups: tuple[tuple[int, tuple[int, ...]], ...],
    work: _SemanticWork,
    limits: LRATLimits,
) -> None:
    all_references: list[int] = list(prefix)
    for target, hints in groups:
        all_references.append(target)
        all_references.extend(hints)
    if any(reference not in database for reference in all_references):
        raise SATSchemaError(
            f"independent LRAT addition {clause_id} uses an inactive reference"
        )

    base_truths: set[int] = set()
    if _clause_false_assumptions(
        base_truths,
        learned,
        work,
        limits,
        f"independent LRAT addition {clause_id} assumptions",
    ):
        raise SATSchemaError("independent LRAT learned clause is tautological")
    if not groups:
        # The frozen subset follows Lean 4.32.2's text parser: absent negative
        # groups means RUP, not vacuous RAT.
        _conflict_trace(
            database,
            base_truths,
            prefix,
            f"independent RUP {clause_id}",
            work,
            limits,
        )
        return

    pivot = learned[0]
    needed = tuple(occurrence_index.get(-pivot, ()))
    supplied = tuple(target for target, _ in groups)
    if supplied != needed:
        raise SATSchemaError(
            f"independent RAT {clause_id} pivot coverage is not exact ascending"
        )
    _rat_prefix(
        database,
        base_truths,
        prefix,
        f"independent RAT {clause_id}",
        work,
        limits,
    )
    for target, hints in groups:
        work.reserve(
            len(base_truths),
            limits.max_replay_literal_visits,
            f"independent LRAT RAT group {target} truth-set copy",
        )
        local_truths = base_truths.copy()
        # LRAT's RAT check is AT of C ∪ (D \ {-pivot}); base_truths is the
        # negation of all C, and this adds the partner-remainder negation.
        immediate = _partner_remainder_false(
            local_truths,
            database[target],
            pivot,
            work,
            limits,
            f"independent LRAT RAT partner {target}",
        )
        if immediate:
            if hints:
                raise SATSchemaError(
                    f"independent RAT group {target} ignores trailing hints"
                )
            continue
        _conflict_trace(
            database,
            local_truths,
            hints,
            f"independent RAT group {target}",
            work,
            limits,
        )


def independent_replay_lrat(
    formula_payload: bytes,
    proof_payload: bytes,
    *,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> IndependentLRATReplayResult:
    """Independently parse both blobs and replay the complete strict trace."""

    checked = require_lrat_limits(limits)
    try:
        variables, largest_initial_variable, initial = _formula_parts(
            formula_payload, checked
        )
        lines = _proof_lines(proof_payload, checked)
        database = {
            identifier: clause for identifier, clause in enumerate(initial, start=1)
        }
        # This implementation derives its own insertion-ordered occurrence
        # maps. Dense ids enter in ascending order, dict deletion is O(1), and
        # surviving key iteration stays ascending without database scans or
        # quadratic list shifts.
        occurrence_index: dict[int, dict[int, None]] = {}
        semantic_work = _SemanticWork()
        for identifier, clause in database.items():
            semantic_work.reserve(
                len(clause),
                checked.max_replay_literal_visits,
                f"independent LRAT initial clause {identifier} index insertion",
            )
            for literal in clause:
                occurrence_index.setdefault(literal, {})[identifier] = None
        expected_id = len(initial) + 1
        action_total = 0
        token_total = 0
        additions = 0
        deletions = 0
        learned_literals = 0
        hint_tokens = 0
        deletion_ids = 0
        final_empty: int | None = None

        for action_number, line in enumerate(lines, start=1):
            action_total += 1
            shape = _line_shape(line, action_number)
            if token_total + shape.tokens > checked.max_tokens:
                raise SATSafetyLimitError("independent LRAT token cap exceeded")
            token_total += shape.tokens
            if shape.deletion:
                if deletions + 1 > checked.max_deletions:
                    raise SATSafetyLimitError(
                        "independent LRAT deletion-action cap exceeded"
                    )
                if deletion_ids + shape.deletion_ids > checked.max_deletion_ids:
                    raise SATSafetyLimitError(
                        "independent LRAT deletion-id cap exceeded"
                    )
            else:
                if additions + 1 > checked.max_additions:
                    raise SATSafetyLimitError("independent LRAT addition cap exceeded")
                if len(database) >= checked.max_live_clauses:
                    raise SATSafetyLimitError(
                        "independent LRAT live-clause cap exceeded"
                    )
                if learned_literals + shape.literals > checked.max_literals:
                    raise SATSafetyLimitError(
                        "independent LRAT learned-literal cap exceeded"
                    )
                if hint_tokens + shape.hints > checked.max_hints:
                    raise SATSafetyLimitError("independent LRAT hint cap exceeded")
            # Grammar regex and token-vector allocation both occur only after
            # the caller-tightened action and semantic-span caps above.
            if _PROOF_LINE.fullmatch(line) is None:
                raise SATSchemaError(
                    "independent LRAT tokenization is non-canonical"
                )
            # Do not split/materialize this line until its contribution has
            # passed every applicable caller-tightened span cap.
            words = _tokenize_line(line)

            if shape.deletion:
                deletions += 1
                if words[0] != "1" or words[-1] != "0":
                    raise SATSchemaError("independent deletion prefix/terminator invalid")
                if any(word in {"0", "d"} for word in words[2:-1]):
                    raise SATSchemaError("independent deletion contains invalid token")
                targets = tuple(
                    _id(word, checked, f"deletion {action_number} target")
                    for word in words[2:-1]
                )
                deletion_ids += shape.deletion_ids
                if any(left >= right for left, right in zip(targets, targets[1:])):
                    raise SATSchemaError(
                        "independent deletion ids must be sorted and unique"
                    )
                if any(target not in database for target in targets):
                    raise SATSchemaError("independent deletion target is inactive")
                for target in targets:
                    semantic_work.reserve(
                        len(database[target]),
                        checked.max_replay_literal_visits,
                        f"independent LRAT clause {target} index deletion",
                    )
                    for literal in database[target]:
                        identifiers = occurrence_index.get(literal)
                        if identifiers is None:
                            raise SATSchemaError(
                                "independent LRAT occurrence index is inconsistent"
                            )
                        try:
                            identifiers.pop(target)
                        except KeyError as exc:
                            raise SATSchemaError(
                                "independent LRAT occurrence index is inconsistent"
                            ) from exc
                        if not identifiers:
                            del occurrence_index[literal]
                    database.pop(target)
                continue

            if "d" in words:
                raise SATSchemaError("independent LRAT has misplaced deletion marker")
            additions += 1
            clause_id, learned, prefix, groups = _parse_addition(
                words,
                action_number,
                largest_initial_variable,
                checked,
                remaining_literals=checked.max_literals - learned_literals,
                remaining_hints=checked.max_hints - hint_tokens,
            )
            learned_literals += shape.literals
            hint_tokens += shape.hints
            if clause_id != expected_id:
                raise SATSchemaError(
                    f"independent LRAT expected dense id {expected_id}, got {clause_id}"
                )
            if clause_id > checked.max_clause_id:
                raise SATSafetyLimitError("independent LRAT clause-id cap exceeded")
            _prove_addition(
                database,
                occurrence_index,
                clause_id,
                learned,
                prefix,
                groups,
                semantic_work,
                checked,
            )
            semantic_work.reserve(
                len(learned),
                checked.max_replay_literal_visits,
                f"independent LRAT learned clause {clause_id} index insertion",
            )
            database[clause_id] = learned
            for literal in learned:
                occurrence_index.setdefault(literal, {})[clause_id] = None
            expected_id += 1
            if not learned:
                if action_number != len(lines):
                    raise SATSchemaError(
                        "independent empty addition occurs before final action"
                    )
                final_empty = clause_id

        if action_total > checked.max_actions:
            raise SATSafetyLimitError("independent LRAT action cap exceeded")
        if final_empty is None:
            raise SATSchemaError(
                "independent LRAT final action must add a fresh empty clause"
            )
        return IndependentLRATReplayResult(
            formula_payload_digest=_hash(formula_payload),
            proof_payload_digest=_hash(proof_payload),
            formula_variable_count=variables,
            formula_clause_count=len(initial),
            proof_byte_count=len(proof_payload),
            proof_step_count=action_total,
            addition_count=additions,
            deletion_count=deletions,
            final_empty_clause_id=final_empty,
        )
    except RecursionError as exc:
        raise SATSafetyLimitError(
            "independent LRAT replay exceeded structural safety limits"
        ) from exc


def independent_verify_lrat(
    formula_payload: bytes,
    proof_payload: bytes,
    *,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> bool:
    """Return true only after the independent strict replay succeeds."""

    independent_replay_lrat(formula_payload, proof_payload, limits=limits)
    return True


__all__ = [
    "DEFAULT_LRAT_LIMITS",
    "IndependentLRATReplayResult",
    "LRATLimits",
    "LRAT_WIRE_PROFILE",
    "independent_replay_lrat",
    "independent_verify_lrat",
]
