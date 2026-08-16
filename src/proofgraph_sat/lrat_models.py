"""Semantics-free resource limits for local LRAT conformance replay.

This incubator profile is intentionally small enough for an in-memory Python
conformance checker.  It is not the future streaming profile needed for large
solver certificates, and importing it grants no ProofGraph evidence authority.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import SATSafetyLimitError


LRAT_WIRE_PROFILE = "dense-full-lrat-text-v1"

MAX_LRAT_FORMULA_BYTES = 16 * 1024 * 1024
MAX_LRAT_FORMULA_LINE_BYTES = 1024 * 1024
MAX_LRAT_VARIABLES = 1_000_000
MAX_LRAT_INITIAL_CLAUSES = 1_000_000
MAX_LRAT_INITIAL_LITERALS = 4_000_000
MAX_LRAT_INITIAL_CLAUSE_WIDTH = 100_000

MAX_LRAT_PROOF_BYTES = 16 * 1024 * 1024
MAX_LRAT_PROOF_LINE_BYTES = 2 * 1024 * 1024
MAX_LRAT_ACTIONS = 1_000_000
MAX_LRAT_ADDITIONS = 1_000_000
MAX_LRAT_DELETIONS = 1_000_000
MAX_LRAT_TOKENS = 16_000_000
MAX_LRAT_CLAUSE_ID = 2_000_000
MAX_LRAT_LIVE_CLAUSES = 2_000_000
MAX_LRAT_LITERALS = 4_000_000
MAX_LRAT_HINTS = 16_000_000
MAX_LRAT_DELETION_IDS = 8_000_000
# This in-memory conformance profile reserves the complete width of every
# clause that semantic replay is about to inspect.  The cap therefore bounds
# repeated references to wide clauses as well as proof-file token counts.
MAX_LRAT_REPLAY_LITERAL_VISITS = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class LRATLimits:
    """Positive caps for the isolated in-memory LRAT replay profile."""

    max_formula_bytes: int = MAX_LRAT_FORMULA_BYTES
    max_formula_line_bytes: int = MAX_LRAT_FORMULA_LINE_BYTES
    max_variables: int = MAX_LRAT_VARIABLES
    max_initial_clauses: int = MAX_LRAT_INITIAL_CLAUSES
    max_initial_literals: int = MAX_LRAT_INITIAL_LITERALS
    max_initial_clause_width: int = MAX_LRAT_INITIAL_CLAUSE_WIDTH
    max_proof_bytes: int = MAX_LRAT_PROOF_BYTES
    max_proof_line_bytes: int = MAX_LRAT_PROOF_LINE_BYTES
    max_actions: int = MAX_LRAT_ACTIONS
    max_additions: int = MAX_LRAT_ADDITIONS
    max_deletions: int = MAX_LRAT_DELETIONS
    max_tokens: int = MAX_LRAT_TOKENS
    max_clause_id: int = MAX_LRAT_CLAUSE_ID
    max_live_clauses: int = MAX_LRAT_LIVE_CLAUSES
    max_literals: int = MAX_LRAT_LITERALS
    max_hints: int = MAX_LRAT_HINTS
    max_deletion_ids: int = MAX_LRAT_DELETION_IDS
    max_replay_literal_visits: int = MAX_LRAT_REPLAY_LITERAL_VISITS

    def __post_init__(self) -> None:
        for name, absolute in _ABSOLUTE_LIMITS.items():
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise SATSafetyLimitError(
                    f"LRATLimits.{name} must be a positive exact integer"
                )
            if value > absolute:
                raise SATSafetyLimitError(
                    f"LRATLimits.{name} exceeds the absolute local-v1 maximum "
                    f"{absolute}"
                )


_ABSOLUTE_LIMITS = {
    "max_formula_bytes": MAX_LRAT_FORMULA_BYTES,
    "max_formula_line_bytes": MAX_LRAT_FORMULA_LINE_BYTES,
    "max_variables": MAX_LRAT_VARIABLES,
    "max_initial_clauses": MAX_LRAT_INITIAL_CLAUSES,
    "max_initial_literals": MAX_LRAT_INITIAL_LITERALS,
    "max_initial_clause_width": MAX_LRAT_INITIAL_CLAUSE_WIDTH,
    "max_proof_bytes": MAX_LRAT_PROOF_BYTES,
    "max_proof_line_bytes": MAX_LRAT_PROOF_LINE_BYTES,
    "max_actions": MAX_LRAT_ACTIONS,
    "max_additions": MAX_LRAT_ADDITIONS,
    "max_deletions": MAX_LRAT_DELETIONS,
    "max_tokens": MAX_LRAT_TOKENS,
    "max_clause_id": MAX_LRAT_CLAUSE_ID,
    "max_live_clauses": MAX_LRAT_LIVE_CLAUSES,
    "max_literals": MAX_LRAT_LITERALS,
    "max_hints": MAX_LRAT_HINTS,
    "max_deletion_ids": MAX_LRAT_DELETION_IDS,
    "max_replay_literal_visits": MAX_LRAT_REPLAY_LITERAL_VISITS,
}


DEFAULT_LRAT_LIMITS = LRATLimits()


def require_lrat_limits(limits: LRATLimits) -> LRATLimits:
    """Reject subclasses and revalidate a potentially corrupted limit record."""

    if type(limits) is not LRATLimits:
        raise SATSafetyLimitError("limits must be exactly LRATLimits")
    for name, absolute in _ABSOLUTE_LIMITS.items():
        try:
            value = getattr(limits, name)
        except (AttributeError, TypeError) as exc:
            raise SATSafetyLimitError(f"LRATLimits.{name} is missing") from exc
        if type(value) is not int or value <= 0 or value > absolute:
            raise SATSafetyLimitError(f"LRATLimits.{name} is invalid")
    return limits


__all__ = [
    "DEFAULT_LRAT_LIMITS",
    "LRATLimits",
    "LRAT_WIRE_PROFILE",
    "MAX_LRAT_ACTIONS",
    "MAX_LRAT_ADDITIONS",
    "MAX_LRAT_CLAUSE_ID",
    "MAX_LRAT_DELETIONS",
    "MAX_LRAT_DELETION_IDS",
    "MAX_LRAT_FORMULA_BYTES",
    "MAX_LRAT_FORMULA_LINE_BYTES",
    "MAX_LRAT_HINTS",
    "MAX_LRAT_INITIAL_CLAUSES",
    "MAX_LRAT_INITIAL_CLAUSE_WIDTH",
    "MAX_LRAT_INITIAL_LITERALS",
    "MAX_LRAT_LITERALS",
    "MAX_LRAT_LIVE_CLAUSES",
    "MAX_LRAT_PROOF_BYTES",
    "MAX_LRAT_PROOF_LINE_BYTES",
    "MAX_LRAT_REPLAY_LITERAL_VISITS",
    "MAX_LRAT_TOKENS",
    "MAX_LRAT_VARIABLES",
    "require_lrat_limits",
]
