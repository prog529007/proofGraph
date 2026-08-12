"""Deterministic Phase-1 frontier scheduling.

Scheduling influences which candidate is attempted; it has no authority over
validators, policies, theorem statements, or claim status.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import ClassVar

from .canonical import SCHEMA_VERSION, SchemaValidationError, validate_digest


@dataclass(frozen=True, slots=True, kw_only=True)
class CandidateAction:
    schema_version: int = SCHEMA_VERSION
    action_digest: str
    claim_digest: str
    node_spec_digest: str
    strategy_id: str
    root_leverage: float
    probability_of_progress: float
    checkability: float
    information_gain: float
    reuse_value: float
    diversity_bonus: float
    expected_cost: float
    correlation_penalty: float = 0.0

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            raise SchemaValidationError(f"schema_version must be {SCHEMA_VERSION}")
        for name in ("action_digest", "claim_digest", "node_spec_digest"):
            validate_digest(getattr(self, name))
        if not self.strategy_id or self.strategy_id.strip() != self.strategy_id:
            raise SchemaValidationError("strategy_id must be nonempty and trimmed")
        for name in (
            "root_leverage",
            "probability_of_progress",
            "checkability",
            "information_gain",
            "reuse_value",
            "diversity_bonus",
            "expected_cost",
            "correlation_penalty",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise SchemaValidationError(f"{name} must be numeric")
            if not math.isfinite(float(value)) or value < 0:
                raise SchemaValidationError(f"{name} must be finite and nonnegative")
        if self.probability_of_progress > 1 or self.checkability > 1:
            raise SchemaValidationError(
                "probability_of_progress and checkability must not exceed 1"
            )
        if self.expected_cost <= 0:
            raise SchemaValidationError("expected_cost must be positive")

    @property
    def priority(self) -> float:
        positive = (
            self.root_leverage
            * self.probability_of_progress
            * self.checkability
            + self.information_gain
            + self.reuse_value
            + self.diversity_bonus
        )
        return positive / (self.expected_cost * (1.0 + self.correlation_penalty))


@dataclass(frozen=True, slots=True)
class SchedulingDecision:
    selected: CandidateAction
    candidates: tuple[CandidateAction, ...]
    selection_probability: float


class DeterministicScheduler:
    interface_version: ClassVar[str] = "core.scheduler/1"

    def __init__(self, policy_digest: str):
        self.policy_digest = validate_digest(policy_digest)

    def select(self, candidates: tuple[CandidateAction, ...]) -> SchedulingDecision:
        if not candidates:
            raise ValueError("at least one candidate action is required")
        identities = [candidate.action_digest for candidate in candidates]
        if len(identities) != len(set(identities)):
            raise SchemaValidationError("candidate action identities must be unique")
        ordered = tuple(
            sorted(candidates, key=lambda item: (-item.priority, item.action_digest))
        )
        return SchedulingDecision(
            selected=ordered[0],
            candidates=ordered,
            selection_probability=1.0,
        )


__all__ = ["CandidateAction", "DeterministicScheduler", "SchedulingDecision"]

