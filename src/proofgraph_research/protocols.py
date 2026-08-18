"""Dependency-injected domain/checker seams for the experimental loop."""

from __future__ import annotations

from collections.abc import Mapping
from typing import ClassVar, Protocol, runtime_checkable

from proofgraph.research import ResearchNodeEnvelope, ResearchSubmission

from .models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchStateView,
)


@runtime_checkable
class ResearchChecker(Protocol):
    """Check exact submitted bytes without granting mathematical authority."""

    interface_version: ClassVar[str]
    capability: str

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome: ...


@runtime_checkable
class ResearchDomainAdapter(Protocol):
    """Propose new work and interpret checked attempts for one domain."""

    interface_version: ClassVar[str]
    adapter_id: str

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]: ...

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta: ...


__all__ = ["ResearchChecker", "ResearchDomainAdapter"]
