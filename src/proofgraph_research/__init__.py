"""Authority-inert contracts for ProofGraph's experimental research loop.

This package is deliberately separate from :mod:`proofgraph`'s certification
runtime.  Import concrete APIs from their defining modules; this file exports
only the small shared contract needed by research-loop and domain branches.
"""

from .models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCampaignLimits,
    ResearchCheckResult,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
    bind_check_outcome,
)
from .protocols import ResearchChecker, ResearchDomainAdapter

__all__ = [
    "CheckedResearchAttempt",
    "DerivedResearchDelta",
    "ProposedResearchAction",
    "RawResearchCheckOutcome",
    "ResearchActionBinding",
    "ResearchAssessment",
    "ResearchAssessmentKind",
    "ResearchCampaignLimits",
    "ResearchCheckResult",
    "ResearchCheckVerdict",
    "ResearchChecker",
    "ResearchDomainAdapter",
    "ResearchGraphDelta",
    "ResearchStateView",
    "bind_check_outcome",
]
