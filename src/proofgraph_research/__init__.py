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
from .protocols import (
    ResearchChecker,
    ResearchDomainAdapter,
    coordinator_derivation_identity_digest,
    declared_coordinator_derivation_identity_digest,
)
from .distributed_contract import (
    LocalResearchWorkClaim,
    LocalResearchWorkExchange,
    LocalResearchWorkResult,
    ResearchWorkCompletion,
    ResearchWorkExchangeConflict,
    ResearchWorkExchangeError,
    ResearchWorkOrder,
    work_order_for_open_decision,
)
from .strategy import (
    ResearchStrategyRecipe,
    ResearchStrategyCapsule,
    ResearchStrategySelection,
    closed_strategy_capsule_payloads,
    research_strategy_catalog_text,
    research_strategy_recipe,
)

__all__ = [
    "CheckedResearchAttempt",
    "DerivedResearchDelta",
    "LocalResearchWorkClaim",
    "LocalResearchWorkExchange",
    "LocalResearchWorkResult",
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
    "ResearchStrategyCapsule",
    "ResearchStrategyRecipe",
    "ResearchStrategySelection",
    "ResearchWorkCompletion",
    "ResearchWorkExchangeConflict",
    "ResearchWorkExchangeError",
    "ResearchWorkOrder",
    "bind_check_outcome",
    "coordinator_derivation_identity_digest",
    "declared_coordinator_derivation_identity_digest",
    "closed_strategy_capsule_payloads",
    "research_strategy_catalog_text",
    "research_strategy_recipe",
    "work_order_for_open_decision",
]
