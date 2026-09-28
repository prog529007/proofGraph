"""A serial, non-adaptive research baseline built on checked session handoffs.

Every structurally checked research session gets precisely one continuation,
irrespective of its proposed branches or its self-assessment of progress.  The
local launcher's original absolute deadline is the only normal stopping rule.
This is a persistent research stream, not an uninterrupted CLI conversation;
its continuity consists of bounded work checkpoints and retained outputs.
"""

from __future__ import annotations

from dataclasses import replace

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from .adaptive import AdaptiveNodeKind, AdaptiveNodeSpec, AdaptiveNodeTerminalDisposition
from .adaptive_distributed import AdaptiveCampaignOutcome, AdaptiveProjectedSuccessor
from .adaptive_node_campaign import AdaptivePacketOutcomeProjector
from .adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
    AdaptiveResearchPacket,
)
from .campaign import ResearchCampaignResult


SINGLE_STREAM_PROFILE = "proofgraph.research.single-stream-continuation/1"
SINGLE_STREAM_OBJECTIVE = (
    "Continue solving the exact root problem yourself as one persistent research "
    "stream. Restore your prior checkpoint, inspect your previous results and "
    "blockers, and choose your next mathematical steps internally. Revise failed "
    "approaches, investigate alternatives, and verify candidate proofs yourself. "
    "Do not delegate or propose branches: the launcher schedules exactly one "
    "further session while the original campaign deadline remains open. A "
    "self-declared solution is not independently checked completion; use remaining "
    "time to challenge the argument, strengthen it, and document exact limitations."
)
SINGLE_STREAM_EXPECTED = (
    "Return the requested root deliverables and a structurally checked research "
    "packet with successor_intents set to an empty list. Keep concise cumulative "
    "notes and source in work/ and declare durable outputs so your next session "
    "can resume them. Record uncertainties and remaining obstacles honestly; "
    "neither the packet nor continuation scheduling certifies a mathematical claim."
)


class SingleStreamPacketOutcomeProjector(AdaptivePacketOutcomeProjector):
    """Ignore model branching and deterministically continue checked sessions."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.identity_digest = sha256_digest(canonical_json_bytes({
            "profile": SINGLE_STREAM_PROFILE,
            "packet_projector_identity": self.identity_digest,
            "objective": SINGLE_STREAM_OBJECTIVE,
            "expected_output": SINGLE_STREAM_EXPECTED,
            "continuation_rule": "one_after_every_checked_packet_no_self_declared_stop",
        }))

    def _successors(
        self, source: AdaptiveNodeSpec, packet: AdaptiveResearchPacket,
    ) -> tuple[AdaptiveProjectedSuccessor, ...]:
        # In particular, do not first interpret model-proposed dependencies or
        # construct branches only to discard them afterward.
        return ()

    def project(
        self, node: AdaptiveNodeSpec, result: ResearchCampaignResult,
    ) -> AdaptiveCampaignOutcome:
        outcome = super().project(node, result)
        if (outcome.checked_packet_digest is None
                or outcome.disposition is AdaptiveNodeTerminalDisposition.FAILED):
            # A broken session is an operational failure, not a mathematical
            # obstacle to be laundered into a successful continuation.
            return outcome
        continuation = AdaptiveProjectedSuccessor(
            ordinal=0,
            kind=AdaptiveNodeKind.CONTINUE_RESEARCH,
            objective=SINGLE_STREAM_OBJECTIVE,
            display_label=f"Single research stream: session {node.depth + 2}",
            expected_output=SINGLE_STREAM_EXPECTED,
            checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
            checker_identity_digest=self.checker_identity_digest,
            priority=1_000,
            requested_budget=self.successor_budget,
            rationale=(
                "Fixed single-stream session renewal; not an adaptive proposal "
                "or an assertion of mathematical progress."
            ),
        )
        # Preserve BLOCKED/EXHAUSTED dispositions: a valid report of no progress
        # may still be continued without falsely recording mathematical success.
        return replace(outcome, successors=(continuation,))
