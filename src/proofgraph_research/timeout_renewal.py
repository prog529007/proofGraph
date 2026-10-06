"""One explicit local renewal after a node timeout, never a hidden retry loop.

Apply equally to adaptive and single-stream research. The original failed node
and its telemetry stay failed. Only checked predecessor work is reusable; a
timeout's unsubmitted scratch is not promoted into a checked checkpoint.
"""

from dataclasses import replace

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from .adaptive import ADAPTIVE_RETRY_PROPOSAL_PROFILE, AdaptiveNodeKind, AdaptiveNodeTerminalDisposition
from .adaptive_distributed import AdaptiveProjectedSuccessor


class TimeoutRenewalProjector:
    def __init__(self, delegate, adaptive_journal, research_journal):
        self.delegate = delegate
        self.adaptive_journal = adaptive_journal
        self.research_journal = research_journal
        self.identity_digest = sha256_digest(canonical_json_bytes({
            "profile": "proofgraph.local-timeout-renewal/1",
            "delegate": delegate.identity_digest, "consecutive_renewals": 1,
            "trigger": "worker-status:timed_out", "failed_attempt_remains_failed": True,
            "checkpoint_source": "last_checked_direct_predecessor_only",
        }))

    def project(self, node, result):
        outcome = replace(self.delegate.project(node, result), projector_identity_digest=self.identity_digest)
        if outcome.disposition is not AdaptiveNodeTerminalDisposition.FAILED or outcome.successors:
            return outcome
        state = self.adaptive_journal.resume(node.exploration_digest)
        # Finite auxiliary synthesis campaigns cannot grow. Preserve historical
        # finite-node semantics too; renewal is for deadline-governed research.
        if state.spec.budget.max_nodes is not None:
            return outcome
        source_proposal = next((p for p in state.proposals if p.proposed_node_digest == node.node_digest), None)
        if source_proposal is not None and source_proposal.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE:
            return outcome
        if len(result.journal_state.step_terminals) != 1:
            return outcome
        step = result.journal_state.step_terminals[0]
        attempt = self.research_journal.load_checked_attempt(
            action_digest=step.action_digest, submission_digest=step.submission_digest,
            telemetry_digest=step.telemetry_digest, check_result_digest=step.check_result_digest)
        if "worker-status:timed_out" not in attempt.telemetry.diagnostic.split(";"):
            return outcome
        continuation = AdaptiveProjectedSuccessor(
            ordinal=0, kind=AdaptiveNodeKind.CONTINUE_RESEARCH,
            objective=node.objective,
            display_label="Bounded renewal after timed-out session",
            expected_output=node.expected_output, checker_capability=node.checker_capability,
            checker_identity_digest=node.checker_identity_digest, priority=node.priority,
            requested_budget=node.requested_budget,
            dependency_node_digests=tuple(sorted({*node.parent_node_digests, *node.dependency_node_digests})),
            rationale=("One recorded timeout renewal within the original campaign deadline; failure is not progress. "
                       "Restore only checked predecessor work. Write incremental notes and finish a small valid deliverable early."),
            operational_retry=True)
        return replace(outcome, successors=(continuation,))
