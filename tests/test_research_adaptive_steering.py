from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import (
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveJournal,
    AdaptiveNodeActivation,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
)
from proofgraph_research.adaptive_runtime import (
    AdaptiveExpansionPolicy,
    AdaptiveExplorationCoordinator,
)
from proofgraph_research.adaptive_steering import (
    ADAPTIVE_STEERING_PROPOSAL_RECORD_KIND,
    AdaptiveNodeSteeringDecision,
    AdaptiveNodeSteeringProposal,
    AdaptiveSteeringAction,
    AdaptiveSteeringConflict,
    AdaptiveSteeringDisposition,
    AdaptiveSteeringError,
    AdaptiveSteeringIntegrityError,
    AdaptiveSteeringJournal,
    AdaptiveSteeringService,
    AdaptiveSteeringUnauthorized,
)
from proofgraph_research.distributed_control import (
    CONTROL_SCOPE_NODES_STEER,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.journal import ResearchJournal
from tests.test_research_adaptive_runtime import _DeterministicNodeFactory


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _NeverMaterialize:
    def materialize(self, node, prerequisites):  # type: ignore[no-untyped-def]
        del node, prerequisites
        raise AssertionError("a deferred node must not be materialized")


class AdaptiveSteeringTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.ledger = SQLiteLedger(self.root / "authority.sqlite3")
        self.addCleanup(self.ledger.close)
        self.store = FilesystemContentAddressedStore(self.root / "objects")
        self.research_journal = ResearchJournal(self.ledger, self.store)
        self.adaptive_journal = AdaptiveJournal(self.ledger)
        self.steering_journal = AdaptiveSteeringJournal(self.adaptive_journal)
        self.policy = AdaptiveExpansionPolicy()
        self.coordinator = AdaptiveExplorationCoordinator(
            self.adaptive_journal,
            self.research_journal,
            self.policy,
            self.steering_journal,
        )
        self.spec = AdaptiveExplorationSpec(
            root_question_digest=digest("steering-root-question"),
            coordinator_policy_digest=self.policy.identity_digest,
            budget=AdaptiveExplorationBudget(
                max_nodes=4,
                max_depth=2,
                max_children_per_node=2,
                max_concurrent_nodes=1,
                max_total_requested_wall_time_ms=40_000,
                max_total_requested_tool_calls=400,
                max_total_requested_search_events=40,
                max_total_requested_output_bytes=400_000,
            ),
        ).with_digest()
        self.node = AdaptiveNodeSpec(
            exploration_digest=self.spec.exploration_digest,
            root_node_digest=None,
            parent_node_digests=(),
            dependency_node_digests=(),
            depth=0,
            semantic_dedup_key=digest("steering-root-semantics"),
            objective="Investigate the exact root question.",
            display_label="Root",
            kind=AdaptiveNodeKind.ROOT,
            expected_output="Return a checked research packet.",
            checker_capability="steering-fixture",
            checker_identity_digest=digest("steering-checker"),
            priority=500,
            requested_budget=AdaptiveNodeBudget(
                max_wall_time_ms=10_000,
                max_tool_calls=100,
                max_search_events=10,
                max_output_bytes=100_000,
            ),
        ).with_digest()
        self.coordinator.initialize(self.spec, self.node)
        self.clock_ns = 1_000 * 1_000_000
        self.fence_directory = self.root / "fence"
        self.fence = CoordinatorFence.acquire(
            self.fence_directory,
            clock_ns=lambda: self.clock_ns,
            token_source=lambda: b"a" * 32,
        )
        self.addCleanup(self.fence.close)
        self.token = "operator-token-that-is-at-least-thirty-two-characters"
        self.credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="steering-operator",
                scopes=(CONTROL_SCOPE_NODES_STEER,),
            ),
            self.token,
        )
        self.service = self._service(self.fence)

    def _service(self, fence: CoordinatorFence) -> AdaptiveSteeringService:
        return AdaptiveSteeringService(
            coordinator_id="steering-coordinator",
            fence=fence,
            journal=self.steering_journal,
            operator_credentials=(self.credential,),
            clock_ns=lambda: self.clock_ns,
        )

    def submit(
        self,
        action: AdaptiveSteeringAction,
        *,
        key: str,
        revision: int,
        priority: int | None = None,
    ):
        return self.service.submit(
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            operator_principal_id="steering-operator",
            bearer_token=self.token,
            idempotency_key=key,
            expected_revision=revision,
            issued_at_unix_ms=900,
            expires_at_unix_ms=1_500,
            action=action,
            priority=priority,
            rationale=f"Audit rationale for {action.value}.",
        )

    def test_canonical_records_are_authority_inert_and_secret_free(self) -> None:
        applied = self.submit(AdaptiveSteeringAction.DEFER, key="defer-1", revision=0)
        self.assertFalse(applied.replayed)
        self.assertEqual(applied.decision.disposition, AdaptiveSteeringDisposition.ACCEPTED)
        self.assertTrue(applied.decision.deferred)

        state = self.steering_journal.resume(self.spec.exploration_digest)
        proposal = state.proposals[0]
        self.assertEqual(
            AdaptiveNodeSteeringProposal.from_bytes(proposal.to_bytes()),
            proposal,
        )
        self.assertEqual(
            AdaptiveNodeSteeringDecision.from_bytes(applied.decision.to_bytes()),
            applied.decision,
        )
        material = proposal.to_bytes() + applied.decision.to_bytes()
        self.assertNotIn(self.token.encode("ascii"), material)
        self.assertIn(b'"authority_effect":"none"', material)
        self.assertIn(b'"closure_created":false', material)
        with self.assertRaises(AdaptiveSteeringError):
            AdaptiveNodeSteeringProposal.from_bytes(b" " + proposal.to_bytes())

    def test_ledger_replay_requires_steering_identity_metadata(self) -> None:
        proposal = AdaptiveNodeSteeringProposal(
            coordinator_id="steering-coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
            coordinator_fence_domain_digest=self.fence.domain_identity_digest,
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            ordinal=0,
            previous_proposal_digest=None,
            operator_principal_id="steering-operator",
            idempotency_key="wrong-ledger-metadata",
            expected_revision=0,
            issued_at_unix_ms=900,
            expires_at_unix_ms=1_500,
            action=AdaptiveSteeringAction.DEFER,
            priority=None,
            rationale="Reject a generic ledger identity for a steering record.",
        ).with_digest()
        self.ledger.append_record(
            ADAPTIVE_STEERING_PROPOSAL_RECORD_KIND,
            proposal.to_bytes(),
        )
        with self.assertRaises(AdaptiveSteeringIntegrityError):
            self.steering_journal.resume(self.spec.exploration_digest)

    def test_defer_blocks_activation_and_release_restores_base_state(self) -> None:
        self.submit(AdaptiveSteeringAction.DEFER, key="defer-1", revision=0)
        self.assertEqual(
            self.coordinator.activate_ready(
                self.spec.exploration_digest,
                _NeverMaterialize(),
            ),
            (),
        )
        restarted_without_explicit_service = AdaptiveExplorationCoordinator(
            self.adaptive_journal,
            self.research_journal,
            self.policy,
        )
        self.assertEqual(
            restarted_without_explicit_service.activate_ready(
                self.spec.exploration_digest,
                _NeverMaterialize(),
            ),
            (),
        )
        released = self.submit(AdaptiveSteeringAction.RELEASE, key="release-1", revision=1)
        self.assertEqual(released.decision.effective_priority, self.node.priority)
        self.assertFalse(released.decision.priority_overridden)
        self.assertFalse(released.decision.deferred)

    def test_priority_override_is_replayed_and_exactly_idempotent(self) -> None:
        applied = self.submit(
            AdaptiveSteeringAction.SET_PRIORITY,
            key="priority-1",
            revision=0,
            priority=950,
        )
        replayed = self.submit(
            AdaptiveSteeringAction.SET_PRIORITY,
            key="priority-1",
            revision=0,
            priority=950,
        )
        self.assertTrue(replayed.replayed)
        self.assertEqual(replayed.decision, applied.decision)
        self.assertEqual(
            self.coordinator.effective_node_priority(
                self.spec.exploration_digest,
                self.node,
            ),
            950,
        )
        with self.assertRaises(AdaptiveSteeringConflict):
            self.service.submit(
                exploration_digest=self.spec.exploration_digest,
                node_digest=self.node.node_digest,
                operator_principal_id="steering-operator",
                bearer_token=self.token,
                idempotency_key="priority-1",
                expected_revision=0,
                issued_at_unix_ms=900,
                expires_at_unix_ms=1_500,
                action=AdaptiveSteeringAction.SET_PRIORITY,
                priority=951,
                rationale="Audit rationale for set_priority.",
            )

    def test_authentication_scope_and_revision_fail_closed(self) -> None:
        with self.assertRaises(AdaptiveSteeringUnauthorized):
            self.service.submit(
                exploration_digest=self.spec.exploration_digest,
                node_digest=self.node.node_digest,
                operator_principal_id="steering-operator",
                bearer_token="wrong-token-that-is-at-least-thirty-two-characters",
                idempotency_key="denied",
                expected_revision=0,
                issued_at_unix_ms=900,
                expires_at_unix_ms=1_500,
                action=AdaptiveSteeringAction.DEFER,
                priority=None,
                rationale="This request must not be recorded.",
            )
        self.assertEqual(self.steering_journal.resume(self.spec.exploration_digest).proposals, ())
        with self.assertRaises(AdaptiveSteeringConflict):
            self.submit(AdaptiveSteeringAction.DEFER, key="stale", revision=1)

    def test_replay_rejects_bool_revision_and_duplicate_bearer(self) -> None:
        self.submit(AdaptiveSteeringAction.DEFER, key="strict-replay", revision=0)
        with self.assertRaises(ValueError):
            self.service.submit(
                exploration_digest=self.spec.exploration_digest,
                node_digest=self.node.node_digest,
                operator_principal_id="steering-operator",
                bearer_token=self.token,
                idempotency_key="strict-replay",
                expected_revision=False,  # type: ignore[arg-type]
                issued_at_unix_ms=900,
                expires_at_unix_ms=1_500,
                action=AdaptiveSteeringAction.DEFER,
                priority=None,
                rationale="Audit rationale for defer.",
            )
        duplicate = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="another-steering-operator",
                scopes=(CONTROL_SCOPE_NODES_STEER,),
            ),
            self.token,
        )
        with self.assertRaises(AdaptiveSteeringError):
            AdaptiveSteeringService(
                coordinator_id="steering-coordinator",
                fence=self.fence,
                journal=self.steering_journal,
                operator_credentials=(self.credential, duplicate),
                clock_ns=lambda: self.clock_ns,
            )

    def test_reentrant_defer_cannot_cross_activation_append(self) -> None:
        base = _DeterministicNodeFactory(
            self.research_journal,
            self.store,
            self.spec.root_question_digest,
        )
        case = self

        class ReentrantFactory:
            def materialize(self, node, prerequisites):  # type: ignore[no-untyped-def]
                case.submit(
                    AdaptiveSteeringAction.DEFER,
                    key="reentrant-defer",
                    revision=0,
                )
                return base.materialize(node, prerequisites)

        with self.fence.guard():
            activated = self.coordinator.activate_ready(
                self.spec.exploration_digest,
                ReentrantFactory(),
                max_new_activations=1,
            )
        self.assertEqual(activated, ())
        state = self.steering_journal.resume(self.spec.exploration_digest)
        view = state.view_for(self.node.node_digest)
        assert view is not None
        self.assertTrue(view.deferred)
        self.assertEqual(state.adaptive_state.activations, ())

    def test_steering_epoch_cannot_regress_via_another_fence_domain(self) -> None:
        self.fence.close()
        self.clock_ns += 1_000_000
        epoch_two = CoordinatorFence.acquire(
            self.fence_directory,
            clock_ns=lambda: self.clock_ns,
            token_source=lambda: b"c" * 32,
        )
        self.addCleanup(epoch_two.close)
        service_two = self._service(epoch_two)
        service_two.submit(
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            operator_principal_id="steering-operator",
            bearer_token=self.token,
            idempotency_key="epoch-two",
            expected_revision=0,
            issued_at_unix_ms=900,
            expires_at_unix_ms=1_500,
            action=AdaptiveSteeringAction.DEFER,
            priority=None,
            rationale="Record steering in the advanced coordinator term.",
        )
        wrong_fence = CoordinatorFence.acquire(
            self.root / "wrong-fence-domain",
            clock_ns=lambda: self.clock_ns,
            token_source=lambda: b"d" * 32,
        )
        self.addCleanup(wrong_fence.close)
        wrong_service = self._service(wrong_fence)
        with self.assertRaises(AdaptiveSteeringIntegrityError):
            wrong_service.submit(
                exploration_digest=self.spec.exploration_digest,
                node_digest=self.node.node_digest,
                operator_principal_id="steering-operator",
                bearer_token=self.token,
                idempotency_key="epoch-regression",
                expected_revision=1,
                issued_at_unix_ms=900,
                expires_at_unix_ms=1_500,
                action=AdaptiveSteeringAction.RELEASE,
                priority=None,
                rationale="A wrong fence domain must not reset the term.",
            )

    def test_same_epoch_from_another_fence_domain_is_rejected(self) -> None:
        self.submit(
            AdaptiveSteeringAction.SET_PRIORITY,
            key="first-fence-domain",
            revision=0,
            priority=700,
        )
        wrong_fence = CoordinatorFence.acquire(
            self.root / "parallel-fence-domain",
            clock_ns=lambda: self.clock_ns,
            token_source=lambda: b"e" * 32,
        )
        self.addCleanup(wrong_fence.close)
        self.assertEqual(wrong_fence.epoch.epoch, self.fence.epoch.epoch)
        wrong_service = self._service(wrong_fence)
        with self.assertRaises(AdaptiveSteeringIntegrityError):
            wrong_service.submit(
                exploration_digest=self.spec.exploration_digest,
                node_digest=self.node.node_digest,
                operator_principal_id="steering-operator",
                bearer_token=self.token,
                idempotency_key="parallel-domain-defer",
                expected_revision=1,
                issued_at_unix_ms=900,
                expires_at_unix_ms=1_500,
                action=AdaptiveSteeringAction.DEFER,
                priority=None,
                rationale="A numerically equal epoch is not the same fence domain.",
            )
        self.assertEqual(
            self.steering_journal.resume(self.spec.exploration_digest).revision,
            1,
        )

    def test_expiry_crossed_during_proposal_append_is_audited_rejected(self) -> None:
        original_append = self.steering_journal.append_proposal

        def append_then_expire(proposal):  # type: ignore[no-untyped-def]
            result = original_append(proposal)
            self.clock_ns = 1_501 * 1_000_000
            return result

        self.steering_journal.append_proposal = append_then_expire  # type: ignore[method-assign]
        try:
            application = self.submit(
                AdaptiveSteeringAction.DEFER,
                key="expires-during-append",
                revision=0,
            )
        finally:
            self.steering_journal.append_proposal = original_append  # type: ignore[method-assign]
        self.assertEqual(
            application.decision.disposition,
            AdaptiveSteeringDisposition.REJECTED,
        )
        self.assertEqual(
            application.decision.reason_codes,
            ("request_expired_during_recovery",),
        )
        self.assertEqual(application.decision.decided_at_unix_ms, 1_501)

    def test_activated_node_records_a_rejected_no_effect_decision(self) -> None:
        activation = AdaptiveNodeActivation(
            exploration_digest=self.spec.exploration_digest,
            ordinal=0,
            previous_activation_digest=None,
            node_digest=self.node.node_digest,
            node_campaign_digest=digest("activated-campaign"),
            prerequisite_terminals=(),
        ).with_digest()
        self.adaptive_journal.append_activation(activation)
        result = self.submit(AdaptiveSteeringAction.DEFER, key="too-late", revision=0)
        self.assertEqual(result.decision.disposition, AdaptiveSteeringDisposition.REJECTED)
        self.assertEqual(result.decision.reason_codes, ("node_already_activated",))
        self.assertFalse(result.decision.deferred)

    def test_pending_old_epoch_is_rejected_during_recovery(self) -> None:
        proposal = AdaptiveNodeSteeringProposal(
            coordinator_id="steering-coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
            coordinator_fence_domain_digest=self.fence.domain_identity_digest,
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            ordinal=0,
            previous_proposal_digest=None,
            operator_principal_id="steering-operator",
            idempotency_key="crash-before-decision",
            expected_revision=0,
            issued_at_unix_ms=900,
            expires_at_unix_ms=1_500,
            action=AdaptiveSteeringAction.DEFER,
            priority=None,
            rationale="Retain and resolve this exact crash seam.",
        ).with_digest()
        self.steering_journal.append_proposal(proposal)
        self.fence.close()
        self.clock_ns += 1_000_000
        replacement = CoordinatorFence.acquire(
            self.fence_directory,
            clock_ns=lambda: self.clock_ns,
            token_source=lambda: b"b" * 32,
        )
        self.addCleanup(replacement.close)
        recovered = self._service(replacement).recover_pending(
            self.spec.exploration_digest
        )
        assert recovered is not None
        self.assertEqual(recovered.disposition, AdaptiveSteeringDisposition.REJECTED)
        self.assertEqual(recovered.reason_codes, ("coordinator_epoch_superseded",))
        self.assertFalse(recovered.deferred)

    def test_pending_proposal_closes_scheduler_admission(self) -> None:
        proposal = AdaptiveNodeSteeringProposal(
            coordinator_id="steering-coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
            coordinator_fence_domain_digest=self.fence.domain_identity_digest,
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            ordinal=0,
            previous_proposal_digest=None,
            operator_principal_id="steering-operator",
            idempotency_key="crash-gap",
            expected_revision=0,
            issued_at_unix_ms=900,
            expires_at_unix_ms=1_500,
            action=AdaptiveSteeringAction.DEFER,
            priority=None,
            rationale="Do not schedule while this intent lacks a decision.",
        ).with_digest()
        self.steering_journal.append_proposal(proposal)
        self.assertEqual(
            self.coordinator.activate_ready(
                self.spec.exploration_digest,
                _NeverMaterialize(),
            ),
            (),
        )

    def test_effective_state_tamper_is_rejected_before_append(self) -> None:
        proposal = AdaptiveNodeSteeringProposal(
            coordinator_id="steering-coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
            coordinator_fence_domain_digest=self.fence.domain_identity_digest,
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            ordinal=0,
            previous_proposal_digest=None,
            operator_principal_id="steering-operator",
            idempotency_key="tamper",
            expected_revision=0,
            issued_at_unix_ms=900,
            expires_at_unix_ms=1_500,
            action=AdaptiveSteeringAction.SET_PRIORITY,
            priority=800,
            rationale="Try to cross-wire the effective projection.",
        ).with_digest()
        self.steering_journal.append_proposal(proposal)
        forged = AdaptiveNodeSteeringDecision(
            coordinator_id="steering-coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
            coordinator_fence_domain_digest=self.fence.domain_identity_digest,
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            ordinal=0,
            previous_decision_digest=None,
            proposal_digest=proposal.proposal_digest,
            disposition=AdaptiveSteeringDisposition.ACCEPTED,
            reason_codes=("accepted",),
            effective_priority=801,
            priority_overridden=True,
            deferred=False,
            coordinator_policy_digest=self.policy.identity_digest,
            observed_activation_count=0,
            observed_terminal_count=0,
            decided_at_unix_ms=1_000,
        ).with_digest()
        with self.assertRaises(AdaptiveSteeringIntegrityError):
            self.steering_journal.append_decision(forged)

    def test_reducer_rejects_a_forged_accepted_noop(self) -> None:
        proposal = AdaptiveNodeSteeringProposal(
            coordinator_id="steering-coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
            coordinator_fence_domain_digest=self.fence.domain_identity_digest,
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            ordinal=0,
            previous_proposal_digest=None,
            operator_principal_id="steering-operator",
            idempotency_key="forged-release-noop",
            expected_revision=0,
            issued_at_unix_ms=900,
            expires_at_unix_ms=1_500,
            action=AdaptiveSteeringAction.RELEASE,
            priority=None,
            rationale="An untouched node is already at its released defaults.",
        ).with_digest()
        self.steering_journal.append_proposal(proposal)
        forged = AdaptiveNodeSteeringDecision(
            coordinator_id="steering-coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
            coordinator_fence_domain_digest=self.fence.domain_identity_digest,
            exploration_digest=self.spec.exploration_digest,
            node_digest=self.node.node_digest,
            ordinal=0,
            previous_decision_digest=None,
            proposal_digest=proposal.proposal_digest,
            disposition=AdaptiveSteeringDisposition.ACCEPTED,
            reason_codes=("accepted",),
            effective_priority=self.node.priority,
            priority_overridden=False,
            deferred=False,
            coordinator_policy_digest=self.policy.identity_digest,
            observed_activation_count=0,
            observed_terminal_count=0,
            decided_at_unix_ms=1_000,
        ).with_digest()
        with self.assertRaises(AdaptiveSteeringIntegrityError):
            self.steering_journal.append_decision(forged)

    def test_snapshot_is_bounded_and_contains_paired_audit(self) -> None:
        self.submit(AdaptiveSteeringAction.DEFER, key="defer-1", revision=0)
        snapshot = self.service.snapshot(self.spec.exploration_digest, audit_limit=1)
        self.assertEqual(snapshot.revision, 1)
        self.assertEqual(snapshot.proposal_count, 1)
        self.assertEqual(len(snapshot.nodes), 1)
        self.assertEqual(
            snapshot.recent_decisions[0].proposal_digest,
            snapshot.recent_proposals[0].proposal_digest,
        )
        self.assertEqual(
            canonical_json_bytes(snapshot.to_dict()),
            snapshot.to_bytes(),
        )


if __name__ == "__main__":
    unittest.main()
