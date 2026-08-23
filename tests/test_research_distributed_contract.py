from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import tempfile
import threading
import unittest

from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import (
    NO_AUTHORITY,
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.distributed_contract import (
    LocalResearchWorkClaim,
    LocalResearchWorkExchange,
    ResearchWorkCompletion,
    ResearchWorkExchangeConflict,
    ResearchWorkExchangeError,
    ResearchWorkOrder,
    work_order_for_open_decision,
)
from proofgraph_research.journal import (
    LEGACY_STEP_DECISION_PROFILE,
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStepDecision,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    bind_check_outcome,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class DistributedFixtureAdapter:
    interface_version = "research.domain-adapter/1"
    adapter_id = "distributed-fixture"

    def __init__(self, derivation_identity: str) -> None:
        self.coordinator_derivation_identity_digest = derivation_identity

    def propose_actions(self, state, resolved_observations):  # type: ignore[no-untyped-def]
        return ()

    def derive_delta(self, state, attempt, resolved_inputs):  # type: ignore[no-untyped-def]
        raise AssertionError("distributed fixture adapter must not derive")


class ResearchDistributedContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.ledger = SQLiteLedger(root / "research.sqlite3")
        self.store = FilesystemContentAddressedStore(root / "objects")
        self.journal = ResearchJournal(self.ledger, self.store)
        self.adapter = DistributedFixtureAdapter(
            digest("distributed-coordinator-derivation")
        )

        self.initial_graph = ResearchInitialGraph(
            root_question_digest=digest("distributed-question"),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        self.journal.persist_initial_graph(self.initial_graph)
        self.spec = ResearchCampaignSpec(
            root_question_digest=self.initial_graph.root_question_digest,
            initial_state_digest=self.initial_graph.initial_state_digest,
            initial_frontier_digest=self.initial_graph.initial_state_digest,
            adapter_id="distributed-fixture",
            limits=ResearchCampaignLimits(
                max_steps=2,
                max_failures=1,
                max_wall_time_ms=10_000,
                max_total_output_bytes=10_000,
            ),
        ).with_digest()
        self.journal.append_campaign(self.spec)
        self.target = ResearchOutputBlob.capture(
            "application/octet-stream", b"distributed-target"
        )
        self.context = ResearchOutputBlob.capture(
            "application/octet-stream", b"distributed-context"
        )
        self.action = self._action("distributed-node")
        self.journal.persist_proposed_action(self.action)
        input_digests = tuple(
            sorted((self.target.payload_digest, self.context.payload_digest))
        )
        self.decision = ResearchStepDecision(
            campaign_digest=self.spec.campaign_digest,
            ordinal=0,
            frontier_digest=self.spec.initial_frontier_digest,
            coordinator_derivation_identity_digest=(
                self.adapter.coordinator_derivation_identity_digest
            ),
            candidate_action_digests=(self.action.binding.action_digest,),
            selected_action_digest=self.action.binding.action_digest,
            selected_envelope_digest=self.action.envelope.payload_digest,
            input_blob_digests=input_digests,
            new_input_blob_digests=input_digests,
        ).with_digest()
        self.journal.append_decision(self.decision)

    def tearDown(self) -> None:
        self.ledger.close()
        self.temporary.cleanup()

    def _action(self, node_id: str) -> ProposedResearchAction:
        envelope = ResearchNodeEnvelope(
            node_id=node_id,
            frontier_digest=self.spec.initial_frontier_digest,
            target_digest=self.target.payload_digest,
            context_digests=(self.context.payload_digest,),
            instruction="Return one deterministic candidate.",
            budget=ResearchResourceBudget(
                max_output_blobs=1,
                max_output_blob_bytes=1024,
                max_total_output_bytes=1024,
                max_wall_time_ms=1000,
                max_peak_memory_bytes=1024 * 1024,
                max_tool_calls=0,
                max_network_requests=0,
            ),
            tool_policy=ResearchToolPolicy(digest("distributed-sandbox"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id="distributed-fixture",
            action_kind="search",
            strategy_id="distributed-fixture",
            worker_identity_digest=digest("distributed-worker"),
            checker_capability="distributed-check",
            checker_identity_digest=digest("distributed-checker"),
        ).with_digest()
        return ProposedResearchAction(binding, envelope, (self.context, self.target))

    def _attempt(
        self,
        action: ProposedResearchAction,
        *,
        diagnostic: str = "",
    ) -> CheckedResearchAttempt:
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", b"distributed-candidate"),),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("distributed-valid",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            diagnostic,
            "measured",
            5,
            4096,
            0,
            0,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check)

    def _published_exchange(
        self,
    ) -> tuple[LocalResearchWorkExchange, ResearchWorkOrder]:
        work, persisted_action = work_order_for_open_decision(
            self.journal,
            self.spec.campaign_digest,
            adapter=self.adapter,
        )
        exchange = LocalResearchWorkExchange(self.store)
        exchange.publish(work, persisted_action)
        return exchange, work

    def test_open_decision_becomes_canonical_authority_inert_exchange_records(
        self,
    ) -> None:
        record_count = len(self.ledger.records())
        exchange, work = self._published_exchange()
        self.assertEqual(ResearchWorkOrder.from_bytes(work.to_bytes()), work)
        self.assertEqual(work.campaign_digest, self.spec.campaign_digest)
        self.assertEqual(work.decision_digest, self.decision.decision_digest)
        self.assertEqual(
            work.coordinator_derivation_identity_digest,
            self.decision.coordinator_derivation_identity_digest,
        )
        self.assertEqual(work.authority_effect, NO_AUTHORITY)
        self.assertFalse(work.closure_created)
        self.assertFalse(work.authoritative_status_created)

        claim = exchange.claim("local-vm-1", self.action.binding.worker_identity_digest)
        assert claim is not None
        self.assertEqual(
            claim.resolved_inputs(),
            {
                self.target.payload_digest: self.target.payload,
                self.context.payload_digest: self.context.payload,
            },
        )
        completion = exchange.complete(claim, self._attempt(claim.action))
        self.assertEqual(
            ResearchWorkCompletion.from_bytes(completion.to_bytes()), completion
        )
        self.assertEqual(completion.authority_effect, NO_AUTHORITY)
        self.assertEqual(
            completion.coordinator_derivation_identity_digest,
            work.coordinator_derivation_identity_digest,
        )
        self.assertFalse(completion.closure_created)
        self.assertFalse(completion.authoritative_status_created)
        # The exchange owns no journal and cannot commit mathematical state.
        self.assertEqual(len(self.ledger.records()), record_count)

    def test_concurrent_consumers_have_one_atomic_local_claim(self) -> None:
        exchange, work = self._published_exchange()
        self.assertIsNone(exchange.claim("wrong-worker", digest("other-worker")))
        contenders = 24
        barrier = threading.Barrier(contenders)

        def claim(index: int) -> LocalResearchWorkClaim | None:
            barrier.wait()
            return exchange.claim(
                f"local-vm-{index}", self.action.binding.worker_identity_digest
            )

        with ThreadPoolExecutor(max_workers=contenders) as pool:
            claims = tuple(pool.map(claim, range(contenders)))
        winners = tuple(item for item in claims if item is not None)
        self.assertEqual(len(winners), 1)
        self.assertEqual(exchange.pending_digests, ())
        self.assertEqual(exchange.claimed_digests, (work.work_digest,))
        self.assertEqual(exchange.completed_digests, ())

    def test_completion_is_idempotent_but_conflicting_result_is_rejected(self) -> None:
        exchange, work = self._published_exchange()
        claim = exchange.claim("local-vm-1", self.action.binding.worker_identity_digest)
        assert claim is not None
        first_attempt = self._attempt(claim.action)
        first = exchange.complete(claim, first_attempt)
        self.assertEqual(exchange.complete(claim, first_attempt), first)
        self.assertEqual(exchange.completed_digests, (work.work_digest,))
        result = exchange.result(work.work_digest)
        assert result is not None
        self.assertEqual(result.completion, first)
        self.assertEqual(result.attempt, first_attempt)

        with self.assertRaisesRegex(
            ResearchWorkExchangeConflict, "different completion"
        ):
            exchange.complete(claim, self._attempt(claim.action, diagnostic="changed"))

        forged_claim = replace(claim, consumer_id="local-vm-forged")
        with self.assertRaisesRegex(
            ResearchWorkExchangeError, "locally claimed work"
        ):
            exchange.complete(forged_claim, first_attempt)

    def test_substituted_action_and_noncanonical_wire_bytes_fail_closed(self) -> None:
        exchange, work = self._published_exchange()
        legacy_decision = replace(
            self.decision,
            decision_digest="",
            coordinator_derivation_identity_digest=None,
            profile=LEGACY_STEP_DECISION_PROFILE,
        ).with_digest()
        with self.assertRaisesRegex(
            ResearchWorkExchangeError,
            "legacy open decisions",
        ):
            ResearchWorkOrder.bind(
                legacy_decision,
                self.journal.load_proposed_action(
                    self.decision.selected_action_digest
                ),
            )
        with self.assertRaisesRegex(
            ResearchWorkExchangeError,
            "coordinator derivation identity differs",
        ):
            work_order_for_open_decision(
                self.journal,
                self.spec.campaign_digest,
                adapter=DistributedFixtureAdapter(
                    digest("upgraded-coordinator-derivation")
                ),
            )
        substituted = self._action("substituted-node")
        with self.assertRaisesRegex(ResearchWorkExchangeError, "another action"):
            exchange.publish(work, substituted)
        with self.assertRaisesRegex(SchemaValidationError, "canonically encoded"):
            ResearchWorkOrder.from_bytes(work.to_bytes() + b"\n")

        empty_store = FilesystemContentAddressedStore(
            Path(self.temporary.name) / "empty-objects"
        )
        missing_inputs = LocalResearchWorkExchange(empty_store)
        with self.assertRaisesRegex(
            ResearchWorkExchangeError, "missing or invalid ordinary work input"
        ):
            missing_inputs.publish(work, self.action)
        self.assertEqual(missing_inputs.pending_digests, ())

    def test_completion_cannot_change_the_bound_derivation_identity(self) -> None:
        exchange, _ = self._published_exchange()
        claim = exchange.claim("local-vm-1", self.action.binding.worker_identity_digest)
        assert claim is not None
        attempt = self._attempt(claim.action)
        completion = exchange.complete(claim, attempt)
        forged = replace(
            completion,
            completion_digest="",
            coordinator_derivation_identity_digest=digest(
                "upgraded-coordinator-derivation"
            ),
        ).with_digest()
        with self.assertRaisesRegex(
            ResearchWorkExchangeError,
            "completion differs",
        ):
            forged.require_for(claim.work, attempt)

    def test_completion_rejects_construction_blob_alias_and_retry_stays_exact(
        self,
    ) -> None:
        exchange, work = self._published_exchange()
        claim = exchange.claim("local-vm-1", self.action.binding.worker_identity_digest)
        assert claim is not None
        bundled_attempt = self._attempt(self.action)
        exact_attempt = self._attempt(claim.action)
        self.assertNotEqual(bundled_attempt.action, exact_attempt.action)

        with self.assertRaisesRegex(
            ResearchWorkExchangeError,
            "coordinator construction blobs",
        ):
            ResearchWorkCompletion.bind(work, bundled_attempt)
        with self.assertRaisesRegex(
            ResearchWorkExchangeError,
            "exact claimed action",
        ):
            exchange.complete(claim, bundled_attempt)

        completion = exchange.complete(claim, exact_attempt)
        self.assertEqual(exchange.complete(claim, exact_attempt), completion)
        self.assertEqual(exchange.completed_digests, (work.work_digest,))


if __name__ == "__main__":
    unittest.main()
