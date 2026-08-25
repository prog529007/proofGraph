from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.components import ResearchComponentRegistry
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research._experimental_sqlite_broker import (
    EXPERIMENTAL_SQLITE_BROKER_INTERFACE,
    EXPERIMENTAL_SQLITE_BROKER_SCHEMA_VERSION,
    ExperimentalBrokerConflict,
    ExperimentalBrokerError,
    ExperimentalBrokerIntegrityError,
    ExperimentalBrokerLeaseLost,
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.distributed_contract import (
    ResearchWorkCompletion,
    ResearchWorkOrder,
    work_order_for_open_decision,
)
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStepDecision,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    bind_check_outcome,
)
from proofgraph_research.verifier_appliance import (
    VerifierApplianceIdentity,
    VerifierApplianceObservation,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class MutableClock:
    def __init__(self, value: int = 1_000) -> None:
        self.value = value

    def __call__(self) -> int:
        return self.value


class TokenSequence:
    def __init__(self) -> None:
        self.value = 0
        self.lock = threading.Lock()

    def __call__(self) -> bytes:
        with self.lock:
            self.value += 1
            return self.value.to_bytes(32, "big")


class DurableFixtureAdapter:
    interface_version = "research.domain-adapter/1"
    adapter_id = "durable-fixture"
    coordinator_derivation_identity_digest = digest("durable-adapter")

    def propose_actions(self, state, resolved_observations):  # type: ignore[no-untyped-def]
        return ()

    def derive_delta(self, state, attempt, resolved_inputs):  # type: ignore[no-untyped-def]
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=check_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        return DerivedResearchDelta(delta)


class DurableFixtureChecker:
    interface_version = "research.checker/1"
    capability = "durable-check"
    checker_identity_digest = digest("durable-checker")

    def __init__(self) -> None:
        self.accept = True
        self.call_count = 0

    def check(self, envelope, submission, resolved_inputs):  # type: ignore[no-untyped-def]
        self.call_count += 1
        if set(resolved_inputs) != {
            envelope.target_digest,
            *envelope.context_digests,
        }:
            raise ValueError("durable fixture inputs differ")
        if not self.accept:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.REJECTED,
                (),
                ("durable-trusted-rejection",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("durable-valid",),
        )


def verifier_appliance(checker_identity_digest: str) -> VerifierApplianceIdentity:
    return VerifierApplianceIdentity(
        system="linux",
        machine="x86_64",
        image_manifest_digest=digest("appliance-image-manifest"),
        kernel_manifest_digest=digest("appliance-kernel-manifest"),
        runtime_manifest_digest=digest("appliance-runtime-manifest"),
        toolchain_manifest_digest=digest("appliance-toolchain-manifest"),
        sandbox_manifest_digest=digest("appliance-sandbox-manifest"),
        executor_authority_digest=digest("appliance-executor-authority"),
        isolation_backend="linux-landlock-seccomp/1",
        checker_identity_digests=(checker_identity_digest,),
        resource_policy_digest=digest("appliance-resource-policy"),
        network_policy_digest=digest("appliance-network-policy"),
    ).with_digest()


class UnusedAttemptExecutor:
    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        raise AssertionError("coordinator acceptance must not execute worker work")


class ExperimentalSQLiteBrokerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.database = self.root / "broker.sqlite3"
        self.store = FilesystemContentAddressedStore(self.root / "objects")
        self.clock = MutableClock()
        self.tokens = TokenSequence()
        self.target = ResearchOutputBlob.capture(
            "application/octet-stream", b"durable-target"
        )
        self.context = ResearchOutputBlob.capture(
            "application/octet-stream", b"durable-context"
        )
        for blob in (self.target, self.context):
            self.store.put(blob.payload, expected_id=blob.payload_digest)
        self.action = self._action()
        inputs = tuple(
            sorted((self.target.payload_digest, self.context.payload_digest))
        )
        decision = ResearchStepDecision(
            campaign_digest=digest("durable-campaign"),
            ordinal=0,
            frontier_digest=self.action.envelope.frontier_digest,
            coordinator_derivation_identity_digest=digest("durable-adapter"),
            candidate_action_digests=(self.action.binding.action_digest,),
            selected_action_digest=self.action.binding.action_digest,
            selected_envelope_digest=self.action.envelope.payload_digest,
            input_blob_digests=inputs,
            new_input_blob_digests=inputs,
        ).with_digest()
        self.work = ResearchWorkOrder.bind(decision, self.action)
        self.broker = self._open()

    def tearDown(self) -> None:
        self.broker.close()
        self.temporary.cleanup()

    def _open(
        self,
        *,
        max_deliveries: int = 3,
        lease_duration_ns: int = 10,
    ) -> ExperimentalSQLiteResearchBroker:
        return ExperimentalSQLiteResearchBroker(
            self.database,
            self.store,
            clock_ns=self.clock,
            token_source=self.tokens,
            lease_duration_ns=lease_duration_ns,
            max_deliveries=max_deliveries,
        )

    def _action(
        self,
        *,
        frontier_digest: str | None = None,
        include_new_inputs: bool = False,
    ) -> ProposedResearchAction:
        envelope = ResearchNodeEnvelope(
            node_id="durable-node",
            frontier_digest=frontier_digest or digest("durable-frontier"),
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
            tool_policy=ResearchToolPolicy(digest("durable-sandbox"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id="durable-fixture",
            action_kind="search",
            strategy_id="durable-fixture",
            worker_identity_digest=digest("durable-worker"),
            checker_capability="durable-check",
            checker_identity_digest=digest("durable-checker"),
        ).with_digest()
        new_inputs = (
            tuple(
                sorted(
                    (self.context, self.target),
                    key=lambda blob: blob.payload_digest,
                )
            )
            if include_new_inputs
            else ()
        )
        return ProposedResearchAction(binding, envelope, new_inputs)

    def _publish(self, *, max_deliveries: int | None = None) -> None:
        self.broker.publish(self.work, self.action, max_deliveries=max_deliveries)

    def _claim(self, consumer: str = "worker-1"):  # type: ignore[no-untyped-def]
        claim = self.broker.claim(
            consumer,
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(claim)
        return claim

    def _attempt(
        self,
        action: ProposedResearchAction,
        *,
        diagnostic: str = "",
    ) -> CheckedResearchAttempt:
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", b"durable-candidate"),),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("durable-valid",),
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

    def test_publish_is_durable_canonical_and_idempotent_across_reopen(self) -> None:
        coordinator_proposal = ProposedResearchAction(
            self.action.binding,
            self.action.envelope,
            tuple(sorted((self.context, self.target), key=lambda blob: blob.payload_digest)),
        )
        with self.assertRaisesRegex(ValueError, "construction blobs"):
            self.broker.publish(self.work, coordinator_proposal)
        self._publish()
        self.assertEqual(self.broker.counts.pending, 1)
        self.broker.close()
        self.broker = self._open()

        self.assertEqual(self.broker.publish(self.work, self.action), self.work)
        state = self.broker.state(self.work.work_digest)
        self.assertEqual(state.status, "pending")
        self.assertEqual(state.delivery_count, 0)
        self.broker.check_integrity()

        conflicting = replace(self.work, ordinal=1, work_digest="").with_digest()
        with self.assertRaises(ExperimentalBrokerConflict):
            self.broker.publish(conflicting, self.action)

    def test_atomic_claim_across_instances_and_threads_matches_both_identities(
        self,
    ) -> None:
        self._publish()
        other = self._open()
        try:
            self.assertIsNone(
                self.broker.claim(
                    "wrong-worker",
                    digest("wrong-worker"),
                    self.action.binding.checker_identity_digest,
                )
            )
            self.assertIsNone(
                other.claim(
                    "wrong-checker",
                    self.action.binding.worker_identity_digest,
                    digest("wrong-checker"),
                )
            )
            contenders = 20
            barrier = threading.Barrier(contenders)

            def compete(index: int):  # type: ignore[no-untyped-def]
                barrier.wait()
                broker = self.broker if index % 2 == 0 else other
                return broker.claim(
                    f"consumer-{index}",
                    self.action.binding.worker_identity_digest,
                    self.action.binding.checker_identity_digest,
                )

            with ThreadPoolExecutor(max_workers=contenders) as pool:
                claims = tuple(pool.map(compete, range(contenders)))
            winners = tuple(claim for claim in claims if claim is not None)
            self.assertEqual(len(winners), 1)
            self.assertEqual(winners[0].resolved_inputs(), {
                self.target.payload_digest: self.target.payload,
                self.context.payload_digest: self.context.payload,
            })
            self.assertEqual(self.broker.counts.leased, 1)
        finally:
            other.close()

    def test_claim_order_is_deterministic_by_work_digest(self) -> None:
        other_decision = ResearchStepDecision(
            campaign_digest=digest("other-durable-campaign"),
            ordinal=0,
            frontier_digest=self.action.envelope.frontier_digest,
            coordinator_derivation_identity_digest=digest("durable-adapter"),
            candidate_action_digests=(self.action.binding.action_digest,),
            selected_action_digest=self.action.binding.action_digest,
            selected_envelope_digest=self.action.envelope.payload_digest,
            input_blob_digests=self.work.input_blob_digests,
            new_input_blob_digests=self.work.input_blob_digests,
        ).with_digest()
        other_work = ResearchWorkOrder.bind(other_decision, self.action)
        pairs = ((self.work, self.action), (other_work, self.action))
        for work, action in sorted(
            pairs,
            key=lambda pair: pair[0].work_digest,
            reverse=True,
        ):
            self.broker.publish(work, action)

        claim = self._claim("ordered-worker")
        self.assertEqual(
            claim.work.work_digest,
            min(self.work.work_digest, other_work.work_digest),
        )

    def test_lease_uses_hashed_token_generation_and_heartbeat(self) -> None:
        self._publish()
        lease = self._claim()
        self.assertEqual(lease.generation, 1)
        with closing(sqlite3.connect(self.database)) as connection:
            token_hash, stored_generation = connection.execute(
                "SELECT lease_token_hash, generation FROM broker_work"
            ).fetchone()
        self.assertEqual(stored_generation, 1)
        self.assertTrue(token_hash.startswith("sha256:"))
        self.assertNotIn(lease.lease_token, token_hash)

        self.clock.value += 4
        extended = self.broker.heartbeat(lease)
        self.assertEqual(extended.generation, lease.generation)
        self.assertEqual(extended.lease_token, lease.lease_token)
        self.assertEqual(extended.lease_expires_ns, self.clock.value + 10)
        self.broker.close()
        self.broker = self._open()
        completion = self.broker.complete(
            extended, self._attempt(extended.action)
        )
        self.assertEqual(completion.work_digest, self.work.work_digest)

        forged = replace(lease, lease_token=(b"x" * 32).hex())
        with self.assertRaises(ExperimentalBrokerLeaseLost):
            self.broker.complete(forged, self._attempt(forged.action))

    def test_missing_or_corrupt_ordinary_input_rolls_claim_back(self) -> None:
        self._publish()
        hexadecimal = self.target.payload_digest.removeprefix("sha256:")
        target_path = self.store.layout.objects / hexadecimal[:2] / hexadecimal[2:]

        target_path.unlink()
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self._claim("missing-input")
        state = self.broker.state(self.work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 0))

        self.store.put(self.target.payload, expected_id=self.target.payload_digest)
        target_path.write_bytes(b"corrupt-input")
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self._claim("corrupt-input")
        state = self.broker.state(self.work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 0))

        target_path.unlink()
        self.store.put(self.target.payload, expected_id=self.target.payload_digest)
        self.assertEqual(self._claim("restored-input").generation, 1)

    def test_expiry_redelivers_then_dead_letters_at_delivery_limit(self) -> None:
        self._publish(max_deliveries=2)
        first = self._claim("first")
        self.clock.value = first.lease_expires_ns
        with self.assertRaises(ExperimentalBrokerLeaseLost):
            self.broker.heartbeat(first)
        self.assertEqual(self.broker.state(self.work.work_digest).status, "pending")
        with self.assertRaises(ExperimentalBrokerLeaseLost):
            self.broker.complete(first, self._attempt(first.action))

        second = self._claim("second")
        self.assertEqual(second.generation, 2)
        self.assertEqual(self.broker.state(self.work.work_digest).delivery_count, 2)
        with self.assertRaises(ExperimentalBrokerLeaseLost):
            self.broker.complete(first, self._attempt(first.action))
        self.clock.value = second.lease_expires_ns
        with self.assertRaises(ExperimentalBrokerLeaseLost):
            self.broker.complete(second, self._attempt(second.action))
        state = self.broker.state(self.work.work_digest)
        self.assertEqual(state.status, "dead_letter")
        self.assertEqual(
            state.dead_letter_reason, "lease_expired_after_max_deliveries"
        )
        self.assertEqual(self.broker.counts.dead_letter, 1)
        self.assertIsNone(
            self.broker.claim(
                "third",
                self.action.binding.worker_identity_digest,
                self.action.binding.checker_identity_digest,
            )
        )

    def test_completion_quarantines_reconstructs_retries_and_conflicts(self) -> None:
        self._publish()
        lease = self._claim()
        attempt = self._attempt(lease.action)
        completion = self.broker.complete(lease, attempt)
        assert attempt.submission is not None
        output = attempt.submission.outputs[0]
        self.assertEqual(
            self.store.get_quarantined(output.payload_digest), output.payload
        )
        durable = self.broker.result(self.work.work_digest)
        self.assertIsNotNone(durable)
        assert durable is not None
        self.assertEqual(durable.completion, completion)
        self.assertEqual(durable.attempt, attempt)

        self.clock.value = lease.lease_expires_ns + 100
        self.broker.close()
        self.broker = self._open()
        self.assertEqual(self.broker.complete(lease, attempt), completion)
        with self.assertRaises(ExperimentalBrokerConflict):
            self.broker.complete(
                lease, self._attempt(lease.action, diagnostic="different")
            )

    def test_appliance_bound_work_routes_exactly_and_persists_fenced_receipt(
        self,
    ) -> None:
        appliance = verifier_appliance(self.action.binding.checker_identity_digest)
        self.broker.publish(
            self.work,
            self.action,
            appliance_identity=appliance,
        )
        self.assertIsNone(
            self.broker.claim(
                "legacy-worker",
                self.action.binding.worker_identity_digest,
                self.action.binding.checker_identity_digest,
            )
        )
        self.assertIsNone(
            self.broker.claim(
                "wrong-appliance-worker",
                self.action.binding.worker_identity_digest,
                self.action.binding.checker_identity_digest,
                appliance_identity_digest=digest("another-appliance"),
            )
        )
        lease = self.broker.claim(
            "exact-appliance-worker",
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
            appliance_identity_digest=appliance.appliance_identity_digest,
        )
        self.assertIsNotNone(lease)
        assert lease is not None
        self.assertEqual(lease.appliance_identity, appliance)
        self.assertIsNotNone(lease.appliance_work_binding)
        attempt = self._attempt(lease.action)
        observation = VerifierApplianceObservation.bind(
            appliance,
            capability_report_digest=digest("appliance-capability-report"),
        )
        completion = self.broker.complete(
            lease,
            attempt,
            appliance_observation=observation,
        )
        self.assertEqual(
            self.broker.complete(
                lease,
                attempt,
                appliance_observation=observation,
            ),
            completion,
        )
        result = self.broker.result(self.work.work_digest)
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result.completion, completion)
        self.assertEqual(result.appliance_identity, appliance)
        self.assertEqual(result.appliance_observation, observation)
        self.assertIsNotNone(result.appliance_run_receipt)
        assert result.appliance_run_receipt is not None
        self.assertEqual(
            result.appliance_run_receipt.lease_consumer_id,
            lease.consumer_id,
        )
        self.assertEqual(
            result.appliance_run_receipt.lease_generation,
            lease.generation,
        )
        state = self.broker.state(self.work.work_digest)
        self.assertEqual(
            state.appliance_run_receipt_digest,
            result.appliance_run_receipt.run_receipt_digest,
        )
        self.broker.check_integrity()
        self.broker.close()
        self.broker = self._open()
        self.assertEqual(
            self.broker.result(self.work.work_digest),
            result,
        )

    def test_appliance_claim_cannot_take_legacy_work(self) -> None:
        appliance = verifier_appliance(self.action.binding.checker_identity_digest)
        self._publish()
        self.assertIsNone(
            self.broker.claim(
                "appliance-worker",
                self.action.binding.worker_identity_digest,
                self.action.binding.checker_identity_digest,
                appliance_identity_digest=appliance.appliance_identity_digest,
            )
        )
        self.assertEqual(
            self.broker.state(self.work.work_digest).status,
            "pending",
        )

    def test_appliance_completion_rejects_missing_or_different_observation(
        self,
    ) -> None:
        appliance = verifier_appliance(self.action.binding.checker_identity_digest)
        self.broker.publish(
            self.work,
            self.action,
            appliance_identity=appliance,
        )
        lease = self.broker.claim(
            "appliance-worker",
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
            appliance_identity_digest=appliance.appliance_identity_digest,
        )
        assert lease is not None
        attempt = self._attempt(lease.action)
        with self.assertRaisesRegex(
            ValueError,
            "requires its exact observation",
        ):
            self.broker.complete(lease, attempt)

        another_appliance = replace(
            appliance,
            appliance_identity_digest="",
            image_manifest_digest=digest("different-appliance-image"),
        ).with_digest()
        wrong_observation = VerifierApplianceObservation.bind(
            another_appliance,
            capability_report_digest=digest("wrong-capability-report"),
        )
        with self.assertRaisesRegex(
            ValueError,
            "not exactly bound",
        ):
            self.broker.complete(
                lease,
                attempt,
                appliance_observation=wrong_observation,
            )

    def test_appliance_execution_or_checker_failure_stays_transport_only(
        self,
    ) -> None:
        appliance = verifier_appliance(self.action.binding.checker_identity_digest)
        self.broker.publish(
            self.work,
            self.action,
            appliance_identity=appliance,
        )
        lease = self.broker.claim(
            "appliance-worker",
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
            appliance_identity_digest=appliance.appliance_identity_digest,
        )
        assert lease is not None
        observation = VerifierApplianceObservation.bind(
            appliance,
            capability_report_digest=digest("failed-appliance-report"),
        )
        failed_telemetry = ResearchNodeTelemetry(
            lease.action.envelope.payload_digest,
            lease.action.binding.worker_identity_digest,
            "failed",
            None,
            "worker-failed:RuntimeError",
            "measured",
            1,
            1,
            0,
            0,
        )
        with self.assertRaisesRegex(
            ExperimentalBrokerError,
            "failures remain transport failures",
        ):
            self.broker.complete(
                lease,
                CheckedResearchAttempt(
                    lease.action,
                    None,
                    failed_telemetry,
                    None,
                ),
                appliance_observation=observation,
            )

        submitted = self._attempt(lease.action)
        with self.assertRaisesRegex(
            ExperimentalBrokerError,
            "failures remain transport failures",
        ):
            self.broker.complete(
                lease,
                CheckedResearchAttempt(
                    submitted.action,
                    submitted.submission,
                    submitted.telemetry,
                    None,
                ),
                appliance_observation=observation,
            )
        self.assertEqual(
            self.broker.state(self.work.work_digest).status,
            "leased",
        )

    def test_completion_rechecks_expiry_after_quarantine_write(self) -> None:
        self._publish()
        lease = self._claim()
        attempt = self._attempt(lease.action)
        completion_times = iter((self.clock.value, lease.lease_expires_ns))
        self.broker._clock_ns = lambda: next(completion_times)

        with self.assertRaises(ExperimentalBrokerLeaseLost):
            self.broker.complete(lease, attempt)
        assert attempt.submission is not None
        output = attempt.submission.outputs[0]
        self.assertEqual(
            self.store.get_quarantined(output.payload_digest), output.payload
        )
        self.clock.value = lease.lease_expires_ns
        self.broker._clock_ns = self.clock
        state = self.broker.state(self.work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 1))
        self.assertIsNone(self.broker.result(self.work.work_digest))

    def test_completion_samples_deadline_only_after_write_lock_acquisition(
        self,
    ) -> None:
        self._publish()
        lease = self._claim()
        attempt = self._attempt(lease.action)
        clock_sampled = threading.Event()

        def observed_clock() -> int:
            clock_sampled.set()
            return self.clock()

        self.broker._clock_ns = observed_clock
        with closing(
            sqlite3.connect(self.database, isolation_level=None, timeout=5)
        ) as blocker:
            blocker.execute("BEGIN IMMEDIATE")
            started = threading.Event()

            def complete_while_blocked():  # type: ignore[no-untyped-def]
                started.set()
                return self.broker.complete(lease, attempt)

            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(complete_while_blocked)
                self.assertTrue(started.wait(1))
                self.assertFalse(clock_sampled.wait(0.25))
                self.clock.value = lease.lease_expires_ns
                blocker.commit()
                with self.assertRaises(ExperimentalBrokerLeaseLost):
                    future.result(timeout=5)
        self.assertEqual(self.broker.state(self.work.work_digest).status, "pending")

    def test_missing_quarantined_output_fails_closed_on_result_reconstruction(
        self,
    ) -> None:
        self._publish()
        lease = self._claim()
        attempt = self._attempt(lease.action)
        self.broker.complete(lease, attempt)
        assert attempt.submission is not None
        output_digest = attempt.submission.outputs[0].payload_digest
        hexadecimal = output_digest.removeprefix("sha256:")
        quarantine_path = (
            self.store.layout.quarantine / hexadecimal[:2] / hexadecimal[2:]
        )
        quarantine_path.unlink()

        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker.result(self.work.work_digest)
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker.check_integrity()

    def test_tampered_appliance_receipt_is_detected(self) -> None:
        appliance = verifier_appliance(self.action.binding.checker_identity_digest)
        self.broker.publish(
            self.work,
            self.action,
            appliance_identity=appliance,
        )
        lease = self.broker.claim(
            "appliance-worker",
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
            appliance_identity_digest=appliance.appliance_identity_digest,
        )
        assert lease is not None
        self.broker.complete(
            lease,
            self._attempt(lease.action),
            appliance_observation=VerifierApplianceObservation.bind(
                appliance,
                capability_report_digest=digest("tamper-capability-report"),
            ),
        )
        self.broker.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE broker_work SET appliance_run_receipt_payload = ?",
                (b"{}",),
            )
            connection.commit()
        self.broker = self._open()
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker.result(self.work.work_digest)
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker.check_integrity()

    def test_acknowledged_completion_remains_readable_after_crash_reopen(self) -> None:
        self._publish()
        lease = self._claim()
        attempt = self._attempt(lease.action)
        completion = self.broker.complete(lease, attempt)

        # A coordinator may accept into its journal here and crash before ack.
        self.broker.close()
        self.broker = self._open()
        durable = self.broker.result(self.work.work_digest)
        self.assertIsNotNone(durable)
        assert durable is not None
        self.assertEqual(durable.completion, completion)
        state = self.broker.acknowledge(
            self.work.work_digest, completion.completion_digest
        )
        self.assertEqual(state.status, "acknowledged")
        self.assertEqual(
            self.broker.acknowledge(
                self.work.work_digest, completion.completion_digest
            ),
            state,
        )
        self.broker.close()
        self.broker = self._open()
        self.assertEqual(
            self.broker.result(self.work.work_digest).completion,  # type: ignore[union-attr]
            completion,
        )
        self.assertEqual(self.broker.counts.acknowledged, 1)

    def test_real_coordinator_accept_crash_replay_ack_and_local_parity(self) -> None:
        adapter = DurableFixtureAdapter()
        initial = ResearchInitialGraph(
            root_question_digest=digest("durable-integration-question"),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        spec = ResearchCampaignSpec(
            root_question_digest=initial.root_question_digest,
            initial_state_digest=initial.initial_state_digest,
            initial_frontier_digest=initial.initial_state_digest,
            adapter_id=adapter.adapter_id,
            limits=ResearchCampaignLimits(
                max_steps=2,
                max_failures=1,
                max_wall_time_ms=10_000,
                max_total_output_bytes=10_000,
            ),
        ).with_digest()
        proposed = self._action(
            frontier_digest=initial.initial_state_digest,
            include_new_inputs=True,
        )
        inputs = tuple(
            sorted((self.target.payload_digest, self.context.payload_digest))
        )
        decision = ResearchStepDecision(
            campaign_digest=spec.campaign_digest,
            ordinal=0,
            frontier_digest=initial.initial_state_digest,
            coordinator_derivation_identity_digest=(
                adapter.coordinator_derivation_identity_digest
            ),
            candidate_action_digests=(proposed.binding.action_digest,),
            selected_action_digest=proposed.binding.action_digest,
            selected_envelope_digest=proposed.envelope.payload_digest,
            input_blob_digests=inputs,
            new_input_blob_digests=inputs,
        ).with_digest()

        def seed_journal(path: Path, store):  # type: ignore[no-untyped-def]
            ledger = SQLiteLedger(path)
            journal = ResearchJournal(ledger, store)
            journal.persist_initial_graph(initial)
            journal.append_campaign(spec)
            journal.persist_proposed_action(proposed)
            journal.append_decision(decision)
            return ledger, journal

        local_store = FilesystemContentAddressedStore(self.root / "local-objects")
        local_ledger, local_journal = seed_journal(
            self.root / "local-research.sqlite3", local_store
        )
        distributed_ledger, distributed_journal = seed_journal(
            self.root / "distributed-research.sqlite3", self.store
        )
        active_distributed_ledger = distributed_ledger
        try:
            runner = ResearchCampaignRunner(
                distributed_journal, UnusedAttemptExecutor()
            )
            appliance = verifier_appliance(
                proposed.binding.checker_identity_digest
            )
            trusted_checker = DurableFixtureChecker()
            registry = ResearchComponentRegistry(
                workers={},
                checkers={
                    proposed.binding.checker_identity_digest: trusted_checker
                },
            )
            coordinator = ExperimentalDistributedResearchCoordinator(
                runner,
                self.broker,
                registry,
                appliance,
            )
            local_runner = ResearchCampaignRunner(
                local_journal, UnusedAttemptExecutor()
            )
            work, action = work_order_for_open_decision(
                distributed_journal,
                spec.campaign_digest,
                adapter=adapter,
            )
            records_before_transport = len(distributed_ledger.records())
            self.assertEqual(
                coordinator.publish_open_work(spec.campaign_digest, adapter),
                work,
            )
            lease = self.broker.claim(
                "integration-worker",
                action.binding.worker_identity_digest,
                action.binding.checker_identity_digest,
                appliance_identity_digest=appliance.appliance_identity_digest,
            )
            self.assertIsNotNone(lease)
            assert lease is not None
            attempt = self._attempt(lease.action)
            observation = VerifierApplianceObservation.bind(
                appliance,
                capability_report_digest=digest("qualified-appliance-boot"),
            )
            completion = self.broker.complete(
                lease,
                attempt,
                appliance_observation=observation,
            )
            self.assertEqual(
                len(distributed_ledger.records()), records_before_transport
            )
            self.assertEqual(
                distributed_journal.resume(spec.campaign_digest).open_decision,
                decision,
            )

            # The supported coordinator import path must fail before touching
            # the journal when broker-owned quarantine evidence is unavailable.
            assert attempt.submission is not None
            output = attempt.submission.outputs[0]
            hexadecimal = output.payload_digest.removeprefix("sha256:")
            quarantine_path = (
                self.store.layout.quarantine
                / hexadecimal[:2]
                / hexadecimal[2:]
            )
            quarantine_path.unlink()
            with self.assertRaises(ExperimentalBrokerIntegrityError):
                coordinator.import_completed_work(
                    spec.campaign_digest,
                    adapter,
                    work.work_digest,
                )
            self.assertEqual(
                len(distributed_ledger.records()), records_before_transport
            )
            self.assertEqual(
                distributed_journal.resume(spec.campaign_digest).open_decision,
                decision,
            )
            self.store.put_quarantined(
                output.payload,
                expected_id=output.payload_digest,
            )

            # A canonical worker-side check is still only a claim.  If the
            # coordinator-local checker replay differs, import stops before
            # derivation, journal append, or broker acknowledgment.  Retrying
            # remains possible after the trusted checker is restored.
            trusted_checker.accept = False
            with self.assertRaisesRegex(
                ExperimentalBrokerError,
                "trusted coordinator checker replay rejected",
            ):
                coordinator.import_completed_work(
                    spec.campaign_digest,
                    adapter,
                    work.work_digest,
                )
            self.assertEqual(trusted_checker.call_count, 1)
            self.assertEqual(
                len(distributed_ledger.records()),
                records_before_transport,
            )
            self.assertEqual(
                distributed_journal.resume(spec.campaign_digest).open_decision,
                decision,
            )
            self.assertEqual(
                self.broker.state(work.work_digest).status,
                "completed",
            )
            trusted_checker.accept = True

            # Simulate a crash before the first journal import and reconstruct
            # every authority-inert completion component from durable storage.
            self.broker.close()
            self.broker = self._open()
            durable_before_import = self.broker.result(work.work_digest)
            self.assertIsNotNone(durable_before_import)
            assert durable_before_import is not None
            self.assertEqual(durable_before_import.work, work)
            completion = durable_before_import.completion
            attempt = durable_before_import.attempt

            local_terminal = local_runner.accept_checked_attempt(
                spec.campaign_digest, adapter, attempt
            )
            terminal = runner.accept_work_completion(
                spec.campaign_digest,
                adapter,
                work,
                completion,
                attempt,
            )
            self.assertEqual(terminal, local_terminal)
            self.assertEqual(
                distributed_journal.resume(spec.campaign_digest).frontier_digest,
                local_journal.resume(spec.campaign_digest).frontier_digest,
            )
            records_after_accept = len(distributed_ledger.records())

            # Simulate a coordinator crash after its terminal commit and before ack.
            self.broker.close()
            distributed_ledger.close()
            active_distributed_ledger = None
            self.broker = self._open()
            reopened_ledger = SQLiteLedger(self.root / "distributed-research.sqlite3")
            active_distributed_ledger = reopened_ledger
            reopened_journal = ResearchJournal(reopened_ledger, self.store)
            reopened_runner = ResearchCampaignRunner(
                reopened_journal, UnusedAttemptExecutor()
            )
            reopened_coordinator = ExperimentalDistributedResearchCoordinator(
                reopened_runner,
                self.broker,
                registry,
                appliance,
            )
            imported = reopened_coordinator.import_completed_work(
                spec.campaign_digest,
                adapter,
                work.work_digest,
            )
            self.assertEqual(imported.work, work)
            self.assertEqual(imported.completion, completion)
            self.assertEqual(imported.attempt, attempt)
            self.assertEqual(imported.terminal, terminal)
            self.assertEqual(len(reopened_ledger.records()), records_after_accept)
            acknowledged = imported.broker_state
            self.assertEqual(acknowledged.status, "acknowledged")
            self.assertEqual(len(reopened_ledger.records()), records_after_accept)

            self.broker.close()
            self.broker = self._open()
            self.assertEqual(self.broker.state(work.work_digest), acknowledged)
            self.assertEqual(
                self.broker.result(work.work_digest).completion,  # type: ignore[union-attr]
                completion,
            )
        finally:
            local_ledger.close()
            if active_distributed_ledger is not None:
                active_distributed_ledger.close()

    def test_schema_and_profile_mismatch_fails_closed_on_reopen(self) -> None:
        self.broker.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE broker_metadata SET interface_version = ? WHERE singleton = 1",
                (EXPERIMENTAL_SQLITE_BROKER_INTERFACE + "-tampered",),
            )
            connection.commit()
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker = self._open()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE broker_metadata SET interface_version = ? WHERE singleton = 1",
                (EXPERIMENTAL_SQLITE_BROKER_INTERFACE,),
            )
            connection.execute(
                f"PRAGMA user_version = "
                f"{EXPERIMENTAL_SQLITE_BROKER_SCHEMA_VERSION - 1}"
            )
            connection.commit()
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker = self._open()

    def test_weakened_table_constraints_fail_closed_on_reopen(self) -> None:
        self.broker.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("ALTER TABLE broker_work RENAME TO broker_work_old")
            connection.execute(
                "CREATE TABLE broker_work AS SELECT * FROM broker_work_old"
            )
            connection.execute("DROP TABLE broker_work_old")
            connection.execute(
                "CREATE INDEX broker_work_route ON broker_work("
                "status, worker_identity_digest, checker_identity_digest, work_digest)"
            )
            connection.commit()
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker = self._open()

    def test_forged_schema_text_without_physical_unique_indexes_fails(self) -> None:
        self.broker.close()
        with closing(sqlite3.connect(self.database)) as connection:
            original_sql = connection.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'broker_work'"
            ).fetchone()[0]
            connection.execute("ALTER TABLE broker_work RENAME TO broker_work_old")
            connection.execute(
                "CREATE TABLE broker_work AS SELECT * FROM broker_work_old"
            )
            connection.execute("DROP TABLE broker_work_old")
            connection.execute(
                "CREATE INDEX broker_work_route ON broker_work("
                "status, worker_identity_digest, checker_identity_digest, work_digest)"
            )
            connection.execute("PRAGMA writable_schema = ON")
            connection.execute(
                "UPDATE sqlite_master SET sql = ? WHERE name = 'broker_work'",
                (original_sql,),
            )
            connection.execute("PRAGMA writable_schema = OFF")
            connection.commit()
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker = self._open()

    def test_fractional_lifecycle_values_fail_closed(self) -> None:
        self._publish()
        lease = self._claim()
        self.broker.complete(lease, self._attempt(lease.action))
        self.broker.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE broker_work SET generation = 1.5, delivery_count = 1.5"
            )
            connection.commit()
        self.broker = self._open()
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker.state(self.work.work_digest)
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker.check_integrity()

    def test_tampered_canonical_component_is_detected(self) -> None:
        self._publish()
        self.broker.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE broker_work SET work_payload = ? WHERE work_digest = ?",
                (b"{}", self.work.work_digest),
            )
            connection.commit()
        self.broker = self._open()
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker.state(self.work.work_digest)
        with self.assertRaises(ExperimentalBrokerIntegrityError):
            self.broker.check_integrity()


if __name__ == "__main__":
    unittest.main()
