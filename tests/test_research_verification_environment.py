from __future__ import annotations

from dataclasses import fields, replace
import unittest

from proofgraph.canonical import SchemaValidationError, sha256_digest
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
from proofgraph_research.distributed_contract import (
    RESEARCH_WORK_COMPLETION_PROFILE,
    RESEARCH_WORK_ORDER_PROFILE,
    ResearchWorkCompletion,
    ResearchWorkOrder,
)
from proofgraph_research.journal import (
    ResearchStepDecision,
    ResearchStepOutcome,
    ResearchStepTerminal,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
    bind_check_outcome,
)
from proofgraph_research.verification_environment import (
    CoordinatorAcceptanceReceipt,
    DeclaredWorkerEnvironmentClaim,
    VerificationEnvironmentContractError,
    ConfiguredVerificationBoundary,
    WorkerExecutionEnvironmentIdentity,
    WorkerExecutionEnvironmentRequirement,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class VerificationEnvironmentContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = ResearchOutputBlob.capture(
            "application/octet-stream", b"environment-target"
        )
        self.context = ResearchOutputBlob.capture(
            "application/octet-stream", b"environment-context"
        )
        envelope = ResearchNodeEnvelope(
            node_id="environment-node",
            frontier_digest=digest("environment-frontier"),
            target_digest=self.target.payload_digest,
            context_digests=(self.context.payload_digest,),
            instruction="Return one candidate for exact checking.",
            budget=ResearchResourceBudget(
                max_output_blobs=1,
                max_output_blob_bytes=1024,
                max_total_output_bytes=1024,
                max_wall_time_ms=1000,
                max_peak_memory_bytes=1024 * 1024,
                max_tool_calls=0,
                max_network_requests=0,
            ),
            tool_policy=ResearchToolPolicy(digest("tool-policy"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        self.worker_identity = digest("worker")
        self.checker_identity = digest("checker")
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id="environment-fixture",
            action_kind="search",
            strategy_id="environment-fixture",
            worker_identity_digest=self.worker_identity,
            checker_capability="environment-check",
            checker_identity_digest=self.checker_identity,
        ).with_digest()
        self.action = ProposedResearchAction(binding, envelope)
        inputs = tuple(
            sorted((self.target.payload_digest, self.context.payload_digest))
        )
        decision = ResearchStepDecision(
            campaign_digest=digest("campaign"),
            ordinal=0,
            frontier_digest=envelope.frontier_digest,
            coordinator_derivation_identity_digest=digest("adapter"),
            candidate_action_digests=(binding.action_digest,),
            selected_action_digest=binding.action_digest,
            selected_envelope_digest=envelope.payload_digest,
            input_blob_digests=inputs,
            new_input_blob_digests=inputs,
        ).with_digest()
        self.work = ResearchWorkOrder.bind(decision, self.action)

        submission = wrap_worker_outputs(
            envelope,
            self.worker_identity,
            (("application/octet-stream", b"candidate"),),
        )
        self.check_result = bind_check_outcome(
            self.action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("valid",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            envelope.payload_digest,
            self.worker_identity,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            5,
            4096,
            0,
            0,
        )
        self.attempt = CheckedResearchAttempt(
            self.action,
            submission,
            telemetry,
            self.check_result,
        )
        self.completion = ResearchWorkCompletion.bind(self.work, self.attempt)
        self.worker_environment = self._worker_environment()
        self.requirement = WorkerExecutionEnvironmentRequirement.bind(
            self.work,
            self.worker_environment,
        )
        self.claim = DeclaredWorkerEnvironmentClaim.bind(
            self.requirement,
            self.worker_environment,
            capability_report_digest=digest("capability-report"),
            lease_consumer_id="worker-pool-1",
            lease_generation=3,
        )
        self.configured_verification_boundary = self._configured_verification_boundary()
        self.terminal = self._terminal()
        self.receipt = self._receipt()

    def _worker_environment(
        self,
        **changes: object,
    ) -> WorkerExecutionEnvironmentIdentity:
        values = {
            "environment_manifest_digest": digest("worker-environment"),
            "executor_identity_digest": digest("worker-executor"),
            "isolation_policy_digest": digest("worker-isolation"),
            "resource_policy_digest": digest("worker-resources"),
            "network_policy_digest": digest("worker-network"),
            **changes,
        }
        return WorkerExecutionEnvironmentIdentity(  # type: ignore[arg-type]
            **values
        ).with_digest()

    def _configured_verification_boundary(
        self,
        **changes: object,
    ) -> ConfiguredVerificationBoundary:
        values = {
            "operating_system": "test-os",
            "architecture": "test-architecture",
            "operating_system_manifest_digest": digest("test-os-build"),
            "runtime_manifest_digest": digest("python-runtime"),
            "toolchain_manifest_digest": digest("lean-toolchain"),
            "sandbox_manifest_digest": digest("test-sandbox-profile"),
            "coordinator_identity_digest": digest("coordinator"),
            "checker_runner_identity_digest": digest("checker-runner"),
            "isolation_backend": "declared-test-boundary",
            "checker_identity_digests": (self.checker_identity,),
            "resource_policy_digest": digest("verifier-resources"),
            "network_policy_digest": digest("verifier-network"),
            **changes,
        }
        return ConfiguredVerificationBoundary(  # type: ignore[arg-type]
            **values
        ).with_digest()

    def _terminal(self, **changes: object) -> ResearchStepTerminal:
        output_digest = self.attempt.submission.outputs[0].payload_digest  # type: ignore[union-attr]
        values = {
            "campaign_digest": self.work.campaign_digest,
            "ordinal": self.work.ordinal,
            "decision_digest": self.work.decision_digest,
            "action_digest": self.work.action_digest,
            "outcome": ResearchStepOutcome.COMPLETED,
            "submission_digest": self.completion.submission_digest,
            "telemetry_digest": self.completion.telemetry_digest,
            "check_result_digest": self.check_result.check_digest,
            "delta_digest": digest("delta"),
            "resulting_frontier_digest": digest("next-frontier"),
            "ordinary_blob_digests": tuple(
                sorted((*self.work.input_blob_digests, output_digest))
            ),
            "quarantined_blob_digests": (output_digest,),
            "derived_blob_digests": (),
            "promoted_blob_digests": (output_digest,),
            "charged_output_bytes": (
                self.target.size_bytes
                + self.context.size_bytes
                + self.attempt.submission.outputs[0].size_bytes  # type: ignore[union-attr]
            ),
            "charged_wall_time_ms": 5,
            **changes,
        }
        return ResearchStepTerminal(**values).with_digest()  # type: ignore[arg-type]

    def _receipt(
        self,
        *,
        requirement: WorkerExecutionEnvironmentRequirement | None = None,
        worker_environment: WorkerExecutionEnvironmentIdentity | None = None,
        claim: DeclaredWorkerEnvironmentClaim | None = None,
        configured_verification_boundary: ConfiguredVerificationBoundary | None = None,
        completion: ResearchWorkCompletion | None = None,
        attempt: CheckedResearchAttempt | None = None,
        trusted_check_result: object = ...,
        terminal: ResearchStepTerminal | None = None,
    ) -> CoordinatorAcceptanceReceipt:
        trusted = (
            self.check_result
            if trusted_check_result is ...
            else trusted_check_result
        )
        return CoordinatorAcceptanceReceipt.bind(
            self.requirement if requirement is None else requirement,
            self.worker_environment
            if worker_environment is None
            else worker_environment,
            self.claim if claim is None else claim,
            self.configured_verification_boundary
            if configured_verification_boundary is None
            else configured_verification_boundary,
            self.work,
            self.completion if completion is None else completion,
            self.attempt if attempt is None else attempt,
            trusted,  # type: ignore[arg-type]
            self.terminal if terminal is None else terminal,
        )

    def test_all_records_are_canonical_and_authority_inert(self) -> None:
        records = (
            (WorkerExecutionEnvironmentIdentity, self.worker_environment),
            (WorkerExecutionEnvironmentRequirement, self.requirement),
            (DeclaredWorkerEnvironmentClaim, self.claim),
            (ConfiguredVerificationBoundary, self.configured_verification_boundary),
            (CoordinatorAcceptanceReceipt, self.receipt),
        )
        for record_type, record in records:
            with self.subTest(record_type=record_type.__name__):
                self.assertEqual(record_type.from_bytes(record.to_bytes()), record)
                self.assertEqual(record.authority_effect, NO_AUTHORITY)
                self.assertFalse(record.closure_created)
                self.assertFalse(record.authoritative_status_created)
                record.require_valid_digest()

        receipt_fields = {item.name for item in fields(CoordinatorAcceptanceReceipt)}
        self.assertFalse(
            receipt_fields
            & {"signature", "attestation", "authority", "timestamp", "host_model"}
        )
        self.assertNotIn("coordinator_identity_digest", receipt_fields)
        self.assertNotIn("checker_runner_identity_digest", receipt_fields)

    def test_existing_work_and_completion_profile_two_bytes_are_unchanged(self) -> None:
        work_payload = self.work.to_bytes()
        completion_payload = self.completion.to_bytes()
        self.assertEqual(self.work.profile, RESEARCH_WORK_ORDER_PROFILE)
        self.assertEqual(self.completion.profile, RESEARCH_WORK_COMPLETION_PROFILE)
        self.assertEqual(RESEARCH_WORK_ORDER_PROFILE.rsplit("/", 1)[1], "2")
        self.assertEqual(RESEARCH_WORK_COMPLETION_PROFILE.rsplit("/", 1)[1], "2")
        for new_name in (
            b"worker_environment_identity_digest",
            b"configured_verification_boundary_digest",
            b"acceptance_receipt_digest",
        ):
            self.assertNotIn(new_name, work_payload)
            self.assertNotIn(new_name, completion_payload)

        self.receipt.require_for(
            self.requirement,
            self.worker_environment,
            self.claim,
            self.configured_verification_boundary,
            self.work,
            self.completion,
            self.attempt,
            self.check_result,
            self.terminal,
        )
        self.assertEqual(self.work.to_bytes(), work_payload)
        self.assertEqual(self.completion.to_bytes(), completion_payload)

    def test_worker_environment_identity_is_stable_and_work_agnostic(self) -> None:
        changed_work = replace(self.work, work_digest="", ordinal=1).with_digest()
        another_requirement = WorkerExecutionEnvironmentRequirement.bind(
            changed_work,
            self.worker_environment,
        )
        self.assertEqual(
            another_requirement.worker_environment_identity_digest,
            self.requirement.worker_environment_identity_digest,
        )
        self.assertNotEqual(
            another_requirement.worker_environment_requirement_digest,
            self.requirement.worker_environment_requirement_digest,
        )
        changed_environment = self._worker_environment(
            executor_identity_digest=digest("another-executor")
        )
        self.assertNotEqual(
            changed_environment.worker_environment_identity_digest,
            self.worker_environment.worker_environment_identity_digest,
        )

    def test_requirement_binds_work_and_stable_worker_environment(self) -> None:
        self.requirement.require_for(self.work, self.worker_environment)
        changed_work = replace(self.work, work_digest="", ordinal=1).with_digest()
        with self.assertRaisesRegex(
            VerificationEnvironmentContractError,
            "differs from its work",
        ):
            self.requirement.require_for(changed_work, self.worker_environment)
        with self.assertRaisesRegex(
            VerificationEnvironmentContractError,
            "differs from its work",
        ):
            self.requirement.require_for(
                self.work,
                self._worker_environment(
                    isolation_policy_digest=digest("another-isolation")
                ),
            )

    def test_worker_claim_is_explicitly_declared_and_lease_bound(self) -> None:
        self.claim.require_for(
            self.requirement,
            self.worker_environment,
            lease_consumer_id="worker-pool-1",
            lease_generation=3,
        )
        for consumer, generation in (
            ("another-pool", 3),
            ("worker-pool-1", 4),
        ):
            with (
                self.subTest(consumer=consumer, generation=generation),
                self.assertRaisesRegex(
                    VerificationEnvironmentContractError,
                    "differs from its requirement or lease",
                ),
            ):
                self.claim.require_for(
                    self.requirement,
                    self.worker_environment,
                    lease_consumer_id=consumer,
                    lease_generation=generation,
                )

        changed_environment = self._worker_environment(
            environment_manifest_digest=digest("another-worker-environment")
        )
        with self.assertRaisesRegex(
            VerificationEnvironmentContractError,
            "identity differs",
        ):
            DeclaredWorkerEnvironmentClaim.bind(
                self.requirement,
                changed_environment,
                capability_report_digest=digest("capability-report"),
                lease_consumer_id="worker-pool-1",
                lease_generation=3,
            )

    def test_configured_boundary_is_platform_neutral_and_binds_checker(self) -> None:
        self.configured_verification_boundary.require_checker(self.checker_identity)
        linux = self._configured_verification_boundary(
            operating_system="linux",
            architecture="x86_64",
            operating_system_manifest_digest=digest("linux-build"),
            isolation_backend="landlock-seccomp-v1",
        )
        linux.require_checker(self.checker_identity)
        self.assertNotEqual(
            linux.configured_verification_boundary_digest,
            self.configured_verification_boundary.configured_verification_boundary_digest,
        )
        with self.assertRaisesRegex(
            VerificationEnvironmentContractError,
            "does not bind",
        ):
            self.configured_verification_boundary.require_checker(digest("another-checker"))
        with self.assertRaisesRegex(SchemaValidationError, "sorted and unique"):
            self._configured_verification_boundary(
                checker_identity_digests=(
                    self.checker_identity,
                    self.checker_identity,
                )
            )
        with self.assertRaisesRegex(SchemaValidationError, "lowercase"):
            self._configured_verification_boundary(operating_system="macOS")

    def test_acceptance_receipt_binds_post_replay_result_and_terminal(self) -> None:
        self.assertEqual(
            self.receipt.trusted_check_result_digest,
            self.check_result.check_digest,
        )
        self.assertEqual(
            self.receipt.worker_reported_check_result_digest,
            self.check_result.check_digest,
        )
        self.assertEqual(
            self.receipt.terminal_digest,
            self.terminal.terminal_digest,
        )
        self.assertEqual(
            self.receipt.configured_verification_boundary_digest,
            self.configured_verification_boundary.configured_verification_boundary_digest,
        )

        changed_result = replace(
            self.check_result,
            check_digest="",
            reason_codes=("another-valid-reason",),
        ).with_digest()
        with self.assertRaisesRegex(
            VerificationEnvironmentContractError,
            "trusted checker replay differs",
        ):
            self._receipt(trusted_check_result=changed_result)

        with self.assertRaisesRegex(
            SchemaValidationError,
            "accepted submission requires",
        ):
            replace(
                self.receipt,
                acceptance_receipt_digest="",
                worker_reported_check_result_digest=None,
                trusted_check_result_digest=None,
            ).with_digest()

        changed_terminal = self._terminal(
            decision_digest=digest("another-decision")
        )
        with self.assertRaisesRegex(
            VerificationEnvironmentContractError,
            "journal terminal differs",
        ):
            self._receipt(terminal=changed_terminal)

    def test_receipt_rejects_derivable_terminal_semantic_conflicts(self) -> None:
        output_digest = self.attempt.submission.outputs[0].payload_digest  # type: ignore[union-attr]
        conflicts = (
            {"outcome": ResearchStepOutcome.FAILED},
            {"promoted_blob_digests": ()},
            {"quarantined_blob_digests": ()},
            {"charged_wall_time_ms": 0},
            {"ordinary_blob_digests": (output_digest,)},
            {"charged_output_bytes": 0},
        )
        for changes in conflicts:
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(
                    VerificationEnvironmentContractError,
                    "contradicts derivable attempt semantics",
                ),
            ):
                self._receipt(terminal=self._terminal(**changes))

    def test_receipt_rejects_cross_environment_and_forged_provenance(self) -> None:
        another_boundary = self._configured_verification_boundary(
            coordinator_identity_digest=digest("another-coordinator")
        )
        with self.assertRaisesRegex(
            VerificationEnvironmentContractError,
            "differs from accepted provenance",
        ):
            self.receipt.require_for(
                self.requirement,
                self.worker_environment,
                self.claim,
                another_boundary,
                self.work,
                self.completion,
                self.attempt,
                self.check_result,
                self.terminal,
            )

        forged = replace(
            self.receipt,
            acceptance_receipt_digest="",
            configured_verification_boundary_digest=digest("forged-configuration"),
        ).with_digest()
        with self.assertRaisesRegex(
            VerificationEnvironmentContractError,
            "differs from accepted provenance",
        ):
            forged.require_for(
                self.requirement,
                self.worker_environment,
                self.claim,
                self.configured_verification_boundary,
                self.work,
                self.completion,
                self.attempt,
                self.check_result,
                self.terminal,
            )

    def test_lease_and_wire_values_fail_closed(self) -> None:
        for consumer, generation in (
            ("bad consumer", 1),
            ("worker-pool-1", 0),
            ("worker-pool-1", True),
            ("worker-pool-1", 1 << 63),
        ):
            with (
                self.subTest(consumer=consumer, generation=generation),
                self.assertRaises(SchemaValidationError),
            ):
                DeclaredWorkerEnvironmentClaim.bind(
                    self.requirement,
                    self.worker_environment,
                    capability_report_digest=digest("capability-report"),
                    lease_consumer_id=consumer,
                    lease_generation=generation,  # type: ignore[arg-type]
                )

        with self.assertRaisesRegex(SchemaValidationError, "canonically encoded"):
            CoordinatorAcceptanceReceipt.from_bytes(self.receipt.to_bytes() + b"\n")
        unknown = self.receipt.to_dict()
        unknown["signature"] = "not-a-signature"
        with self.assertRaisesRegex(SchemaValidationError, "unknown fields: signature"):
            CoordinatorAcceptanceReceipt.from_dict(unknown)


if __name__ == "__main__":
    unittest.main()
