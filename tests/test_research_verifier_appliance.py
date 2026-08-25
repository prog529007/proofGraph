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
from proofgraph_research.journal import ResearchStepDecision
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
    bind_check_outcome,
)
from proofgraph_research.verifier_appliance import (
    VERIFIER_APPLIANCE_ISOLATION_BACKEND,
    VERIFIER_APPLIANCE_MACHINE,
    VERIFIER_APPLIANCE_SYSTEM,
    VerifierApplianceContractError,
    VerifierApplianceIdentity,
    VerifierApplianceObservation,
    VerifierApplianceRunReceipt,
    VerifierApplianceWorkBinding,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class VerifierApplianceContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = ResearchOutputBlob.capture(
            "application/octet-stream", b"appliance-target"
        )
        self.context = ResearchOutputBlob.capture(
            "application/octet-stream", b"appliance-context"
        )
        envelope = ResearchNodeEnvelope(
            node_id="appliance-node",
            frontier_digest=digest("appliance-frontier"),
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
            tool_policy=ResearchToolPolicy(digest("appliance-tool-policy"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        self.worker_identity = digest("appliance-worker")
        self.checker_identity = digest("appliance-checker")
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id="appliance-fixture",
            action_kind="search",
            strategy_id="appliance-fixture",
            worker_identity_digest=self.worker_identity,
            checker_capability="appliance-check",
            checker_identity_digest=self.checker_identity,
        ).with_digest()
        self.action = ProposedResearchAction(binding, envelope)
        inputs = tuple(
            sorted((self.target.payload_digest, self.context.payload_digest))
        )
        decision = ResearchStepDecision(
            campaign_digest=digest("appliance-campaign"),
            ordinal=0,
            frontier_digest=envelope.frontier_digest,
            coordinator_derivation_identity_digest=digest("appliance-adapter"),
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
            (("application/octet-stream", b"appliance-candidate"),),
        )
        check_result = bind_check_outcome(
            self.action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("appliance-valid",),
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
            check_result,
        )
        self.completion = ResearchWorkCompletion.bind(self.work, self.attempt)
        self.appliance = self._appliance()
        self.work_binding = VerifierApplianceWorkBinding.bind(
            self.work, self.appliance
        )
        self.observation = VerifierApplianceObservation.bind(
            self.appliance,
            capability_report_digest=digest("appliance-capability-report"),
        )
        self.receipt = self._receipt()

    def _appliance(self, **changes: object) -> VerifierApplianceIdentity:
        values = {
            "system": VERIFIER_APPLIANCE_SYSTEM,
            "machine": VERIFIER_APPLIANCE_MACHINE,
            "image_manifest_digest": digest("appliance-image-manifest"),
            "kernel_manifest_digest": digest("appliance-kernel-manifest"),
            "runtime_manifest_digest": digest("appliance-runtime-manifest"),
            "toolchain_manifest_digest": digest("appliance-toolchain-manifest"),
            "sandbox_manifest_digest": digest("appliance-sandbox-manifest"),
            "executor_authority_digest": digest("appliance-executor-authority"),
            "isolation_backend": VERIFIER_APPLIANCE_ISOLATION_BACKEND,
            "checker_identity_digests": (self.checker_identity,),
            "resource_policy_digest": digest("appliance-resource-policy"),
            "network_policy_digest": digest("appliance-network-policy"),
            **changes,
        }
        return VerifierApplianceIdentity(  # type: ignore[arg-type]
            **values
        ).with_digest()

    def _receipt(
        self,
        *,
        work_binding: VerifierApplianceWorkBinding | None = None,
        appliance: VerifierApplianceIdentity | None = None,
        observation: VerifierApplianceObservation | None = None,
        work: ResearchWorkOrder | None = None,
        completion: ResearchWorkCompletion | None = None,
        attempt: CheckedResearchAttempt | None = None,
        lease_consumer_id: str = "linux-appliance-1",
        lease_generation: int = 3,
    ) -> VerifierApplianceRunReceipt:
        return VerifierApplianceRunReceipt.bind(
            self.work_binding if work_binding is None else work_binding,
            self.appliance if appliance is None else appliance,
            self.observation if observation is None else observation,
            self.work if work is None else work,
            self.completion if completion is None else completion,
            self.attempt if attempt is None else attempt,
            lease_consumer_id=lease_consumer_id,
            lease_generation=lease_generation,
        )

    def test_all_companion_records_are_canonical_and_authority_inert(self) -> None:
        records = (
            (VerifierApplianceIdentity, self.appliance),
            (VerifierApplianceWorkBinding, self.work_binding),
            (VerifierApplianceObservation, self.observation),
            (VerifierApplianceRunReceipt, self.receipt),
        )
        for record_type, record in records:
            with self.subTest(record_type=record_type.__name__):
                self.assertEqual(record_type.from_bytes(record.to_bytes()), record)
                self.assertEqual(record.authority_effect, NO_AUTHORITY)
                self.assertFalse(record.closure_created)
                self.assertFalse(record.authoritative_status_created)
                record.require_valid_digest()

        receipt_fields = {item.name for item in fields(VerifierApplianceRunReceipt)}
        self.assertFalse(
            receipt_fields
            & {
                "signature",
                "attestation",
                "authority",
                "host_model",
                "hypervisor",
                "timestamp",
            }
        )

    def test_existing_profile_two_work_and_completion_bytes_are_unchanged(self) -> None:
        work_payload = self.work.to_bytes()
        completion_payload = self.completion.to_bytes()
        self.assertEqual(self.work.profile, RESEARCH_WORK_ORDER_PROFILE)
        self.assertEqual(self.completion.profile, RESEARCH_WORK_COMPLETION_PROFILE)
        self.assertEqual(RESEARCH_WORK_ORDER_PROFILE.rsplit("/", 1)[1], "2")
        self.assertEqual(RESEARCH_WORK_COMPLETION_PROFILE.rsplit("/", 1)[1], "2")
        self.assertNotIn(b"appliance_identity_digest", work_payload)
        self.assertNotIn(b"appliance_identity_digest", completion_payload)

        # Constructing and validating companion material must not mutate or
        # reinterpret either frozen profile-2 object.
        self.work_binding.require_for(self.work, self.appliance)
        self.receipt.require_for(
            self.work_binding,
            self.appliance,
            self.observation,
            self.work,
            self.completion,
            self.attempt,
            lease_consumer_id="linux-appliance-1",
            lease_generation=3,
        )
        self.assertEqual(self.work.to_bytes(), work_payload)
        self.assertEqual(self.completion.to_bytes(), completion_payload)

    def test_identity_is_exact_linux_x86_64_and_binds_checker_set(self) -> None:
        self.appliance.require_checker(self.checker_identity)
        with self.assertRaisesRegex(
            VerifierApplianceContractError,
            "does not bind",
        ):
            self.appliance.require_checker(digest("unbound-checker"))
        for changes, message in (
            ({"system": "darwin"}, "must be linux"),
            ({"machine": "arm64"}, "must be x86_64"),
            ({"isolation_backend": "darwin-sandbox/1"}, "current production"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                SchemaValidationError, message
            ):
                self._appliance(**changes)
        with self.assertRaisesRegex(SchemaValidationError, "sorted and unique"):
            self._appliance(
                checker_identity_digests=(
                    self.checker_identity,
                    self.checker_identity,
                )
            )

    def test_work_binding_rejects_exact_component_changes(self) -> None:
        self.work_binding.require_for(self.work, self.appliance)
        changed_appliance = self._appliance(
            image_manifest_digest=digest("another-image-manifest")
        )
        with self.assertRaisesRegex(
            VerifierApplianceContractError,
            "differs from its work or appliance",
        ):
            self.work_binding.require_for(self.work, changed_appliance)

        changed_work = replace(self.work, work_digest="", ordinal=1).with_digest()
        with self.assertRaisesRegex(
            VerifierApplianceContractError,
            "differs from its work or appliance",
        ):
            self.work_binding.require_for(changed_work, self.appliance)

        forged_checker = replace(
            self.work_binding,
            work_binding_digest="",
            checker_identity_digest=digest("forged-checker"),
        ).with_digest()
        with self.assertRaisesRegex(
            VerifierApplianceContractError,
            "differs from its work or appliance",
        ):
            forged_checker.require_for(self.work, self.appliance)

        with self.assertRaisesRegex(SchemaValidationError, "current production"):
            replace(
                self.work_binding,
                work_binding_digest="",
                isolation_backend="other-isolation/1",
            ).with_digest()

    def test_observation_must_exactly_match_semantic_appliance_identity(self) -> None:
        self.observation.require_for(self.appliance)
        changed = self._appliance(
            runtime_manifest_digest=digest("another-runtime-manifest")
        )
        with self.assertRaisesRegex(
            VerifierApplianceContractError,
            "observation differs",
        ):
            self.observation.require_for(changed)

        forged = replace(
            self.observation,
            observation_digest="",
            sandbox_manifest_digest=digest("another-sandbox-manifest"),
        ).with_digest()
        with self.assertRaisesRegex(
            VerifierApplianceContractError,
            "observation differs",
        ):
            forged.require_for(self.appliance)

    def test_run_receipt_binds_delivery_completion_checker_and_isolation(self) -> None:
        self.assertEqual(self.receipt.work_digest, self.work.work_digest)
        self.assertEqual(
            self.receipt.completion_digest,
            self.completion.completion_digest,
        )
        self.assertEqual(self.receipt.checker_identity_digest, self.checker_identity)
        self.assertEqual(
            self.receipt.check_result_digest,
            self.attempt.check_result.check_digest,  # type: ignore[union-attr]
        )
        self.assertEqual(
            self.receipt.isolation_backend,
            VERIFIER_APPLIANCE_ISOLATION_BACKEND,
        )
        self.assertEqual(self.receipt.lease_consumer_id, "linux-appliance-1")
        self.assertEqual(self.receipt.lease_generation, 3)

        for field_name, value in (
            ("work_digest", digest("forged-work")),
            ("completion_digest", digest("forged-completion")),
            ("checker_identity_digest", digest("forged-checker")),
            ("check_result_digest", digest("forged-check-result")),
            ("executor_authority_digest", digest("forged-executor")),
        ):
            forged = replace(
                self.receipt,
                run_receipt_digest="",
                **{field_name: value},
            ).with_digest()
            with self.subTest(field=field_name), self.assertRaisesRegex(
                VerifierApplianceContractError,
                "run receipt differs",
            ):
                forged.require_for(
                    self.work_binding,
                    self.appliance,
                    self.observation,
                    self.work,
                    self.completion,
                    self.attempt,
                    lease_consumer_id="linux-appliance-1",
                    lease_generation=3,
                )

        for consumer, generation in (
            ("another-appliance", 3),
            ("linux-appliance-1", 4),
        ):
            with (
                self.subTest(consumer=consumer, generation=generation),
                self.assertRaisesRegex(
                    VerifierApplianceContractError,
                    "run receipt differs",
                ),
            ):
                self.receipt.require_for(
                    self.work_binding,
                    self.appliance,
                    self.observation,
                    self.work,
                    self.completion,
                    self.attempt,
                    lease_consumer_id=consumer,
                    lease_generation=generation,
                )

    def test_receipt_rejects_another_completion_attempt_and_observation(self) -> None:
        changed_telemetry = replace(
            self.attempt.telemetry,
            diagnostic="changed",
        )
        changed_attempt = CheckedResearchAttempt(
            self.attempt.action,
            self.attempt.submission,
            changed_telemetry,
            self.attempt.check_result,
        )
        changed_completion = ResearchWorkCompletion.bind(self.work, changed_attempt)
        with self.assertRaisesRegex(
            VerifierApplianceContractError,
            "run receipt differs",
        ):
            self.receipt.require_for(
                self.work_binding,
                self.appliance,
                self.observation,
                self.work,
                changed_completion,
                changed_attempt,
                lease_consumer_id="linux-appliance-1",
                lease_generation=3,
            )

        changed_observation = VerifierApplianceObservation.bind(
            self.appliance,
            capability_report_digest=digest("another-capability-report"),
        )
        with self.assertRaisesRegex(
            VerifierApplianceContractError,
            "run receipt differs",
        ):
            self.receipt.require_for(
                self.work_binding,
                self.appliance,
                changed_observation,
                self.work,
                self.completion,
                self.attempt,
                lease_consumer_id="linux-appliance-1",
                lease_generation=3,
            )

    def test_lease_and_wire_values_fail_closed(self) -> None:
        for consumer, generation in (
            ("bad consumer", 1),
            ("linux-appliance-1", 0),
            ("linux-appliance-1", True),
            ("linux-appliance-1", 1 << 63),
        ):
            with (
                self.subTest(consumer=consumer, generation=generation),
                self.assertRaises(SchemaValidationError),
            ):
                self._receipt(
                    lease_consumer_id=consumer,
                    lease_generation=generation,  # type: ignore[arg-type]
                )

        with self.assertRaisesRegex(SchemaValidationError, "canonically encoded"):
            VerifierApplianceRunReceipt.from_bytes(self.receipt.to_bytes() + b"\n")
        unknown = self.receipt.to_dict()
        unknown["signature"] = "not-a-signature"
        with self.assertRaisesRegex(SchemaValidationError, "unknown fields: signature"):
            VerifierApplianceRunReceipt.from_dict(unknown)


if __name__ == "__main__":
    unittest.main()
