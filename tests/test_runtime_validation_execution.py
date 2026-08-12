from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.executor import LocalExecutor
from proofgraph.manifest import (
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
)
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    CampaignSpec,
    NativeDecidePolicy,
    ProblemManifest,
    ScopeRef,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorInputBinding,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorStorageClass,
    ValidatorUpstreamBinding,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)
from proofgraph.policy import compare_acceptance_policies
from proofgraph.runtime import (
    RuntimeReferenceError,
    RuntimeWorkspace,
    TelemetryContext,
    ValidationExecutionError,
    ValidationExecutionSnapshot,
    _decode_validator_result,
)
from proofgraph.sandbox import sandbox_capabilities


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def telemetry(validator_digest: str, strategy: str) -> TelemetryContext:
    return TelemetryContext(
        problem_version="validator.problem@1",
        claim_digest=digest("claim"),
        problem_features={"n": 1},
        problem_feature_extractor_digest=digest("problem-features"),
        claim_features={"kind": "root"},
        claim_feature_extractor_digest=digest("claim-features"),
        representation_ids=("bytes",),
        strategy_id=strategy,
        scheduler_policy_digest=digest("scheduler"),
        candidate_action_digests=(digest(f"action-{strategy}"),),
        selected_action_digest=digest(f"action-{strategy}"),
        selection_probability=1.0,
        budget_state_before={"attempts": 2},
        budget_state_after={"attempts": 1},
        tool_and_model_versions={"python": "pinned-by-executable-digest"},
        validator_digest=validator_digest,
        random_seed=0,
        diagnostic_class="none",
        diagnostic_classifier_digest=digest("diagnostic-classifier"),
        coverage_delta={},
        reused_artifacts=(),
        human_interventions=(),
        token_cost=0,
        compute_cost=0.0,
        peak_memory_bytes=4096,
    )


class RuntimeValidationExecutionTests(unittest.TestCase):
    def test_nonfinal_negative_or_inline_result_cannot_be_laundered(self) -> None:
        with self.assertRaises(ValidationExecutionError):
            _decode_validator_result(
                ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
                b'{"accepted":false,"schema_version":1}\n',
                final_stage=False,
            )
        with self.assertRaises(ValidationExecutionError):
            _decode_validator_result(
                ValidatorResultProtocol.CANONICAL_JSON_INLINE,
                b'{"accepted":true,"schema_version":1}\n',
                final_stage=False,
            )

    def setUp(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("host lacks required Landlock/seccomp sandbox support")
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "workspace"
        self.tick = 0

        def timestamp() -> str:
            self.tick += 1
            return f"2026-08-11T01:00:{self.tick:02d}Z"

        self.workspace = RuntimeWorkspace(self.root, timestamp_factory=timestamp)
        self.addCleanup(self.workspace.close)
        self.executor = LocalExecutor()
        _python_path, python_digest = self.executor.resolved_executable_identity(
            "python3"
        )
        self.validator_digest = digest("logical-validator")
        self.toolchain_digest = digest("workflow-toolchain")

        build_script = (
            b"from pathlib import Path\n"
            b"import sys\n"
            b"assert Path(sys.argv[1]).read_bytes() == b'theorem target : True := by trivial\\n'\n"
            b"print('lean-build-ok')\n"
        )
        binder_script = (
            b"from pathlib import Path\n"
            b"import json, sys\n"
            b"artifact = json.loads(Path(sys.argv[1]).read_text())\n"
            b"payload = Path(sys.argv[2]).read_bytes()\n"
            b"build = Path(sys.argv[3]).read_bytes()\n"
            b"assert artifact['payload_digest'].startswith('sha256:') and payload and build == b'lean-build-ok\\n'\n"
            b"print('{\"accepted\":true,\"schema_version\":1}')\n"
        )
        spec_bytes = b"theorem target : True := by trivial\n"
        self.build_script_digest = self.workspace.storage.put(build_script)
        self.binder_script_digest = self.workspace.storage.put(binder_script)
        self.spec_digest = self.workspace.storage.put(spec_bytes)

        self.build_spec = ValidatorCommandSpec(
            stage="lean_build",
            stage_implementation_digest=digest("lean-build-implementation"),
            stage_toolchain_digest=self.toolchain_digest,
            executable_alias="python3",
            executable_digest=python_digest,
            argv_template=("python3", "{build_script}", "{spec}"),
            input_layout={
                "build_script": "bin/build.py",
                "spec": "inputs/Spec.lean",
            },
            fixed_input_digests={"build_script": self.build_script_digest},
            dynamic_input_roles=("spec",),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 5,
                "memory_bytes": 256 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.binder_spec = ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=digest("artifact-binder-implementation"),
            stage_toolchain_digest=self.toolchain_digest,
            executable_alias="python3",
            executable_digest=python_digest,
            argv_template=(
                "python3",
                "{binder_script}",
                "{artifact_envelope}",
                "{artifact_payload}",
                "{build_result}",
            ),
            input_layout={
                "artifact_envelope": "inputs/artifact.json",
                "artifact_payload": "inputs/artifact.bin",
                "binder_script": "bin/bind.py",
                "build_result": "inputs/build.stdout",
            },
            fixed_input_digests={"binder_script": self.binder_script_digest},
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={
                "build_result": ValidatorUpstreamBinding(
                    stage="lean_build", channel=ValidatorUpstreamChannel.RESULT
                )
            },
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 5,
                "memory_bytes": 256 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.workspace.persist_typed_record(self.build_spec)
        self.workspace.persist_typed_record(self.binder_spec)
        self.workflow = ValidatorWorkflowSpec(
            validator_digest=self.validator_digest,
            toolchain_digest=self.toolchain_digest,
            command_spec_digests=(self.build_spec.digest, self.binder_spec.digest),
        ).with_digest()
        self.workspace.persist_typed_record(self.workflow)
        self.entry = ValidatorEntry(
            capability="tests.validation.execute",
            validator_digest=self.validator_digest,
            implementation_digest=self.workflow.digest,
            toolchain_digest=self.toolchain_digest,
            supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        )
        self.registry = ValidatorRegistry(
            validator_entries=(self.entry,), reproducer_entries=()
        ).with_digest()
        self.policy = AcceptancePolicy(
            version="validator-execution-test/1",
            validator_registry_digest=self.registry.digest,
            required_validation_capabilities=(self.entry.capability,),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.0.0",
            mathlib_revision="none",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        self.scope = ScopeRef(
            domain_pack_and_version="tests@1",
            normalized_scope_digest=digest("scope"),
            scope_payload={"n": 1},
        )
        payload = b"candidate evidence\n"
        payload_digest = self.workspace.storage.put(payload)
        self.artifact = Artifact(
            payload_digest=payload_digest,
            kind="tests/Evidence@1",
            problem_version="validator.problem@1",
            domain_pack_and_version="tests@1",
            logical_scope=self.scope,
            producer_attempt="fixture-source",
            parent_artifact_digests=(),
            declared_trust_requirements={},
            provenance={"source": "unit-test"},
            media_type="application/octet-stream",
        ).with_digest()

        semantic_fingerprint = digest("semantic")
        manifest = ProblemManifest(
            id="validator.execution.problem",
            version="validator.problem@1",
            source={"citation": "unit test"},
            parameters={"n": 1},
            formal_target={
                "module": "Spec",
                "theorem": "target",
                "specification_hash": semantic_fingerprint,
            },
            acceptance_policy_digest=self.policy.digest,
            models={"lean": "Spec.lean"},
            symmetries=(),
        )
        approval = SemanticLockApproval(
            type=SEMANTIC_APPROVAL_TYPE,
            decision=SEMANTIC_APPROVAL_DECISION,
            problem_id=manifest.id,
            problem_version=manifest.version,
            semantic_fingerprint=semantic_fingerprint,
            acceptance_policy_digest=self.policy.digest,
            validator_registry_digest=self.registry.digest,
            approved_by="unit-test",
            approved_at="2026-08-11T00:00:00Z",
        ).with_digest()
        campaign = CampaignSpec(
            campaign_id="validator-campaign",
            version="1",
            problem_version=manifest.version,
            root_claim={"claim_digest": digest("claim")},
            knowledge_snapshot={"semantic_fingerprint": semantic_fingerprint},
            budget={"attempts": 4},
            stop_policy={"on_root_closure": True},
            acceptance_policy_digest=self.policy.digest,
            tool_and_model_policy={},
            network_policy={"mode": "forbidden"},
            human_approval_policy={"approval_digest": approval.digest},
            publication_policy={"release": False},
        ).with_digest()
        comparison = compare_acceptance_policies(self.policy, self.policy)
        self.workspace.persist_typed_record(self.registry)
        self.workspace.persist_typed_record(self.policy)
        manifest_digest = self.workspace.persist_typed_record(manifest)
        self.manifest_digest = manifest_digest
        self.workspace.persist_typed_record(approval)
        self.workspace.persist_typed_record(campaign)
        self.workspace.persist_typed_record(comparison)
        self.workspace.persist_typed_record(self.artifact)
        self.activation = self.workspace.activate_campaign(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=manifest_digest,
            semantic_approval_digest=approval.digest,
            policy_comparison_digest=comparison.digest,
        )

    def ordinary_binding(self, role: str, path: str, blob: str) -> ValidatorInputBinding:
        return ValidatorInputBinding(
            role=role,
            relative_path=path,
            blob_digest=blob,
            storage_class=ValidatorStorageClass.ORDINARY,
        )

    def run_chain(self):
        artifact_envelope = self.workspace.ledger.get_record(
            self.artifact.artifact_digest
        ).envelope_digest
        build = self.workspace.run_validator_stage(
            attempt_id="validator-build",
            campaign_activation_digest=self.activation.digest,
            artifact_digest=self.artifact.artifact_digest,
            capability=self.entry.capability,
            command_spec_digest=self.build_spec.digest,
            input_bindings=(
                self.ordinary_binding(
                    "build_script", "bin/build.py", self.build_script_digest
                ),
                self.ordinary_binding("spec", "inputs/Spec.lean", self.spec_digest),
            ),
            executor=self.executor,
            telemetry=telemetry(self.validator_digest, "validator-build"),
        )
        binder = self.workspace.run_validator_stage(
            attempt_id="validator-bind",
            campaign_activation_digest=self.activation.digest,
            artifact_digest=self.artifact.artifact_digest,
            capability=self.entry.capability,
            command_spec_digest=self.binder_spec.digest,
            input_bindings=(
                self.ordinary_binding(
                    "artifact_envelope", "inputs/artifact.json", artifact_envelope
                ),
                self.ordinary_binding(
                    "artifact_payload",
                    "inputs/artifact.bin",
                    self.artifact.payload_digest,
                ),
                self.ordinary_binding(
                    "binder_script", "bin/bind.py", self.binder_script_digest
                ),
                ValidatorInputBinding(
                    role="build_result",
                    relative_path="inputs/build.stdout",
                    blob_digest=build.attempt_run.quarantined_stdout_digest,
                    storage_class=ValidatorStorageClass.QUARANTINE,
                ),
            ),
            upstream_stage_runs=(build,),
            executor=self.executor,
            telemetry=telemetry(self.validator_digest, "validator-bind"),
        )
        return build, binder

    def test_authoritative_two_stage_issue_snapshot_and_reopen(self) -> None:
        build, binder = self.run_chain()
        validation, receipts = self.workspace.execute_validation(
            stage_runs=(build, binder), logical_scope=self.scope
        )
        self.assertIs(validation.result, True)
        self.assertEqual(tuple(item.stage for item in receipts), ("lean_build", "artifact_binding"))
        self.assertEqual(
            binder.attempt_run.attempt.parent_attempt_ids,
            (build.attempt_run.attempt.attempt_id,),
        )
        snapshot = self.workspace.validation_execution_snapshot()
        self.assertEqual(
            snapshot.require_chain(
                validation,
                self.artifact,
                self.entry.capability,
                self.policy,
                self.registry,
                self.entry,
                self.manifest_digest,
            ),
            receipts,
        )
        self.workspace.validate_integrity()
        self.workspace.close()
        reopened = RuntimeWorkspace(self.root)
        self.addCleanup(reopened.close)
        reopened_snapshot = reopened.validation_execution_snapshot()
        self.assertEqual(
            reopened_snapshot.require_chain(
                validation,
                self.artifact,
                self.entry.capability,
                self.policy,
                self.registry,
                self.entry,
                self.manifest_digest,
            ),
            receipts,
        )

    def test_fake_snapshot_and_fake_executor_cannot_claim_authority(self) -> None:
        with self.assertRaises(TypeError):
            ValidationExecutionSnapshot(
                _factory_token=object(),
                workflows={},
                command_specs={},
                executions_by_validation={},
                evidence={},
            )

        class ExecutorLookalike:
            interface_version = LocalExecutor.interface_version

        with self.assertRaises(ValidationExecutionError):
            self.workspace.run_validator_stage(
                attempt_id="fake-validator",
                campaign_activation_digest=self.activation.digest,
                artifact_digest=self.artifact.artifact_digest,
                capability=self.entry.capability,
                command_spec_digest=self.build_spec.digest,
                input_bindings=(
                    self.ordinary_binding(
                        "build_script", "bin/build.py", self.build_script_digest
                    ),
                    self.ordinary_binding(
                        "spec", "inputs/Spec.lean", self.spec_digest
                    ),
                ),
                executor=ExecutorLookalike(),  # type: ignore[arg-type]
                telemetry=telemetry(self.validator_digest, "fake"),
            )

    def test_upstream_channel_and_attempt_dag_substitution_fail_closed(self) -> None:
        build, _binder = self.run_chain()
        artifact_envelope = self.workspace.ledger.get_record(
            self.artifact.artifact_digest
        ).envelope_digest
        wrong = self.workspace.storage.quarantine_bytes(
            b"forged\n", reason="negative test"
        )
        with self.assertRaises(ValidationExecutionError):
            self.workspace.run_validator_stage(
                attempt_id="wrong-upstream",
                campaign_activation_digest=self.activation.digest,
                artifact_digest=self.artifact.artifact_digest,
                capability=self.entry.capability,
                command_spec_digest=self.binder_spec.digest,
                input_bindings=(
                    self.ordinary_binding(
                        "artifact_envelope", "inputs/artifact.json", artifact_envelope
                    ),
                    self.ordinary_binding(
                        "artifact_payload",
                        "inputs/artifact.bin",
                        self.artifact.payload_digest,
                    ),
                    self.ordinary_binding(
                        "binder_script", "bin/bind.py", self.binder_script_digest
                    ),
                    ValidatorInputBinding(
                        role="build_result",
                        relative_path="inputs/build.stdout",
                        blob_digest=wrong,
                        storage_class=ValidatorStorageClass.QUARANTINE,
                    ),
                ),
                upstream_stage_runs=(build,),
                executor=self.executor,
                telemetry=telemetry(self.validator_digest, "wrong-upstream"),
            )

    def test_snapshot_revalidates_exact_quarantine_bytes(self) -> None:
        build, binder = self.run_chain()
        _validation, receipts = self.workspace.execute_validation(
            stage_runs=(build, binder), logical_scope=self.scope
        )
        stdout_digest = receipts[-1].stdout_digest.removeprefix("sha256:")
        stdout_path = (
            self.workspace.storage.layout.quarantine
            / stdout_digest[:2]
            / stdout_digest[2:]
        )
        stdout_path.unlink()
        with self.assertRaises(ValidationExecutionError):
            self.workspace.validation_execution_snapshot()

    def test_validation_and_receipt_chronology_cannot_be_backdated(self) -> None:
        build, binder = self.run_chain()
        with self.assertRaisesRegex(RuntimeReferenceError, "ValidationRecord.timestamp"):
            self.workspace.execute_validation(
                stage_runs=(build, binder),
                logical_scope=self.scope,
                timestamp=self.activation.activated_at,
            )

        validation, receipts = self.workspace.execute_validation(
            stage_runs=(build, binder), logical_scope=self.scope
        )
        backdated = replace(
            receipts[-1],
            digest="",
            timestamp=self.activation.activated_at,
        ).with_digest()
        with self.assertRaisesRegex(
            (RuntimeReferenceError, ValidationExecutionError),
            "ValidatorExecutionRecord.timestamp|receipt predates",
        ):
            self.workspace.persist_typed_record(backdated)
        with self.assertRaises(KeyError):
            self.workspace.ledger.get_record(backdated.digest)
        self.assertGreaterEqual(receipts[-1].timestamp, validation.timestamp)


if __name__ == "__main__":
    unittest.main()
