from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, record_digest, sha256_digest
from proofgraph.executor import LocalExecutor
from proofgraph.manifest import (
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
    load_problem_package,
)
from proofgraph.models import (
    Artifact,
    CampaignSpec,
    ProblemManifest,
    TrustClassification,
    ValidatorRegistry,
)
from proofgraph.policy import (
    compare_acceptance_policies,
    require_lean_artifact_verifier_output,
)
from proofgraph.runtime import RuntimeWorkspace, TelemetryContext
from proofgraph.sandbox import sandbox_capabilities
from proofgraph_ramsey.coverage import r33_root_scope, r33_scope_ref
from tools.campaign_runtime_support import (
    execute_artifact_validation,
    parse_reproduction_lock,
    parse_validator_workflow_lock,
    resolve_locked_component_payloads,
    resolve_pinned_lean,
)
from tools.lock_ramsey_r33_package import (
    ASSEMBLY_KIND,
    ASSIGNMENT_KIND,
    CNF_CAPABILITY,
    COVERAGE_INDEPENDENT_CAPABILITY,
    COVERAGE_PRIMARY_CAPABILITY,
    DIRECT_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
    LOCK_INTERFACE_VERSION,
    PACKAGE_RELATIVE,
    REFUTATION_KIND,
    SEMANTIC_CAPABILITY,
    STATEMENT_KIND,
    build_outputs,
    check_outputs,
)
from tools.validate_ramsey_r33_artifact import THEOREM_BY_ROLE, lean_result


ROOT = Path(__file__).resolve().parents[1]
CAPABILITIES = (
    SEMANTIC_CAPABILITY,
    DIRECT_CAPABILITY,
    CNF_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    COVERAGE_PRIMARY_CAPABILITY,
    COVERAGE_INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
)
LEAN_DESCRIPTOR = {
    "argv": [
        "python3",
        "validator.py",
        "lean",
        "artifact.json",
        "payload.bin",
        "claims/root.md",
        "claims/k5_lower.md",
        "claims/k6_upper.md",
        "claims/assembly.md",
        "Verification.lean",
        "build-output.bin",
        "context.json",
    ],
    "memory_bytes": 268_435_456,
    "network_policy": "disabled",
    "process_limit": 1,
    "schema_version": 1,
    "timeout_seconds": 10,
}


class R33PackageLockTests(unittest.TestCase):
    def fresh_repository(self) -> tuple[Path, Path]:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-r33-lock-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "repo"
        root.mkdir()
        for directory in ("src", "tools", "problems"):
            shutil.copytree(
                ROOT / directory,
                root / directory,
                symlinks=True,
                ignore=shutil.ignore_patterns(
                    "__pycache__", "*.pyc", "*.olean", ".lake"
                ),
            )
        for relative, payload in build_outputs(root).items():
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)
        return root, root / PACKAGE_RELATIVE

    def test_generated_preapproval_package_and_lock_v2_rederive(self) -> None:
        root, package = self.fresh_repository()
        loaded = load_problem_package(package)
        self.assertFalse(loaded.eligible_for_search)
        self.assertIsNone(loaded.approval)
        validators = parse_validator_workflow_lock(
            package,
            loaded,
            repository_root=root,
            required_capabilities=CAPABILITIES,
            expected_interface_version=LOCK_INTERFACE_VERSION,
        )
        reproducers = parse_reproduction_lock(
            package,
            loaded,
            repository_root=root,
            expected_interface_version=LOCK_INTERFACE_VERSION,
        )
        self.assertEqual(len(validators.workflows_by_capability), 7)
        self.assertEqual(len(validators.command_specs), 9)
        self.assertEqual(len(reproducers.commands), 2)
        requirements = {
            item.artifact_kind: item.required_capabilities
            for item in loaded.acceptance_policy.artifact_validation_requirements
        }
        self.assertEqual(
            requirements,
            {
                STATEMENT_KIND: (SEMANTIC_CAPABILITY, LEAN_CAPABILITY),
                ASSIGNMENT_KIND: (
                    DIRECT_CAPABILITY,
                    CNF_CAPABILITY,
                    INDEPENDENT_CAPABILITY,
                ),
                REFUTATION_KIND: (
                    DIRECT_CAPABILITY,
                    CNF_CAPABILITY,
                    INDEPENDENT_CAPABILITY,
                ),
                ASSEMBLY_KIND: (SEMANTIC_CAPABILITY, LEAN_CAPABILITY),
                "core/CoverageCertificate@1": (
                    COVERAGE_PRIMARY_CAPABILITY,
                    COVERAGE_INDEPENDENT_CAPABILITY,
                ),
            },
        )
        self.assertIs(
            loaded.acceptance_policy.minimum_trust_classification,
            TrustClassification.EXTERNAL_CHECKED,
        )

    def test_locks_are_deterministic_and_component_drift_fails(self) -> None:
        root, package = self.fresh_repository()
        self.assertEqual(build_outputs(root), build_outputs(root))
        loaded = load_problem_package(package)
        runner = root / "tools/run_ramsey_r33_campaign.py"
        runner_bytes = runner.read_bytes()
        runner.write_bytes(runner_bytes + b"\n# drift\n")
        with self.assertRaisesRegex(Exception, "component bytes drifted"):
            parse_validator_workflow_lock(
                package,
                loaded,
                repository_root=root,
                required_capabilities=CAPABILITIES,
                expected_interface_version=LOCK_INTERFACE_VERSION,
            )
        runner.write_bytes(runner_bytes)
        result_identity = root / "src/proofgraph/result_identity.py"
        result_identity.write_bytes(result_identity.read_bytes() + b"\n# drift\n")
        with self.assertRaisesRegex(Exception, "component bytes drifted"):
            parse_validator_workflow_lock(
                package,
                loaded,
                repository_root=root,
                required_capabilities=CAPABILITIES,
                expected_interface_version=LOCK_INTERFACE_VERSION,
            )

    def test_check_reports_missing_and_stale_generated_files(self) -> None:
        root, package = self.fresh_repository()
        self.assertEqual(check_outputs(root), ())
        target = package / "problem.yaml"
        target.unlink()
        failures = check_outputs(root)
        self.assertEqual(len(failures), 1)
        self.assertIn("missing or unreadable", failures[0])
        target.write_bytes(build_outputs(root)[PACKAGE_RELATIVE / "problem.yaml"])
        target.write_bytes(target.read_bytes() + b" ")
        failures = check_outputs(root)
        self.assertEqual(len(failures), 1)
        self.assertIn("frozen bytes differ", failures[0])

    def test_component_symlink_is_rejected(self) -> None:
        root, package = self.fresh_repository()
        loaded = load_problem_package(package)
        relative = Path("tools/validate_ramsey_r33_artifact.py")
        alternate = root / "validator-copy.py"
        alternate.write_bytes((root / relative).read_bytes())
        (root / relative).unlink()
        (root / relative).symlink_to(alternate)
        with self.assertRaisesRegex(Exception, "symlink"):
            parse_validator_workflow_lock(
                package,
                loaded,
                repository_root=root,
                required_capabilities=CAPABILITIES,
                expected_interface_version=LOCK_INTERFACE_VERSION,
            )

    def test_approval_named_file_blocks_relocking(self) -> None:
        from tools.lock_ramsey_r33_package import LockError, write_outputs

        root, package = self.fresh_repository()
        marker = package / "semantic_approval.json"
        marker.write_bytes(b"{}")
        with self.assertRaisesRegex(LockError, "approval binds"):
            write_outputs(root)


class R33LeanBinderTests(unittest.TestCase):
    @staticmethod
    def _audit_output() -> bytes:
        package = ROOT / PACKAGE_RELATIVE
        with tempfile.TemporaryDirectory(prefix="r33-audit-") as directory:
            staged = Path(directory)
            subprocess.run(
                [
                    "lean",
                    "-j",
                    "1",
                    "-o",
                    str(staged / "Verification.olean"),
                    str(package / "reproduction/Verification.lean"),
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            (staged / "Audit.lean").write_bytes(
                (package / "reproduction/Audit.lean").read_bytes()
            )
            environment = dict(os.environ)
            environment["LEAN_PATH"] = str(staged)
            return subprocess.run(
                ["lean", "-j", "1", str(staged / "Audit.lean")],
                check=True,
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ).stdout

    def _fixture(self):
        package = ROOT / PACKAGE_RELATIVE
        loaded = load_problem_package(package)
        entry = next(
            item
            for item in loaded.validator_registry.validator_entries
            if item.capability == LEAN_CAPABILITY
        )
        payload = (package / "statement.md").read_bytes()
        spec = (package / "reproduction/Verification.lean").read_bytes()
        audit = self._audit_output()
        theorem_name, theorem_type = THEOREM_BY_ROLE["root_statement"]
        command_digest = sha256_digest(canonical_json_bytes(LEAN_DESCRIPTOR))
        provenance = {
            "build_output_digest": sha256_digest(audit),
            "command_digest": command_digest,
            "locked_spec_digest": sha256_digest(spec),
            "schema_version": 1,
            "theorem_name": theorem_name,
            "theorem_type": theorem_type,
        }
        artifact = Artifact(
            payload_digest=sha256_digest(payload),
            kind=STATEMENT_KIND,
            problem_version=loaded.manifest.version,
            domain_pack_and_version="proofgraph.ramsey@1",
            logical_scope=r33_scope_ref(r33_root_scope()),
            producer_attempt="binder-test",
            parent_artifact_digests=(),
            declared_trust_requirements={
                "policy_digest": loaded.acceptance_policy.digest
            },
            provenance={
                "lean_validation": provenance,
                "semantic_fingerprint": loaded.semantic_fingerprint,
            },
            media_type="text/markdown",
        ).with_digest()
        context = canonical_json_bytes(
            {
                "build_output_digest": provenance["build_output_digest"],
                "command_digest": command_digest,
                "locked_spec_digest": provenance["locked_spec_digest"],
                "policy_digest": loaded.acceptance_policy.digest,
                "schema_version": 1,
                "semantic_fingerprint": loaded.semantic_fingerprint,
                "toolchain_digest": entry.toolchain_digest,
                "validator_digest": entry.validator_digest,
                "validator_implementation_digest": entry.implementation_digest,
            }
        )
        args = (
            canonical_json_bytes(artifact.to_dict()),
            payload,
            payload,
            (package / "claims/k5_lower.md").read_bytes(),
            (package / "claims/k6_upper.md").read_bytes(),
            (package / "claims/assembly.md").read_bytes(),
            spec,
            audit,
            context,
            (package / "problem.source.json").read_bytes(),
            (package / "executable_model.py").read_bytes(),
            (package / "counterexample.schema.json").read_bytes(),
            (package / "sanity/examples.json").read_bytes(),
        )
        return loaded, entry, artifact, args

    def test_exact_17_key_result_passes_core_policy(self) -> None:
        loaded, entry, artifact, args = self._fixture()
        result = lean_result(*args)
        self.assertEqual(len(result), 17)
        decoded = require_lean_artifact_verifier_output(
            canonical_json_bytes(result).decode("utf-8"),
            artifact=artifact,
            entry=entry,
            policy=loaded.acceptance_policy,
        )
        self.assertTrue(decoded["accepted"])
        self.assertEqual(decoded["exit_status"], "succeeded")
        self.assertEqual(decoded["exit_code"], 0)

    def test_semantic_fingerprint_substitution_is_rejected(self) -> None:
        _loaded, _entry, _artifact, args = self._fixture()
        context = json.loads(args[8])
        context["semantic_fingerprint"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(Exception, "semantic fingerprint"):
            lean_result(*args[:8], canonical_json_bytes(context), *args[9:])


class R33LeanRuntimeWorkflowTests(unittest.TestCase):
    def test_real_runtime_workspace_issues_three_stage_lean_validation(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("host lacks required sandbox controls")
        temporary_repository = tempfile.TemporaryDirectory(
            prefix="r33-runtime-lock-repo-"
        )
        self.addCleanup(temporary_repository.cleanup)
        repository = Path(temporary_repository.name) / "repo"
        repository.mkdir()
        for directory in ("src", "tools", "problems"):
            shutil.copytree(
                ROOT / directory,
                repository / directory,
                symlinks=True,
                ignore=shutil.ignore_patterns(
                    "__pycache__", "*.pyc", "*.olean", ".lake"
                ),
            )
        for relative, generated in build_outputs(repository).items():
            destination = repository / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(generated)
        package = repository / PACKAGE_RELATIVE
        loaded = load_problem_package(package)
        validators = parse_validator_workflow_lock(
            package,
            loaded,
            repository_root=repository,
            required_capabilities=CAPABILITIES,
            expected_interface_version=LOCK_INTERFACE_VERSION,
        )
        fixed = resolve_locked_component_payloads(validators.components, repository)
        entry = next(
            item
            for item in loaded.validator_registry.validator_entries
            if item.capability == LEAN_CAPABILITY
        )
        workflow = validators.workflows_by_capability[LEAN_CAPABILITY]
        audit = R33LeanBinderTests._audit_output()
        payload = (package / "statement.md").read_bytes()
        spec = (package / "reproduction/Verification.lean").read_bytes()
        theorem_name, theorem_type = THEOREM_BY_ROLE["root_statement"]
        command_digest = sha256_digest(canonical_json_bytes(LEAN_DESCRIPTOR))
        provenance = {
            "build_output_digest": sha256_digest(audit),
            "command_digest": command_digest,
            "locked_spec_digest": sha256_digest(spec),
            "schema_version": 1,
            "theorem_name": theorem_name,
            "theorem_type": theorem_type,
        }
        artifact = Artifact(
            payload_digest=sha256_digest(payload),
            kind=STATEMENT_KIND,
            problem_version=loaded.manifest.version,
            domain_pack_and_version="proofgraph.ramsey@1",
            logical_scope=r33_scope_ref(r33_root_scope()),
            producer_attempt="runtime-test",
            parent_artifact_digests=(),
            declared_trust_requirements={
                "policy_digest": loaded.acceptance_policy.digest
            },
            provenance={
                "lean_validation": provenance,
                "semantic_fingerprint": loaded.semantic_fingerprint,
            },
            media_type="text/markdown",
        ).with_digest()
        approval = SemanticLockApproval(
            type=SEMANTIC_APPROVAL_TYPE,
            decision=SEMANTIC_APPROVAL_DECISION,
            problem_id=loaded.manifest.id,
            problem_version=loaded.manifest.version,
            semantic_fingerprint=loaded.semantic_fingerprint,
            acceptance_policy_digest=loaded.acceptance_policy.digest,
            validator_registry_digest=loaded.validator_registry.digest,
            approved_by="unit-test",
            approved_at="2026-08-12T00:00:00Z",
        ).with_digest()
        campaign = CampaignSpec(
            campaign_id="r33-runtime-lock-test",
            version="1",
            problem_version=loaded.manifest.version,
            root_claim={"claim_digest": sha256_digest(b"r33-root-claim")},
            knowledge_snapshot={
                "semantic_fingerprint": loaded.semantic_fingerprint
            },
            budget={"attempts": 3},
            stop_policy={"on_root_closure": True},
            acceptance_policy_digest=loaded.acceptance_policy.digest,
            tool_and_model_policy={},
            network_policy={"mode": "forbidden"},
            human_approval_policy={"approval_digest": approval.digest},
            publication_policy={"release": False},
        ).with_digest()
        comparison = compare_acceptance_policies(
            loaded.acceptance_policy, loaded.acceptance_policy
        )
        with tempfile.TemporaryDirectory(prefix="r33-runtime-") as directory:
            runtime_root = Path(directory) / "workspace"
            with RuntimeWorkspace(
                runtime_root, timestamp_factory=lambda: "2026-08-12T12:00:00Z"
            ) as workspace:
                self.assertEqual(
                    workspace.storage.put_bytes(payload), artifact.payload_digest
                )
                for record in (
                    loaded.validator_registry,
                    loaded.acceptance_policy,
                    loaded.manifest,
                    approval,
                    campaign,
                    comparison,
                    artifact,
                ):
                    workspace.persist_typed_record(record)
                for spec_record in validators.command_specs.values():
                    workspace.persist_typed_record(spec_record)
                for workflow_record in validators.workflows_by_capability.values():
                    workspace.persist_typed_record(workflow_record)
                activation = workspace.activate_campaign(
                    campaign_spec_digest=campaign.digest,
                    problem_manifest_digest=workspace.persist_typed_record(
                        loaded.manifest
                    ),
                    semantic_approval_digest=approval.digest,
                    policy_comparison_digest=comparison.digest,
                )
                context = canonical_json_bytes(
                    {
                        "build_output_digest": provenance["build_output_digest"],
                        "command_digest": provenance["command_digest"],
                        "locked_spec_digest": provenance["locked_spec_digest"],
                        "policy_digest": loaded.acceptance_policy.digest,
                        "schema_version": 1,
                        "semantic_fingerprint": loaded.semantic_fingerprint,
                        "toolchain_digest": entry.toolchain_digest,
                        "validator_digest": entry.validator_digest,
                        "validator_implementation_digest": entry.implementation_digest,
                    }
                )

                def telemetry(spec, index):
                    return TelemetryContext(
                        problem_version=loaded.manifest.version,
                        claim_digest=sha256_digest(b"r33-root-claim"),
                        problem_features={"family": "ramsey"},
                        problem_feature_extractor_digest=sha256_digest(b"features"),
                        claim_features={"role": "root"},
                        claim_feature_extractor_digest=sha256_digest(b"claim-features"),
                        representation_ids=(artifact.kind,),
                        strategy_id=f"lean-stage-{index}",
                        scheduler_policy_digest=sha256_digest(b"scheduler"),
                        candidate_action_digests=(spec.digest,),
                        selected_action_digest=spec.digest,
                        selection_probability=1.0,
                        budget_state_before={"stages": 3 - index},
                        budget_state_after={"stages": 2 - index},
                        tool_and_model_versions={"lean": "4.32.2"},
                        validator_digest=entry.validator_digest,
                        random_seed=index,
                        diagnostic_class="none",
                        diagnostic_classifier_digest=sha256_digest(b"diagnostic"),
                        coverage_delta={},
                        reused_artifacts=(),
                        human_interventions=(),
                        token_cost=0,
                        compute_cost=0.0,
                        peak_memory_bytes=4096,
                    )

                evidence = execute_artifact_validation(
                    workspace=workspace,
                    activation=activation,
                    artifact=artifact,
                    artifact_payload=payload,
                    capability=LEAN_CAPABILITY,
                    workflow=workflow,
                    command_specs=validators.command_specs,
                    fixed_payloads=fixed,
                    dynamic_payloads={"validator_context": context},
                    executor=LocalExecutor(
                        executable_overrides={
                            "lean": resolve_pinned_lean(
                                package / "lean-toolchain"
                            )
                        }
                    ),
                    telemetry_factory=telemetry,
                    attempt_id_prefix="r33-real-lean",
                    scheduled_at="2026-08-12T12:00:00Z",
                )
                self.assertEqual(
                    tuple(item.stage for item in evidence.receipts),
                    ("lean_build", "lean_audit", "artifact_binding"),
                )
                require_lean_artifact_verifier_output(
                    evidence.validation.result,
                    artifact=artifact,
                    entry=entry,
                    policy=loaded.acceptance_policy,
                )
                workspace.validate_integrity()


if __name__ == "__main__":
    unittest.main()
