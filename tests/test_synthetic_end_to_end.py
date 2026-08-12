from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from proofgraph.bundle import (  # noqa: E402
    BundleExecutionError,
    BundleFile,
    OfflineBundleRunner,
    build_bundle,
    current_platform_constraints,
    verify_bundle,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.errors import ClosureError, IntegrityError, PolicyError  # noqa: E402
from proofgraph.executor import LocalExecutor  # noqa: E402
from proofgraph.manifest import (  # noqa: E402
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
    SpecificationMismatchError,
    load_problem_package,
)
from proofgraph.models import (  # noqa: E402
    CampaignTraceIndex,
    CampaignActivationRecord,
    ClaimStatus,
    PolicyComparison,
    ReproductionLevel,
    ScopeRef,
)
from proofgraph.runtime import RuntimeWorkspace  # noqa: E402
from proofgraph.runtime import RuntimeReferenceError  # noqa: E402
from proofgraph.policy import require_validation_eligible  # noqa: E402
from tools.run_synthetic_campaign import (  # noqa: E402
    CANDIDATE_CAPABILITY,
    FIXED_TIMESTAMP,
    LEAN_CAPABILITY,
    SEMANTIC_CAPABILITY,
    SyntheticCampaignError,
    _execution_timestamp,
    require_bundle_binding,
    require_bundle_subject,
    run_synthetic_campaign,
)


def _test_only_approval(
    package_root: Path,
    *,
    approved_at: str = "2026-08-11T23:49:48Z",
) -> SemanticLockApproval:
    """Create an unauthenticated fixture record; never use this in the CLI."""

    pending = load_problem_package(package_root)
    assert not pending.eligible_for_search
    return SemanticLockApproval(
        type=SEMANTIC_APPROVAL_TYPE,
        decision=SEMANTIC_APPROVAL_DECISION,
        problem_id=pending.manifest.id,
        problem_version=pending.manifest.version,
        semantic_fingerprint=pending.semantic_fingerprint,
        acceptance_policy_digest=pending.acceptance_policy.digest,
        validator_registry_digest=pending.validator_registry.digest,
        approved_by="TEST-ONLY unauthenticated in-memory fixture",
        approved_at=approved_at,
    ).with_digest()


def _replace_validation(result, original, mutated):
    validations = tuple(
        mutated if item.digest == original.digest else item
        for item in result.validations
    )
    closure = replace(
        result.closure,
        digest="",
        validation_record_digests=tuple(
            mutated.digest if digest == original.digest else digest
            for digest in result.closure.validation_record_digests
        ),
    ).with_digest()
    repository = replace(
        result.repository,
        validations=validations,
        closures=(closure,),
    )
    return repository, closure


class ApprovalGateTests(unittest.TestCase):
    def test_execution_timestamp_is_deterministic_and_never_predates_approval(
        self,
    ) -> None:
        package_root = ROOT / "problems" / "synthetic_true"
        early = _test_only_approval(
            package_root, approved_at="2026-08-11T00:00:00Z"
        )
        late = _test_only_approval(package_root)
        self.assertEqual(_execution_timestamp(early), FIXED_TIMESTAMP)
        self.assertEqual(_execution_timestamp(late), late.approved_at)

    def test_cli_requires_explicit_approval(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-no-approval-") as directory:
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "run_synthetic_campaign.py"),
                    "--package",
                    "synthetic_true",
                    "--workspace",
                    directory,
                ],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, b"")
        self.assertIn(b"--approval", completed.stderr)

    def test_same_version_lookalike_lean_is_rejected_by_path_identity(self) -> None:
        package_root = ROOT / "problems" / "synthetic_true"
        approval = _test_only_approval(package_root)
        with tempfile.TemporaryDirectory(prefix="proofgraph-fake-lean-") as directory:
            fake = Path(directory) / "lean"
            fake.write_text(
                "#!/bin/sh\nprintf 'Lean (version 4.32.2)'\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            with self.assertRaisesRegex(SyntheticCampaignError, "pinned elan"):
                run_synthetic_campaign(
                    package_root,
                    Path(directory) / "workspace",
                    approval=approval,
                    lean_executable=fake,
                )


class SemanticExecutableRegressionTests(unittest.TestCase):
    def test_reproduction_source_is_exact_semantic_lock_spec(self) -> None:
        for directory, module in (
            ("synthetic_true", "ProofGraphSynthetic/True/Spec.lean"),
            ("synthetic_false", "ProofGraphSynthetic/False/Spec.lean"),
        ):
            with self.subTest(package=directory):
                package = ROOT / "problems" / directory
                self.assertEqual(
                    (package / "reproduction" / "Verification.lean").read_bytes(),
                    (package / "lean" / module).read_bytes(),
                )

    def test_equal_semantic_target_mutation_breaks_frozen_package(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-target-mutation-") as directory:
            package = Path(directory) / "synthetic_true"
            import shutil

            shutil.copytree(ROOT / "problems" / "synthetic_true", package)
            spec = package / "lean" / "ProofGraphSynthetic" / "True" / "Spec.lean"
            verification = package / "reproduction" / "Verification.lean"
            mutated = spec.read_bytes().replace("n ≤ 8".encode(), "n ≤ 7".encode())
            self.assertNotEqual(mutated, spec.read_bytes())
            spec.write_bytes(mutated)
            verification.write_bytes(mutated)
            self.assertEqual(spec.read_bytes(), verification.read_bytes())
            with self.assertRaises(SpecificationMismatchError):
                load_problem_package(package)

    def test_sanity_polarity_mutation_is_rejected_by_actual_model(self) -> None:
        for directory in ("synthetic_true", "synthetic_false"):
            with self.subTest(package=directory):
                package = ROOT / "problems" / directory
                suite = json.loads(
                    (package / "sanity" / "examples.json").read_text(
                        encoding="utf-8"
                    )
                )
                suite["positive"], suite["negative"] = (
                    suite["negative"],
                    suite["positive"],
                )
                with tempfile.TemporaryDirectory(
                    prefix="proofgraph-polarity-mutation-"
                ) as temporary:
                    path = Path(temporary) / "examples.json"
                    path.write_bytes(canonical_json_bytes(suite))
                    completed = subprocess.run(
                        [
                            sys.executable,
                            str(package / "executable_model.py"),
                            "--sanity",
                            str(path),
                        ],
                        cwd=ROOT,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                self.assertEqual(completed.returncode, 1)
                report = json.loads(completed.stdout)
                self.assertIs(report["all_passed"], False)
                self.assertTrue(any(not case["passed"] for case in report["cases"]))


class SyntheticCampaignEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="proofgraph-e2e-")
        cls.workspace_root = Path(cls.temporary.name)
        cls.results = {}
        for directory in ("synthetic_true", "synthetic_false"):
            package_root = ROOT / "problems" / directory
            approval = _test_only_approval(package_root)
            cls.results[directory] = run_synthetic_campaign(
                package_root,
                cls.workspace_root / directory,
                approval=approval,
            )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_true_and_false_campaigns_reach_policy_relative_status(self) -> None:
        expected = {
            "synthetic_true": ClaimStatus.PROVED,
            "synthetic_false": ClaimStatus.DISPROVED,
        }
        for directory, status in expected.items():
            with self.subTest(package=directory):
                result = self.results[directory]
                self.assertIs(result.status, status)
                self.assertIs(
                    result.repository.claim_status(
                        result.claim,
                        result.claim.logical_scope,
                        result.package.acceptance_policy,
                    ),
                    status,
                )
                result.repository.require_eligible(result.closure)
                self.assertIs(
                    result.policy_preflight.comparison, PolicyComparison.EQUAL
                )

    def test_late_approval_drives_the_entire_durable_chronology(self) -> None:
        for directory, result in self.results.items():
            with self.subTest(package=directory):
                approval = result.package.approval
                assert approval is not None
                expected = approval.approved_at
                self.assertGreater(expected, FIXED_TIMESTAMP)
                self.assertEqual(result.campaign_activation.activated_at, expected)

                attempt_runs = (
                    result.discovery_attempt,
                    result.checker_attempt,
                    *(
                        stage_run.attempt_run
                        for evidence in result.validation_executions
                        for stage_run in evidence.stage_runs
                    ),
                )
                with RuntimeWorkspace(
                    result.workspace_evidence.runtime_root
                ) as workspace:
                    for run in attempt_runs:
                        self.assertEqual(run.attempt.scheduled_at, expected)
                        self.assertEqual(run.telemetry.timestamp, expected)
                        self.assertEqual(run.terminal_event.timestamp, expected)
                        self.assertTrue(
                            all(
                                event.timestamp == expected
                                for event in workspace._model_events(
                                    run.attempt.attempt_id
                                )
                            )
                        )

                    backdated_trace = replace(
                        result.workspace_evidence.trace_index,
                        digest="",
                        created_at=FIXED_TIMESTAMP,
                    ).with_digest()
                    with self.assertRaisesRegex(
                        RuntimeReferenceError, "predates campaign activation"
                    ):
                        workspace.persist_typed_record(backdated_trace)

                self.assertTrue(
                    all(record.timestamp == expected for record in result.validations)
                )
                self.assertTrue(
                    all(
                        receipt.timestamp == expected
                        for evidence in result.validation_executions
                        for receipt in evidence.receipts
                    )
                )
                self.assertEqual(result.audit.timestamp, expected)
                self.assertTrue(
                    all(record.timestamp == expected for record in result.reproductions)
                )
                self.assertTrue(
                    all(
                        record.timestamp == expected
                        for record in result.reproduction_executions
                    )
                )
                self.assertEqual(result.closure.timestamp, expected)
                self.assertEqual(
                    result.workspace_evidence.trace_index.created_at, expected
                )

    def test_real_discovery_import_and_independent_checker_attempts(self) -> None:
        for directory, result in self.results.items():
            with self.subTest(package=directory):
                discovery = result.discovery_attempt
                checker = result.checker_attempt
                self.assertNotEqual(
                    discovery.attempt.attempt_id, checker.attempt.attempt_id
                )
                self.assertEqual(discovery.execution.exit_status, "succeeded")
                self.assertEqual(discovery.execution.exit_code, 0)
                self.assertEqual(checker.execution.exit_status, "succeeded")
                self.assertEqual(checker.execution.exit_code, 0)
                self.assertEqual(
                    checker.attempt.input_artifact_digests,
                    (result.imported_candidate.artifact.artifact_digest,),
                )
                self.assertEqual(
                    discovery.attempt.campaign_activation_digest,
                    result.campaign_activation.digest,
                )
                self.assertEqual(
                    checker.attempt.campaign_activation_digest,
                    result.campaign_activation.digest,
                )
                self.assertEqual(
                    result.imported_candidate.payload_digest,
                    sha256_digest(result.candidate_payload),
                )
                self.assertEqual(discovery.telemetry.token_cost, 0)
                self.assertEqual(checker.telemetry.token_cost, 0)

    def test_exact_capability_bindings_and_real_reproductions(self) -> None:
        for directory, result in self.results.items():
            with self.subTest(package=directory):
                capability_by_validator = {
                    entry.validator_digest: entry.capability
                    for entry in result.package.validator_registry.validator_entries
                }
                observed = {}
                for record in result.validations:
                    observed.setdefault(record.artifact_digest, set()).add(
                        capability_by_validator[record.validator_digest]
                    )
                    if capability_by_validator[record.validator_digest] == LEAN_CAPABILITY:
                        self.assertIsInstance(record.result, str)
                        output = json.loads(record.result)
                        artifact = next(
                            item
                            for item in (
                                result.statement_artifact,
                                result.imported_candidate.artifact,
                            )
                            if item.artifact_digest == record.artifact_digest
                        )
                        self.assertEqual(output["artifact_digest"], artifact.artifact_digest)
                        self.assertEqual(output["payload_digest"], artifact.payload_digest)
                        self.assertEqual(
                            output["artifact_envelope_digest"],
                            sha256_digest(canonical_json_bytes(artifact.to_dict())),
                        )
                self.assertEqual(
                    observed[result.statement_artifact.artifact_digest],
                    {SEMANTIC_CAPABILITY, LEAN_CAPABILITY},
                )
                self.assertEqual(
                    observed[result.imported_candidate.artifact.artifact_digest],
                    {CANDIDATE_CAPABILITY, LEAN_CAPABILITY},
                )
                statement_verifier = next(
                    item
                    for item in result.lean_artifact_validations
                    if item.artifact_role == "statement"
                )
                statement_context = json.loads(statement_verifier.context_bytes)
                statement_inventory = next(
                    entry
                    for entry in result.package.inventory
                    if "source.statement_snapshot" in entry.roles
                )
                self.assertEqual(
                    statement_context["expected_payload_digest"],
                    statement_inventory.digest,
                )
                self.assertEqual(
                    statement_inventory.digest,
                    sha256_digest(
                        (
                            ROOT
                            / "problems"
                            / directory
                            / result.package.manifest.source["statement_snapshot"]
                        ).read_bytes()
                    ),
                )
                lean_chains = tuple(
                    evidence
                    for evidence in result.validation_executions
                    if evidence.receipts[0].capability == LEAN_CAPABILITY
                )
                self.assertEqual(len(lean_chains), 2)
                for chain in lean_chains:
                    self.assertEqual(
                        tuple(receipt.stage for receipt in chain.receipts),
                        ("lean_build", "lean_audit", "artifact_binding"),
                    )
                    self.assertEqual(chain.stage_runs[0].attempt_run.execution.stdout, b"")
                    self.assertEqual(chain.stage_runs[0].attempt_run.execution.stderr, b"")
                    audit_spec = result.validation_execution_snapshot.command_spec(
                        chain.receipts[1].command_spec_digest
                    )
                    self.assertEqual(audit_spec.passive_input_roles, ("compiled_spec",))
                    self.assertEqual(
                        chain.stage_runs[1].attempt_run.execution.stdout,
                        result.lean.verification_output,
                    )
                self.assertEqual(
                    result.bundle.manifest.subject_digest,
                    result.route_subject.digest,
                )
                self.assertEqual(
                    dict(result.bundle.manifest.required_platform),
                    dict(current_platform_constraints()),
                )
                required_levels = (
                    ReproductionLevel.RESULT_VERIFICATION,
                    ReproductionLevel.BUILD_REPRODUCTION,
                )
                self.assertEqual(set(result.bundle_runs), set(required_levels))
                for level in required_levels:
                    issuance = result.bundle_runs[level]
                    receipt = issuance.execution_record
                    self.assertEqual(receipt.exit_status, "succeeded")
                    self.assertEqual(receipt.exit_code, 0)
                    record = next(
                        item for item in result.reproductions if item.level is level
                    )
                    self.assertEqual(record, issuance.reproduction_record)
                    self.assertEqual(record.exit_code, receipt.exit_code)
                    self.assertEqual(record.result, "passed")
                    self.assertEqual(
                        result.reproduction_execution_snapshot.lookup(record.digest),
                        receipt,
                    )

    def test_capsule_contains_referee_inventory_and_exact_proof_envelopes(self) -> None:
        for directory, result in self.results.items():
            with self.subTest(package=directory):
                payloads = result.bundle.payloads
                required = {
                    "route-subject.json",
                    "claim.json",
                    "edge.json",
                    "dependency-closure.json",
                    "problem-manifest.json",
                    "artifact-statement.json",
                    "artifact-candidate.json",
                    "statement.md",
                    "candidate.json",
                    "acceptance-policy.json",
                    "validator-registry.json",
                    "validations.json",
                    "validator-trace.json",
                    "verify_result.py",
                    "referee/package/problem.yaml",
                    "referee/package/acceptance_policy.yaml",
                    "referee/package/validator_registry.yaml",
                    "referee/package/validator_implementations.lock.json",
                    "referee/package/executable_model.py",
                    "referee/package/lean_artifact_validator.py",
                    "referee/package/toolchain.lock.json",
                    "referee/package/statement.md",
                    "referee/package/counterexample.schema.json",
                    "referee/package/sanity/examples.json",
                    "referee/package/reproduction/Audit.lean",
                    "referee/package/reproduction/Verification.lean",
                    "referee/evidence/artifact-statement.json",
                    "referee/evidence/artifact-candidate.json",
                    "referee/evidence/route-subject.json",
                    "referee/evidence/claim.json",
                    "referee/evidence/edge.json",
                    "referee/evidence/dependency-closure.json",
                    "referee/evidence/audit.json",
                    "referee/evidence/external-semantic-approval.json",
                    "referee/evidence/lean-build-output.bin",
                    "referee/evidence/lean-validator-statement-context.json",
                    "referee/evidence/lean-validator-statement-stdout.json",
                    "referee/evidence/lean-validator-candidate-context.json",
                    "referee/evidence/lean-validator-candidate-stdout.json",
                }
                self.assertLessEqual(required, set(payloads))
                lean_sources = tuple(
                    sorted(
                        (ROOT / "problems" / directory / "lean").rglob("*.lean")
                    )
                )
                self.assertEqual(
                    {
                        path
                        for path in payloads
                        if path.startswith("referee/package/lean/")
                    },
                    {
                        "referee/package/"
                        + source.relative_to(ROOT / "problems" / directory).as_posix()
                        for source in lean_sources
                    },
                )
                self.assertEqual(
                    payloads["referee/evidence/claim.json"],
                    canonical_json_bytes(result.claim.to_dict()),
                )
                self.assertEqual(
                    payloads["referee/evidence/audit.json"],
                    canonical_json_bytes(result.audit.to_dict()),
                )
                self.assertEqual(
                    len(
                        [
                            path
                            for path in payloads
                            if path.startswith("referee/evidence/validation-")
                        ]
                    ),
                    len(result.validations),
                )
                self.assertTrue(
                    any(
                        path.startswith("validator-trace/records/")
                        for path in payloads
                    )
                )
                self.assertTrue(
                    any(
                        path.startswith("validator-trace/blobs/")
                        for path in payloads
                    )
                )
                trace = json.loads(payloads["validator-trace.json"])
                self.assertEqual(
                    {
                        item["validation_record_digest"]
                        for item in trace["validation_chains"]
                    },
                    {item.digest for item in result.validations},
                )
                spec_path = next(
                    path
                    for path in payloads
                    if path.startswith("referee/package/lean/")
                    and path.endswith("/Spec.lean")
                )
                self.assertEqual(payloads["Verification.lean"], payloads[spec_path])

    def test_durable_workspace_reopens_and_contains_exact_trace_bytes(self) -> None:
        for directory, result in self.results.items():
            with self.subTest(package=directory):
                result.workspace_evidence.reverify()
                with RuntimeWorkspace(
                    result.workspace_evidence.runtime_root
                ) as workspace:
                    workspace.validate_integrity()
                    closure_ref = result.workspace_evidence.record("closure")
                    closure_record = workspace.ledger.get_record(
                        closure_ref.record_id
                    )
                    self.assertEqual(
                        closure_record.canonical_bytes,
                        canonical_json_bytes(result.closure.to_dict()),
                    )
                    bundle_ref = result.workspace_evidence.blob(
                        "reproduction_bundle"
                    )
                    self.assertEqual(
                        workspace.storage.get_bytes(bundle_ref.digest),
                        result.bundle.archive_bytes,
                    )
                    self.assertEqual(
                        workspace.load_typed_record(
                            result.package.approval.digest,
                            expected_type=SemanticLockApproval,
                        ),
                        result.package.approval,
                    )
                    self.assertEqual(
                        workspace.load_typed_record(
                            result.workspace_evidence.trace_index.digest,
                            expected_type=CampaignTraceIndex,
                        ),
                        result.workspace_evidence.trace_index,
                    )
                    self.assertEqual(
                        workspace.storage.get_bytes(
                            result.workspace_evidence.blob(
                                "sanity_execution_result"
                            ).digest
                        ),
                        result.sanity.result_envelope,
                    )
                    self.assertEqual(
                        workspace.load_typed_record(
                            result.campaign_activation.digest,
                            expected_type=CampaignActivationRecord,
                        ),
                        result.campaign_activation,
                    )
                    for level, issuance in result.bundle_runs.items():
                        self.assertEqual(
                            workspace.load_typed_record(
                                issuance.execution_record.digest,
                                expected_type=type(issuance.execution_record),
                            ),
                            issuance.execution_record,
                        )
                        self.assertEqual(
                            workspace.storage.get_bytes(
                                result.workspace_evidence.blob(
                                    f"reproduction_log:{level.value}"
                                ).digest
                            ),
                            issuance.log_bytes,
                        )
                        self.assertEqual(
                            workspace.storage.get_bytes(
                                result.workspace_evidence.blob(
                                    f"reproduction_environment:{level.value}"
                                ).digest
                            ),
                            issuance.environment_bytes,
                        )
                    for evidence in result.lean_artifact_validations:
                        self.assertEqual(
                            workspace.storage.get_bytes(
                                result.workspace_evidence.blob(
                                    f"lean_validator_{evidence.artifact_role}_stdout"
                                ).digest
                            ),
                            evidence.execution.stdout,
                        )
                    snapshot = workspace.validation_execution_snapshot()
                    entries = {
                        item.validator_digest: item
                        for item in result.package.validator_registry.validator_entries
                    }
                    artifacts = {
                        result.statement_artifact.artifact_digest: result.statement_artifact,
                        result.imported_candidate.artifact.artifact_digest: (
                            result.imported_candidate.artifact
                        ),
                    }
                    manifest_digest = sha256_digest(
                        canonical_json_bytes(result.package.manifest.to_dict())
                    )
                    for execution in result.validation_executions:
                        record = workspace.load_typed_record(
                            execution.validation.digest,
                            expected_type=type(execution.validation),
                        )
                        entry = entries[record.validator_digest]
                        receipts = snapshot.require_chain(
                            record,
                            artifacts[record.artifact_digest],
                            entry.capability,
                            result.package.acceptance_policy,
                            result.package.validator_registry,
                            entry,
                            manifest_digest,
                        )
                        self.assertEqual(receipts, execution.receipts)

    def test_sandboxed_sanity_triangle_covers_frozen_polarities(self) -> None:
        for directory, result in self.results.items():
            with self.subTest(package=directory):
                self.assertEqual(result.sanity.execution.exit_status, "succeeded")
                self.assertEqual(result.sanity.execution.exit_code, 0)
                self.assertEqual(result.sanity.execution.stderr, b"")
                self.assertIs(result.sanity.report["all_passed"], True)
                self.assertTrue(
                    all(case["passed"] for case in result.sanity.report["cases"])
                )

    def test_trusted_lean_audit_wrapper_isolates_source_print_spoof(self) -> None:
        result = self.results["synthetic_true"]
        package = ROOT / "problems" / "synthetic_true"
        theorem = result.package.manifest.formal_target["theorem"]
        fake_type = f"{theorem} : False"
        fake_axioms = f"'{theorem}' depends on axioms: [Classical.choice]"
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-lean-print-spoof-"
        ) as directory:
            root = Path(directory)
            spec = (
                package / result.package.manifest.models["lean"]
            ).read_text(encoding="utf-8")
            (root / "Spec.lean").write_text(
                spec
                + f'\n#eval IO.println "{fake_type}"\n'
                + f'#eval IO.println "{fake_axioms}"\n',
                encoding="utf-8",
            )
            (root / "Audit.lean").write_bytes(
                (package / "reproduction" / "Audit.lean").read_bytes()
            )
            compiled = subprocess.run(
                [
                    str(result.lean.executable_path),
                    "-j",
                    "1",
                    "-o",
                    "Spec.olean",
                    "Spec.lean",
                ],
                cwd=root,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertIn(fake_type.encode("utf-8"), compiled.stdout)
            self.assertIn(fake_axioms.encode("utf-8"), compiled.stdout)
            audit_environment = dict(os.environ)
            audit_environment["LEAN_PATH"] = "."
            audited = subprocess.run(
                [str(result.lean.executable_path), "-j", "1", "Audit.lean"],
                cwd=root,
                env=audit_environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        self.assertEqual(audited.returncode, 0, audited.stderr)
        self.assertEqual(audited.stderr, b"")
        self.assertEqual(audited.stdout, result.lean.verification_output)
        self.assertNotIn(fake_type.encode("utf-8"), audited.stdout)
        self.assertNotIn(fake_axioms.encode("utf-8"), audited.stdout)

    def test_bundle_subject_and_archive_mutations_are_rejected(self) -> None:
        result = self.results["synthetic_true"]
        mutated_manifest = replace(
            result.bundle.manifest,
            digest="",
            subject_digest=sha256_digest(b"another claim"),
        ).with_digest()
        mutated_bundle = verify_bundle(
            build_bundle(mutated_manifest, result.bundle.payloads)
        )
        with self.assertRaisesRegex(SyntheticCampaignError, "subject"):
            require_bundle_binding(
                mutated_bundle,
                route_subject=result.route_subject,
                claim=result.claim,
                edge=result.edge,
                dependency=result.dependency,
                statement=result.statement_artifact,
                candidate=result.imported_candidate.artifact,
                validations=result.validations,
                package=result.package,
            )

        damaged = bytearray(result.bundle.archive_bytes)
        damaged[len(damaged) // 2] ^= 1
        with self.assertRaises(IntegrityError):
            verify_bundle(bytes(damaged))

    def test_checker_rejects_a_semantically_mutated_candidate_capsule(self) -> None:
        result = self.results["synthetic_true"]
        payloads = dict(result.bundle.payloads)
        payloads["candidate.json"] = canonical_json_bytes(
            {"schema_version": 1, "value": 7}
        ) + b"\n"
        files = tuple(
            sorted(
                (
                    BundleFile.from_bytes(
                        path=item.path,
                        payload=payloads[item.path],
                        media_type=item.media_type,
                        executable=item.executable,
                    )
                    for item in result.bundle.manifest.files
                ),
                key=lambda item: item.path,
            )
        )
        manifest = replace(
            result.bundle.manifest, digest="", files=files
        ).with_digest()
        bundle = verify_bundle(build_bundle(manifest, payloads))
        command = next(
            item
            for item in bundle.manifest.commands
            if item.level is ReproductionLevel.RESULT_VERIFICATION
        )
        with tempfile.TemporaryDirectory(prefix="proofgraph-bad-candidate-") as directory:
            with self.assertRaises(BundleExecutionError):
                OfflineBundleRunner(LocalExecutor()).run(
                    bundle,
                    command_digest=command.command_digest,
                    level=command.level,
                    output_directory=Path(directory) / "output",
                )

    def test_proof_and_disproof_capsules_cannot_reuse_route_subjects(self) -> None:
        proved = self.results["synthetic_true"]
        disproved = self.results["synthetic_false"]
        with self.assertRaisesRegex(SyntheticCampaignError, "subject"):
            require_bundle_subject(
                proved.bundle,
                disproved.route_subject.digest,
            )
        with self.assertRaisesRegex(SyntheticCampaignError, "subject"):
            require_bundle_subject(
                disproved.bundle,
                proved.route_subject.digest,
            )
        rebound_manifest = replace(
            proved.bundle.manifest,
            digest="",
            subject_digest=disproved.route_subject.digest,
            problem_id=disproved.bundle.manifest.problem_id,
            problem_version=disproved.bundle.manifest.problem_version,
            problem_manifest_digest=(
                disproved.bundle.manifest.problem_manifest_digest
            ),
            problem_specification_hash=(
                disproved.bundle.manifest.problem_specification_hash
            ),
            acceptance_policy_digest=(
                disproved.bundle.manifest.acceptance_policy_digest
            ),
            toolchain_digest=disproved.bundle.manifest.toolchain_digest,
        ).with_digest()
        rebound = verify_bundle(
            build_bundle(rebound_manifest, proved.bundle.payloads)
        )
        with self.assertRaisesRegex(SyntheticCampaignError, "route input"):
            require_bundle_binding(
                rebound,
                route_subject=disproved.route_subject,
                claim=disproved.claim,
                edge=disproved.edge,
                dependency=disproved.dependency,
                statement=disproved.statement_artifact,
                candidate=disproved.imported_candidate.artifact,
                validations=disproved.validations,
                package=disproved.package,
            )

    def test_capsule_rejects_validator_output_blob_substitution(self) -> None:
        result = self.results["synthetic_false"]
        payloads = dict(result.bundle.payloads)
        target = next(
            path
            for path in sorted(payloads)
            if path.startswith("validator-trace/blobs/")
            and payloads[path]
        )
        payloads[target] = payloads[target] + b"substituted"
        files = tuple(
            sorted(
                (
                    BundleFile.from_bytes(
                        path=item.path,
                        payload=payloads[item.path],
                        media_type=item.media_type,
                        executable=item.executable,
                    )
                    for item in result.bundle.manifest.files
                ),
                key=lambda item: item.path,
            )
        )
        manifest = replace(
            result.bundle.manifest,
            digest="",
            files=files,
        ).with_digest()
        bundle = verify_bundle(build_bundle(manifest, payloads))
        command = next(
            item
            for item in bundle.manifest.commands
            if item.level is ReproductionLevel.RESULT_VERIFICATION
        )
        with tempfile.TemporaryDirectory(prefix="proofgraph-bad-validator-blob-") as directory:
            with self.assertRaises(BundleExecutionError):
                OfflineBundleRunner(LocalExecutor()).run(
                    bundle,
                    command_digest=command.command_digest,
                    level=command.level,
                    output_directory=Path(directory) / "output",
                )

    def test_checker_and_kernel_validation_binding_mutations_stay_unresolved(self) -> None:
        result = self.results["synthetic_true"]
        entries = {
            entry.capability: entry
            for entry in result.package.validator_registry.validator_entries
        }
        for capability, field in (
            (CANDIDATE_CAPABILITY, "validator_digest"),
            (LEAN_CAPABILITY, "toolchain_digest"),
        ):
            original = next(
                record
                for record in result.validations
                if record.artifact_digest
                == result.imported_candidate.artifact.artifact_digest
                and record.validator_digest == entries[capability].validator_digest
            )
            mutated = replace(
                original,
                digest="",
                **{field: sha256_digest(f"mutated:{capability}".encode())},
            ).with_digest()
            repository, closure = _replace_validation(result, original, mutated)
            with self.subTest(capability=capability):
                self.assertIs(
                    repository.claim_status(
                        result.claim,
                        result.claim.logical_scope,
                        result.package.acceptance_policy,
                    ),
                    ClaimStatus.UNRESOLVED,
                )
                with self.assertRaises(ClosureError):
                    repository.require_eligible(closure)

    def test_reproduction_records_without_execution_receipts_stay_unresolved(self) -> None:
        result = self.results["synthetic_true"]
        empty = type(result.reproduction_execution_snapshot).from_issuances(())
        repository = replace(
            result.repository,
            reproduction_execution_resolver=empty,
        )
        self.assertIs(
            repository.claim_status(
                result.claim,
                result.claim.logical_scope,
                result.package.acceptance_policy,
            ),
            ClaimStatus.UNRESOLVED,
        )
        with self.assertRaises(ClosureError):
            repository.require_eligible(result.closure)

    def test_kernel_output_substitutions_with_fresh_outer_digests_are_rejected(self) -> None:
        result = self.results["synthetic_true"]
        lean_entry = next(
            entry
            for entry in result.package.validator_registry.validator_entries
            if entry.capability == LEAN_CAPABILITY
        )
        original = next(
            record
            for record in result.validations
            if record.artifact_digest
            == result.imported_candidate.artifact.artifact_digest
            and record.validator_digest == lean_entry.validator_digest
        )
        assert isinstance(original.result, str)
        decoded = json.loads(original.result)
        mutations = {
            "payload_digest": sha256_digest(b"substituted payload"),
            "artifact_envelope_digest": sha256_digest(b"substituted envelope"),
            "locked_spec_digest": sha256_digest(b"substituted Spec"),
            "theorem_name": "ProofGraphSynthetic.True.substituted",
            "theorem_type": "False",
            "build_output_digest": sha256_digest(b"substituted Lean output"),
        }
        for field, value in mutations.items():
            changed = {**decoded, field: value}
            mutated = replace(
                original,
                digest="",
                result=canonical_json_bytes(changed).decode("utf-8"),
            ).with_digest()
            self.assertTrue(mutated.verify_digest())
            repository, closure = _replace_validation(result, original, mutated)
            with self.subTest(field=field):
                with self.assertRaises(PolicyError):
                    require_validation_eligible(
                        mutated,
                        artifact=result.imported_candidate.artifact,
                        capability=LEAN_CAPABILITY,
                        policy=result.package.acceptance_policy,
                        registry=result.package.validator_registry,
                        execution_resolver=result.validation_execution_snapshot,
                        problem_manifest_digest=sha256_digest(
                            canonical_json_bytes(result.package.manifest.to_dict())
                        ),
                    )
                self.assertIs(
                    repository.claim_status(
                        result.claim,
                        result.claim.logical_scope,
                        result.package.acceptance_policy,
                    ),
                    ClaimStatus.UNRESOLVED,
                )
                with self.assertRaises(ClosureError):
                    repository.require_eligible(closure)

        statement_output = next(
            record.result
            for record in result.validations
            if record.artifact_digest == result.statement_artifact.artifact_digest
            and record.validator_digest == lean_entry.validator_digest
        )
        substituted = replace(
            original, digest="", result=statement_output
        ).with_digest()
        self.assertTrue(substituted.verify_digest())
        with self.assertRaises(PolicyError):
            require_validation_eligible(
                substituted,
                artifact=result.imported_candidate.artifact,
                capability=LEAN_CAPABILITY,
                policy=result.package.acceptance_policy,
                registry=result.package.validator_registry,
                execution_resolver=result.validation_execution_snapshot,
                problem_manifest_digest=sha256_digest(
                    canonical_json_bytes(result.package.manifest.to_dict())
                ),
            )

    def test_pinned_validator_rejects_mutated_exact_inputs(self) -> None:
        result = self.results["synthetic_false"]
        evidence = next(
            item
            for item in result.lean_artifact_validations
            if item.artifact_role == "candidate"
        )
        package = ROOT / "problems" / "synthetic_false"
        baseline = {
            "artifact.json": canonical_json_bytes(
                result.imported_candidate.artifact.to_dict()
            ),
            "payload.bin": result.candidate_payload,
            "Spec.lean": (
                package / result.package.manifest.models["lean"]
            ).read_bytes(),
            "build-output.bin": result.lean.verification_output,
            "context.json": evidence.context_bytes,
        }

        def invoke(payloads):
            with tempfile.TemporaryDirectory(
                prefix="proofgraph-validator-mutation-"
            ) as temporary:
                root = Path(temporary)
                for name, payload in payloads.items():
                    (root / name).write_bytes(payload)
                return subprocess.run(
                    [
                        sys.executable,
                        str(package / "lean_artifact_validator.py"),
                        "artifact.json",
                        "payload.bin",
                        "Spec.lean",
                        "build-output.bin",
                        "context.json",
                    ],
                    cwd=root,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )

        accepted = invoke(baseline)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual(accepted.stdout, evidence.execution.stdout)
        mutated_envelope = json.loads(baseline["artifact.json"])
        mutated_envelope["producer_attempt"] = "substituted-attempt"
        fake_print = baseline["build-output.bin"] + (
            b"ProofGraphSynthetic.False.not_target : False\n"
            b"'ProofGraphSynthetic.False.not_target' depends on axioms: [Classical.choice]\n"
        )
        fake_context = json.loads(baseline["context.json"])
        fake_context["build_output_digest"] = sha256_digest(fake_print)
        fake_provenance = dict(result.imported_candidate.artifact.provenance)
        fake_lean_provenance = dict(fake_provenance["lean_validation"])
        fake_lean_provenance["build_output_digest"] = sha256_digest(fake_print)
        fake_provenance["lean_validation"] = fake_lean_provenance
        fake_artifact = replace(
            result.imported_candidate.artifact,
            artifact_digest="",
            provenance=fake_provenance,
        ).with_digest()
        mutations = {
            "payload": {
                **baseline,
                "payload.bin": canonical_json_bytes(
                    {"schema_version": 1, "value": 7}
                )
                + b"\n",
            },
            "envelope": {
                **baseline,
                "artifact.json": canonical_json_bytes(mutated_envelope),
            },
            "spec": {
                **baseline,
                "Spec.lean": baseline["Spec.lean"].replace(
                    "n ≤ 8".encode(), "n ≤ 7".encode(), 1
                ),
            },
            "build_output": {
                **baseline,
                "build-output.bin": baseline["build-output.bin"].replace(
                    b"not_target", b"substituted", 1
                ),
            },
            "contradictory_fake_print": {
                **baseline,
                "artifact.json": canonical_json_bytes(fake_artifact.to_dict()),
                "build-output.bin": fake_print,
                "context.json": canonical_json_bytes(fake_context),
            },
        }
        for label, payloads in mutations.items():
            with self.subTest(mutation=label):
                rejected = invoke(payloads)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertEqual(rejected.stdout, b"")
                self.assertIn(b'"accepted":false', rejected.stderr)

    def test_scope_policy_and_reference_mutations_stay_unresolved(self) -> None:
        result = self.results["synthetic_false"]
        changed_scope_payload = {"mutated": True}
        changed_scope = ScopeRef(
            domain_pack_and_version="synthetic@1",
            normalized_scope_digest=sha256_digest(
                canonical_json_bytes(changed_scope_payload)
            ),
            scope_payload=changed_scope_payload,
        )
        mutations = (
            {"logical_scope": changed_scope},
            {"acceptance_policy_digest": sha256_digest(b"wrong policy")},
            {"dependency_closure_digest": sha256_digest(b"missing dependency")},
        )
        for fields in mutations:
            closure = replace(result.closure, digest="", **fields).with_digest()
            repository = replace(result.repository, closures=(closure,))
            with self.subTest(fields=tuple(fields)):
                self.assertIs(
                    repository.claim_status(
                        result.claim,
                        result.claim.logical_scope,
                        result.package.acceptance_policy,
                    ),
                    ClaimStatus.UNRESOLVED,
                )
                with self.assertRaises(ClosureError):
                    repository.require_eligible(closure)

    def test_reproduction_bundle_reference_mutation_stays_unresolved(self) -> None:
        result = self.results["synthetic_false"]
        original = result.reproductions[0]
        mutated = replace(
            original,
            digest="",
            bundle_digest=sha256_digest(b"substituted bundle"),
        ).with_digest()
        reproductions = tuple(
            mutated if item.digest == original.digest else item
            for item in result.reproductions
        )
        closure = replace(
            result.closure,
            digest="",
            reproduction_record_digests=tuple(
                mutated.digest if digest == original.digest else digest
                for digest in result.closure.reproduction_record_digests
            ),
        ).with_digest()
        repository = replace(
            result.repository,
            reproductions=reproductions,
            closures=(closure,),
        )
        self.assertIs(
            repository.claim_status(
                result.claim,
                result.claim.logical_scope,
                result.package.acceptance_policy,
            ),
            ClaimStatus.UNRESOLVED,
        )
        with self.assertRaises(ClosureError):
            repository.require_eligible(closure)


if __name__ == "__main__":
    unittest.main()
