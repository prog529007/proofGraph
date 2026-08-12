from __future__ import annotations

import ast
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Callable


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.manifest import (  # noqa: E402
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
    load_problem_package,
)
from proofgraph.models import (  # noqa: E402
    AuditStatus,
    CampaignOutcome,
    ClaimStatus,
    ReproductionLevel,
    TrustClassification,
)
from proofgraph.runtime import RuntimeWorkspace  # noqa: E402
from proofgraph_graphs.c5 import c5_counterexample_evidence  # noqa: E402
from proofgraph_graphs.domain_pack import DOMAIN_PACK_AND_VERSION  # noqa: E402
from proofgraph_graphs.scope import FiniteSimpleGraphScope  # noqa: E402
from tools.run_graph_c5_campaign import (  # noqa: E402
    ARTIFACT_CAPABILITIES,
    CANDIDATE_KIND,
    FIXED_TIMESTAMP,
    INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
    PRIMARY_CAPABILITY,
    SEMANTIC_CAPABILITY,
    run_graph_c5_campaign,
)
from tools.verify_graph_c5_result import (  # noqa: E402
    EXPECTED_SCOPE,
    ReplayFailure,
    require_exact_scope,
)


PACKAGE = ROOT / "problems" / "graph_c5_calibration"


def _test_only_approval(
    *, approved_at: str = "2026-08-12T23:49:48Z"
) -> SemanticLockApproval:
    """Create an unauthenticated in-memory fixture; the runner never does this."""

    pending = load_problem_package(PACKAGE)
    assert not pending.eligible_for_search
    return SemanticLockApproval(
        type=SEMANTIC_APPROVAL_TYPE,
        decision=SEMANTIC_APPROVAL_DECISION,
        problem_id=pending.manifest.id,
        problem_version=pending.manifest.version,
        semantic_fingerprint=pending.semantic_fingerprint,
        acceptance_policy_digest=pending.acceptance_policy.digest,
        validator_registry_digest=pending.validator_registry.digest,
        approved_by="abhi",
        approved_at=approved_at,
    ).with_digest()


class GraphC5CampaignGateTests(unittest.TestCase):
    def test_runner_does_not_import_or_create_synthetic_campaign_state(self) -> None:
        source = (ROOT / "tools" / "run_graph_c5_campaign.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        imports = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            node.module or ""
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        }
        self.assertNotIn("tools.run_synthetic_campaign", imports)
        self.assertNotIn("tools.lock_synthetic_packages", imports)
        self.assertNotIn("tools.issue_semantic_approval", imports)
        self.assertNotIn("SemanticLockApproval(", source)
        self.assertLess(
            source.index("check_outputs(ROOT)"),
            source.index("load_problem_package(package_path, approval=approval)"),
        )

    def test_cli_requires_an_explicit_approval(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-c5-no-approval-") as raw:
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "run_graph_c5_campaign.py"),
                    "--workspace",
                    raw,
                ],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, b"")
        self.assertIn(b"--approval", completed.stderr)

    def test_package_remains_ineligible_without_external_approval(self) -> None:
        pending = load_problem_package(PACKAGE)
        self.assertFalse(pending.eligible_for_search)
        self.assertIsNone(pending.approval)


class GraphC5CampaignEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="proofgraph-c5-e2e-")
        cls.workspace = Path(cls.temporary.name) / "campaign"
        cls.approval = _test_only_approval()
        cls.result = run_graph_c5_campaign(
            PACKAGE,
            cls.workspace,
            approval=cls.approval,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _run_mutated_capsule(
        self, mutation: Callable[[Path], None]
    ) -> subprocess.CompletedProcess[bytes]:
        with tempfile.TemporaryDirectory(prefix="proofgraph-c5-offline-mutation-") as raw:
            capsule = Path(raw)
            for relative, payload in self.result.bundle.payloads.items():
                target = capsule / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
            (capsule / "manifest.json").write_bytes(
                canonical_json_bytes(self.result.bundle.manifest.to_dict())
            )
            mutation(capsule)
            return subprocess.run(
                [sys.executable, "verify_result.py"],
                cwd=capsule,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

    def test_exact_scope_refutation_and_composite_candidate(self) -> None:
        result = self.result
        scope = FiniteSimpleGraphScope(minimum_vertex_count=0)
        self.assertIs(result.status, ClaimStatus.DISPROVED)
        self.assertEqual(result.edge.kind, "refutes")
        self.assertEqual(result.edge.child_claim_digests, ())
        self.assertEqual(
            result.edge.evidence_artifact_digests,
            (result.imported_candidate.artifact.artifact_digest,),
        )
        self.assertEqual(
            result.claim.logical_scope.domain_pack_and_version,
            DOMAIN_PACK_AND_VERSION,
        )
        self.assertEqual(result.claim.logical_scope.scope_payload, scope.to_dict())
        self.assertEqual(
            result.claim.logical_scope.normalized_scope_digest,
            scope.payload_digest,
        )
        self.assertEqual(result.imported_candidate.artifact.kind, CANDIDATE_KIND)
        self.assertEqual(
            result.candidate_payload,
            c5_counterexample_evidence().to_bytes(),
        )
        self.assertFalse(result.candidate_payload.endswith(b"\n"))
        self.assertEqual(
            result.dependency.artifact_digests,
            tuple(
                sorted(
                    (
                        result.statement_artifact.artifact_digest,
                        result.imported_candidate.artifact.artifact_digest,
                    )
                )
            ),
        )
        result.repository.require_eligible(result.closure)

    def test_exact_five_workflows_preserve_checker_independence(self) -> None:
        result = self.result
        capability_by_validator = {
            entry.validator_digest: entry.capability
            for entry in result.package.validator_registry.validator_entries
        }
        observed: dict[str, set[str]] = {}
        stage_shapes: dict[str, set[tuple[str, ...]]] = {}
        for execution in result.validation_executions:
            capability = capability_by_validator[
                execution.validation.validator_digest
            ]
            observed.setdefault(execution.validation.artifact_digest, set()).add(
                capability
            )
            stage_shapes.setdefault(capability, set()).add(
                tuple(receipt.stage for receipt in execution.receipts)
            )
        self.assertEqual(len(result.validation_executions), 5)
        self.assertEqual(
            observed[result.statement_artifact.artifact_digest],
            {SEMANTIC_CAPABILITY, LEAN_CAPABILITY},
        )
        self.assertEqual(
            observed[result.imported_candidate.artifact.artifact_digest],
            {PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY, LEAN_CAPABILITY},
        )
        self.assertEqual(
            set().union(*observed.values()), set(ARTIFACT_CAPABILITIES)
        )
        self.assertEqual(stage_shapes[SEMANTIC_CAPABILITY], {("artifact_binding",)})
        self.assertEqual(stage_shapes[PRIMARY_CAPABILITY], {("artifact_binding",)})
        self.assertEqual(
            stage_shapes[INDEPENDENT_CAPABILITY], {("artifact_binding",)}
        )
        self.assertEqual(
            stage_shapes[LEAN_CAPABILITY],
            {("lean_build", "lean_audit", "artifact_binding")},
        )
        entries = {
            entry.capability: entry
            for entry in result.package.validator_registry.validator_entries
        }
        self.assertNotEqual(
            entries[PRIMARY_CAPABILITY].implementation_digest,
            entries[INDEPENDENT_CAPABILITY].implementation_digest,
        )

    def test_dossier_keeps_status_trust_audit_and_reproduction_orthogonal(self) -> None:
        dossier = self.result.dossier
        self.assertIs(dossier.outcome, CampaignOutcome.DISPROVED)
        self.assertIs(dossier.root.status, ClaimStatus.DISPROVED)
        self.assertIs(
            dossier.root.trust_classification,
            TrustClassification.LEAN_KERNEL_VERIFIED,
        )
        self.assertIs(dossier.root.audit_status, AuditStatus.AUDITED)
        self.assertEqual(
            dossier.root.reproduction_levels,
            (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            ),
        )
        self.assertEqual(
            dossier.root.eligible_closure_digest, self.result.closure.digest
        )
        dossier_bytes = canonical_json_bytes(dossier.to_dict())
        with RuntimeWorkspace(self.result.workspace_evidence.runtime_root) as workspace:
            stored = workspace.storage.get_bytes(
                self.result.workspace_evidence.blob("campaign_dossier").digest
            )
        self.assertEqual(stored, dossier_bytes)

    def test_two_authoritative_reproductions_and_durable_reopen(self) -> None:
        result = self.result
        levels = (
            ReproductionLevel.RESULT_VERIFICATION,
            ReproductionLevel.BUILD_REPRODUCTION,
        )
        self.assertEqual(set(result.bundle_runs), set(levels))
        for level in levels:
            issuance = result.bundle_runs[level]
            self.assertEqual(issuance.execution_record.exit_status, "succeeded")
            self.assertEqual(issuance.execution_record.exit_code, 0)
            record = next(item for item in result.reproductions if item.level is level)
            self.assertEqual(record, issuance.reproduction_record)
            self.assertEqual(record.result, "passed")
            self.assertEqual(
                result.reproduction_execution_snapshot.lookup(record.digest),
                issuance.execution_record,
            )
        build = result.bundle_runs[ReproductionLevel.BUILD_REPRODUCTION]
        self.assertEqual(build.stdout, b"")
        self.assertEqual(build.stderr, b"")
        self.assertEqual(
            result.bundle.payloads["candidate.json"], result.candidate_payload
        )
        self.assertEqual(
            result.bundle.payloads["semantic-approval.json"],
            canonical_json_bytes(result.package.approval.to_dict()),
        )
        result.workspace_evidence.reverify()
        with RuntimeWorkspace(result.workspace_evidence.runtime_root) as workspace:
            workspace.validate_integrity()
            self.assertEqual(
                workspace.storage.get_bytes(
                    result.workspace_evidence.blob("reproduction_bundle").digest
                ),
                result.bundle.archive_bytes,
            )

    def test_bundle_binds_exact_locks_components_commands_and_policy_authority(self) -> None:
        result = self.result
        payloads = result.bundle.payloads
        lock = json.loads(
            (PACKAGE / "validator_implementations.lock.json").read_text(
                encoding="utf-8"
            )
        )
        reproduction_lock = json.loads(
            (PACKAGE / "reproduction_commands.lock.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            payloads["validator_implementations.lock.json"],
            payloads[
                "referee/package/validator_implementations.lock.json"
            ],
        )
        expected_mirrors = {
            "referee/repository/" + item["path"] for item in lock["components"]
        }
        observed_mirrors = {
            path
            for path in payloads
            if path.startswith("referee/repository/")
        }
        self.assertEqual(observed_mirrors, expected_mirrors)
        for item in lock["components"]:
            mirrored = payloads["referee/repository/" + item["path"]]
            self.assertEqual(len(mirrored), item["byte_length"])
            self.assertEqual(sha256_digest(mirrored), item["digest"])
        self.assertEqual(
            payloads["policy-comparison.json"],
            canonical_json_bytes(result.policy_preflight.to_dict()),
        )
        self.assertEqual(
            payloads["referee/evidence/policy-comparison.json"],
            canonical_json_bytes(result.policy_preflight.to_dict()),
        )
        trace = json.loads(payloads["validator-trace.json"])
        self.assertEqual(
            trace["policy_comparison_digest"], result.policy_preflight.digest
        )
        matching = [
            item
            for item in trace["records"]
            if item["record_id"] == result.policy_preflight.digest
            and item["kind"] == "PolicyComparisonRecord"
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(
            [item.to_dict() for item in result.bundle.manifest.commands],
            sorted(
                reproduction_lock["commands"],
                key=lambda item: item["command_digest"],
            ),
        )
        exact_top_level = {
            "Verification.lean": (
                "problems/graph_c5_calibration/reproduction/Verification.lean"
            ),
            "verify_counterexample.py": (
                "problems/graph_c5_calibration/verify_counterexample.py"
            ),
            "verify_counterexample_independent.py": (
                "problems/graph_c5_calibration/verify_counterexample_independent.py"
            ),
            "verify_result.py": "tools/verify_graph_c5_result.py",
        }
        for bundle_path, repository_path in exact_top_level.items():
            self.assertEqual(
                payloads[bundle_path],
                payloads["referee/repository/" + repository_path],
            )

    def test_discovery_checker_and_import_transcripts_are_completely_indexed(self) -> None:
        result = self.result
        evidence = result.workspace_evidence
        blob_labels = {item.label for item in evidence.blobs}
        required_roles = {"attempt", "node_spec", "configuration", "environment", "telemetry"}
        for attempt_name, event_types in (
            ("discovery", ("started", "succeeded", "candidate_imported")),
            ("checker", ("started", "succeeded")),
        ):
            for role in required_roles:
                self.assertIn(f"runtime:{attempt_name}:record:{role}", blob_labels)
            for sequence, event_type in enumerate(event_types):
                self.assertIn(
                    f"runtime:{attempt_name}:event:{sequence:02d}:{event_type}",
                    blob_labels,
                )
        for label in (
            "runtime:attempt_trace_index",
            "runtime:candidate_import:receipt",
            "runtime:candidate_import:artifact_envelope",
            "runtime:candidate_import:payload",
        ):
            self.assertIn(label, blob_labels)
        with RuntimeWorkspace(evidence.runtime_root) as workspace:
            index = json.loads(
                workspace.storage.get_bytes(
                    evidence.blob("runtime:attempt_trace_index").digest
                )
            )
            receipt_bytes = workspace.storage.get_bytes(
                evidence.blob("runtime:candidate_import:receipt").digest
            )
            receipt = json.loads(receipt_bytes)
            self.assertEqual(
                index["candidate_import_receipt_digest"],
                sha256_digest(receipt_bytes),
            )
            self.assertEqual(
                receipt["artifact_digest"],
                result.imported_candidate.artifact.artifact_digest,
            )
            self.assertEqual(
                receipt["import_event_digest"],
                workspace.ledger.events(result.discovery_attempt.attempt.attempt_id)[
                    -1
                ].event_id,
            )
            self.assertEqual(
                workspace.derive_attempt_state(
                    result.discovery_attempt.attempt.attempt_id
                ).imported_artifact_digests,
                (result.imported_candidate.artifact.artifact_digest,),
            )

    def test_late_approval_bounds_every_campaign_record(self) -> None:
        result = self.result
        expected = self.approval.approved_at
        self.assertGreater(expected, FIXED_TIMESTAMP)
        self.assertEqual(result.campaign_activation.activated_at, expected)
        runs = (
            result.discovery_attempt,
            result.checker_attempt,
            *(
                stage.attempt_run
                for evidence in result.validation_executions
                for stage in evidence.stage_runs
            ),
        )
        for run in runs:
            self.assertEqual(run.attempt.scheduled_at, expected)
            self.assertEqual(run.telemetry.timestamp, expected)
            self.assertEqual(run.terminal_event.timestamp, expected)
        self.assertTrue(
            all(record.timestamp == expected for record in result.validations)
        )
        self.assertEqual(result.audit.timestamp, expected)
        self.assertTrue(
            all(record.timestamp == expected for record in result.reproductions)
        )
        self.assertTrue(
            all(record.timestamp == expected for record in result.reproduction_executions)
        )
        self.assertEqual(result.closure.timestamp, expected)
        self.assertEqual(result.dossier.generated_at, expected)
        self.assertEqual(result.workspace_evidence.trace_index.created_at, expected)

    def test_offline_verifier_rejects_each_trust_boundary_mutation(self) -> None:
        def mutate_semantics(root: Path) -> None:
            path = root / "referee/package/executable_model.py"
            path.write_bytes(path.read_bytes() + b"\n# semantic drift\n")

        def mutate_activation(root: Path) -> None:
            index = json.loads((root / "validator-trace.json").read_bytes())
            item = next(
                value
                for value in index["records"]
                if value["kind"] == "CampaignActivationRecord"
            )
            path = root / item["path"]
            value = json.loads(path.read_bytes())
            value["activated_at"] = "2026-08-12T23:49:49Z"
            path.write_bytes(canonical_json_bytes(value))

        def mutate_telemetry(root: Path) -> None:
            index = json.loads((root / "validator-trace.json").read_bytes())
            item = next(
                value
                for value in index["records"]
                if value["kind"] == "AttemptTelemetry"
            )
            path = root / item["path"]
            value = json.loads(path.read_bytes())
            value["telemetry"]["random_seed"] = 999
            path.write_bytes(canonical_json_bytes(value))

        def mutate_lean_audit(root: Path) -> None:
            index = json.loads((root / "validator-trace.json").read_bytes())
            audit_blob = next(
                value
                for value in index["blobs"]
                if (root / value["path"]).read_bytes()
                == (
                    b"ProofGraphC5Calibration.not_target : "
                    b"\xc2\xacProofGraphC5Calibration.Target\n"
                    b"'ProofGraphC5Calibration.not_target' does not depend on any axioms\n"
                )
            )
            path = root / audit_blob["path"]
            path.write_bytes(path.read_bytes() + b"spoof\n")

        def mutate_lock_duplicate(root: Path) -> None:
            path = root / "referee/package/validator_implementations.lock.json"
            path.write_bytes(path.read_bytes() + b"\n")

        def add_bundle_input(root: Path) -> None:
            (root / "undeclared-input.bin").write_bytes(b"surplus")

        mutations = {
            "semantic fingerprint": mutate_semantics,
            "activation and timestamp": mutate_activation,
            "telemetry": mutate_telemetry,
            "Lean three-stage evidence": mutate_lean_audit,
            "v2 lock duplicate": mutate_lock_duplicate,
            "exact bundle inputs": add_bundle_input,
        }
        for boundary, mutation in mutations.items():
            with self.subTest(boundary=boundary):
                completed = self._run_mutated_capsule(mutation)
                self.assertEqual(completed.returncode, 1)
                self.assertEqual(completed.stdout, b"")
                failure = json.loads(completed.stderr)
                self.assertIs(failure["accepted"], False)
                self.assertTrue(failure["error"])

    def test_offline_scope_guard_rejects_bounds_null_and_wrong_domain(self) -> None:
        mutations = []
        for field, value in (
            ("maximum_vertex_count", None),
            ("maximum_vertex_count", 5),
        ):
            scope = json.loads(json.dumps(EXPECTED_SCOPE))
            scope["scope_payload"][field] = value
            mutations.append(scope)
        wrong_domain = json.loads(json.dumps(EXPECTED_SCOPE))
        wrong_domain["domain_pack_and_version"] = "proofgraph.graphs@2"
        mutations.append(wrong_domain)
        wrong_minimum = json.loads(json.dumps(EXPECTED_SCOPE))
        wrong_minimum["scope_payload"]["minimum_vertex_count"] = 1
        mutations.append(wrong_minimum)
        for scope in mutations:
            with self.subTest(scope=scope):
                with self.assertRaises(ReplayFailure):
                    require_exact_scope(scope, "mutation")


if __name__ == "__main__":
    unittest.main()
