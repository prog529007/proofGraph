from __future__ import annotations

import ast
import json
from pathlib import Path
import shutil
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
    CampaignTraceIndex,
    CampaignOutcome,
    ClaimStatus,
    ReproductionLevel,
    TrustClassification,
)
from proofgraph.result_identity import (  # noqa: E402
    ClaimResultIdentity,
    derive_claim_result,
)
from proofgraph.runtime import RuntimeWorkspace  # noqa: E402
from proofgraph_ramsey.coverage import (  # noqa: E402
    R33BoundaryCoveragePayload,
    R33BoundaryExactUnionValidator,
    r33_scope_ref,
)
from proofgraph_ramsey.coverage_independent import (  # noqa: E402
    IndependentR33BoundaryExactUnionValidator,
)
from proofgraph_ramsey.domain_pack import DOMAIN_PACK_AND_VERSION  # noqa: E402
from proofgraph_ramsey.scope import (  # noqa: E402
    r33_lower_scope,
    r33_root_scope,
    r33_upper_scope,
)
from tools.run_ramsey_r33_campaign import (  # noqa: E402
    ARTIFACT_CAPABILITIES,
    ASSEMBLY_KIND,
    ASSIGNMENT_KIND,
    CNF_CAPABILITY,
    COVERAGE_INDEPENDENT_CAPABILITY,
    COVERAGE_KIND,
    COVERAGE_PRIMARY_CAPABILITY,
    DIRECT_CAPABILITY,
    FIXED_TIMESTAMP,
    INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
    REFUTATION_KIND,
    SEMANTIC_CAPABILITY,
    STATEMENT_KIND,
    run_ramsey_r33_campaign,
)


PACKAGE = ROOT / "problems" / "ramsey_r33_calibration"


def _test_only_approval(
    *, approved_at: str = "2026-08-12T23:49:48Z"
) -> SemanticLockApproval:
    """Create an unauthenticated in-memory fixture; production never does this."""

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
        approved_by="alternate-valid-reviewer",
        approved_at=approved_at,
    ).with_digest()


class RamseyR33CampaignGateTests(unittest.TestCase):
    def test_preapproval_checks_precede_workspace_creation(self) -> None:
        source = (ROOT / "tools" / "run_ramsey_r33_campaign.py").read_text(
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
        self.assertNotIn("tools.run_graph_c5_campaign", imports)
        self.assertNotIn("tools.issue_semantic_approval", imports)
        self.assertNotIn("SemanticLockApproval(", source)

        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "run_ramsey_r33_campaign"
        )
        body = ast.get_source_segment(source, function)
        assert body is not None
        lock = body.index("check_outputs(ROOT)")
        approval = body.index(
            "load_problem_package(package_path, approval=approval)"
        )
        directory = body.index("workspace_path.mkdir(")
        runtime = body.index("with RuntimeWorkspace(")
        self.assertLess(lock, approval)
        self.assertLess(approval, directory)
        self.assertLess(directory, runtime)

    def test_cli_requires_explicit_approval_without_creating_workspace(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-r33-gate-") as raw:
            workspace = Path(raw) / "campaign"
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "run_ramsey_r33_campaign.py"),
                    "--workspace",
                    str(workspace),
                ],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertFalse(workspace.exists())
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, b"")
        self.assertIn(b"--approval", completed.stderr)

    def test_locked_package_remains_ineligible_without_external_approval(self) -> None:
        pending = load_problem_package(PACKAGE)
        self.assertFalse(pending.eligible_for_search)
        self.assertIsNone(pending.approval)
        self.assertFalse(any(PACKAGE.rglob("*approval*.json")))
        self.assertFalse(any(PACKAGE.rglob("*activation*.json")))


class RamseyR33CampaignEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="proofgraph-r33-e2e-")
        cls.workspace = Path(cls.temporary.name) / "campaign"
        cls.approval = _test_only_approval()
        cls.result = run_ramsey_r33_campaign(
            PACKAGE,
            cls.workspace,
            approval=cls.approval,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _run_mutated_capsule(
        self, role: str, mutation: Callable[[Path], None]
    ) -> subprocess.CompletedProcess[bytes]:
        route = self.result.routes[role]
        with tempfile.TemporaryDirectory(
            prefix=f"proofgraph-r33-{role}-mutation-"
        ) as raw:
            capsule = Path(raw)
            for relative, payload in route.bundle.payloads.items():
                target = capsule / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
            (capsule / "manifest.json").write_bytes(
                canonical_json_bytes(route.bundle.manifest.to_dict())
            )
            mutation(capsule)
            return subprocess.run(
                [sys.executable, "verify_result.py"],
                cwd=capsule,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

    def test_exact_two_leaf_and_root_and_closure(self) -> None:
        result = self.result
        root = result.routes["root"]
        lower = result.routes["lower"]
        upper = result.routes["upper"]
        self.assertIs(result.status, ClaimStatus.PROVED)
        self.assertEqual(result.package.approval, self.approval)
        self.assertEqual(
            result.claims["root"].logical_scope,
            r33_scope_ref(r33_root_scope()),
        )
        self.assertEqual(
            result.claims["lower"].logical_scope,
            r33_scope_ref(r33_lower_scope()),
        )
        self.assertEqual(
            result.claims["upper"].logical_scope,
            r33_scope_ref(r33_upper_scope()),
        )
        self.assertTrue(
            all(
                claim.logical_scope.domain_pack_and_version
                == DOMAIN_PACK_AND_VERSION
                for claim in result.claims.values()
            )
        )

        self.assertEqual(lower.edge.kind, "verified_by")
        self.assertEqual(lower.edge.child_claim_digests, ())
        self.assertEqual(
            lower.edge.evidence_artifact_digests,
            (result.evidence_artifacts["assignment"].artifact_digest,),
        )
        self.assertEqual(upper.edge.kind, "verified_by")
        self.assertEqual(upper.edge.child_claim_digests, ())
        self.assertEqual(
            upper.edge.evidence_artifact_digests,
            (result.evidence_artifacts["refutation"].artifact_digest,),
        )
        self.assertEqual(root.edge.kind, "decomposes_into")
        self.assertEqual(
            root.edge.child_claim_digests,
            (
                result.claims["lower"].claim_digest,
                result.claims["upper"].claim_digest,
            ),
        )
        self.assertEqual(
            root.edge.assembly_artifact_digest,
            result.assembly_artifact.artifact_digest,
        )
        self.assertEqual(
            root.edge.coverage_obligation_digest,
            result.coverage_artifact.artifact_digest,
        )
        self.assertEqual(
            root.dependency.child_closure_digests,
            tuple(sorted((lower.closure.digest, upper.closure.digest))),
        )
        self.assertEqual(
            root.dependency.claim_digests,
            tuple(
                sorted(claim.claim_digest for claim in result.claims.values())
            ),
        )
        self.assertEqual(root.dependency.edge_digests, (root.edge.edge_digest,))
        expected_root_artifacts = tuple(
            sorted(
                (
                    *(artifact.artifact_digest for artifact in result.statements.values()),
                    result.assembly_artifact.artifact_digest,
                    result.coverage_artifact.artifact_digest,
                )
            )
        )
        self.assertEqual(root.dependency.artifact_digests, expected_root_artifacts)
        self.assertEqual(len(root.dependency.artifact_digests), 5)
        self.assertNotIn(
            result.evidence_artifacts["assignment"].artifact_digest,
            root.dependency.artifact_digests,
        )
        self.assertNotIn(
            result.evidence_artifacts["refutation"].artifact_digest,
            root.dependency.artifact_digests,
        )
        self.assertEqual(
            len({route.route_subject.digest for route in result.routes.values()}),
            3,
        )
        for role, route in result.routes.items():
            self.assertIs(route.route_subject.derived_status, ClaimStatus.PROVED)
            self.assertEqual(
                route.route_subject.claim_digest, result.claims[role].claim_digest
            )
            result.repository.require_eligible(route.closure)
            semantic_result = result.claim_results[role]
            self.assertIs(type(semantic_result), ClaimResultIdentity)
            self.assertEqual(
                semantic_result.claim_digest,
                result.claims[role].claim_digest,
            )
            self.assertEqual(
                semantic_result.logical_scope,
                result.claims[role].logical_scope,
            )
            self.assertIs(semantic_result.derived_status, ClaimStatus.PROVED)
            self.assertEqual(
                derive_claim_result(route.closure.digest, result.repository),
                semantic_result,
            )

    def test_exact_artifacts_and_dual_coverage_replay(self) -> None:
        result = self.result
        self.assertEqual(
            {artifact.kind for artifact in result.statements.values()},
            {STATEMENT_KIND},
        )
        self.assertEqual(result.assembly_artifact.kind, ASSEMBLY_KIND)
        self.assertEqual(result.coverage_artifact.kind, COVERAGE_KIND)
        self.assertEqual(
            result.evidence_artifacts["assignment"].kind, ASSIGNMENT_KIND
        )
        self.assertEqual(
            result.evidence_artifacts["refutation"].kind, REFUTATION_KIND
        )
        parsed = R33BoundaryCoveragePayload.from_bytes(result.coverage_payload)
        self.assertEqual(parsed.to_bytes(), result.coverage_payload)
        composite = json.loads(result.coverage_composite)
        self.assertEqual(composite["schema_version"], 1)
        self.assertEqual(composite["payload"], parsed.to_dict())
        self.assertEqual(
            composite["obligation"], result.coverage_obligation.to_dict()
        )
        self.assertEqual(
            composite["certificate"], result.coverage_certificate.to_dict()
        )
        entries = {
            entry.capability: entry
            for entry in result.package.validator_registry.validator_entries
        }
        primary = R33BoundaryExactUnionValidator(
            entries[COVERAGE_PRIMARY_CAPABILITY].validator_digest
        ).validate(
            result.coverage_obligation,
            result.coverage_certificate,
            result.coverage_payload,
        )
        independent = IndependentR33BoundaryExactUnionValidator(
            entries[COVERAGE_INDEPENDENT_CAPABILITY].validator_digest
        ).validate(
            result.coverage_obligation,
            result.coverage_certificate,
            result.coverage_payload,
        )
        self.assertTrue(primary.accepted)
        self.assertTrue(independent.accepted)

    def test_exact_sixteen_locked_validation_workflows(self) -> None:
        result = self.result
        capability_by_validator = {
            entry.validator_digest: entry.capability
            for entry in result.package.validator_registry.validator_entries
        }
        artifact_capabilities: dict[str, set[str]] = {}
        stage_shapes: dict[str, set[tuple[str, ...]]] = {}
        for execution in result.validation_executions:
            capability = capability_by_validator[
                execution.validation.validator_digest
            ]
            artifact_capabilities.setdefault(
                execution.validation.artifact_digest, set()
            ).add(capability)
            stage_shapes.setdefault(capability, set()).add(
                tuple(receipt.stage for receipt in execution.receipts)
            )
            self.assertEqual(
                {
                    receipt.digest
                    for receipt in result.validation_execution_snapshot.executions_for(
                        execution.validation.digest
                    )
                },
                {receipt.digest for receipt in execution.receipts},
            )
        self.assertEqual(len(result.validation_executions), 16)
        self.assertEqual(
            set().union(*artifact_capabilities.values()), set(ARTIFACT_CAPABILITIES)
        )
        for artifact in (*result.statements.values(), result.assembly_artifact):
            self.assertEqual(
                artifact_capabilities[artifact.artifact_digest],
                {SEMANTIC_CAPABILITY, LEAN_CAPABILITY},
            )
        for artifact in result.evidence_artifacts.values():
            self.assertEqual(
                artifact_capabilities[artifact.artifact_digest],
                {DIRECT_CAPABILITY, CNF_CAPABILITY, INDEPENDENT_CAPABILITY},
            )
        self.assertEqual(
            artifact_capabilities[result.coverage_artifact.artifact_digest],
            {COVERAGE_PRIMARY_CAPABILITY, COVERAGE_INDEPENDENT_CAPABILITY},
        )
        self.assertEqual(
            stage_shapes[LEAN_CAPABILITY],
            {("lean_build", "lean_audit", "artifact_binding")},
        )
        for capability in set(ARTIFACT_CAPABILITIES) - {LEAN_CAPABILITY}:
            self.assertEqual(stage_shapes[capability], {("artifact_binding",)})
        entries = {
            entry.capability: entry
            for entry in result.package.validator_registry.validator_entries
        }
        self.assertNotEqual(
            entries[DIRECT_CAPABILITY].implementation_digest,
            entries[INDEPENDENT_CAPABILITY].implementation_digest,
        )
        self.assertNotEqual(
            entries[COVERAGE_PRIMARY_CAPABILITY].implementation_digest,
            entries[COVERAGE_INDEPENDENT_CAPABILITY].implementation_digest,
        )

    def test_three_distinct_capsules_each_replay_result_and_build(self) -> None:
        result = self.result
        self.assertEqual(
            len({route.bundle.bundle_digest for route in result.routes.values()}),
            3,
        )
        levels = {
            ReproductionLevel.RESULT_VERIFICATION,
            ReproductionLevel.BUILD_REPRODUCTION,
        }
        for role, route in result.routes.items():
            with self.subTest(role=role):
                self.assertEqual(set(route.bundle_runs), levels)
                self.assertEqual(
                    route.bundle.manifest.subject_digest,
                    route.route_subject.digest,
                )
                self.assertEqual(
                    json.loads(route.bundle.payloads["route-role.json"])["role"],
                    role,
                )
                graph = json.loads(route.bundle.payloads["graph/index.json"])
                self.assertEqual(graph["route_role"], role)
                self.assertEqual(
                    set(graph["prior_routes"]),
                    {"lower", "upper"} if role == "root" else set(),
                )
                for level in levels:
                    issuance = route.bundle_runs[level]
                    self.assertEqual(issuance.execution_record.exit_status, "succeeded")
                    self.assertEqual(issuance.execution_record.exit_code, 0)
                    self.assertEqual(issuance.reproduction_record.result, "passed")
                    self.assertEqual(
                        result.reproduction_execution_snapshot.lookup(
                            issuance.reproduction_record.digest
                        ),
                        issuance.execution_record,
                    )
                build = route.bundle_runs[ReproductionLevel.BUILD_REPRODUCTION]
                self.assertEqual(build.stdout, b"")
                self.assertEqual(build.stderr, b"")
                report = json.loads(
                    route.bundle_runs[
                        ReproductionLevel.RESULT_VERIFICATION
                    ].stdout
                )
                self.assertIs(report["accepted"], True)
                self.assertEqual(report["route_role"], role)
                self.assertEqual(
                    report["route_subject_digest"], route.route_subject.digest
                )

    def test_runtime_attempts_chronology_and_durable_reopen(self) -> None:
        result = self.result
        expected_timestamp = self.approval.approved_at
        self.assertGreater(expected_timestamp, FIXED_TIMESTAMP)
        self.assertEqual(result.campaign_activation.activated_at, expected_timestamp)
        nonvalidator_runs = tuple(
            run
            for discovery in result.discoveries.values()
            for run in (discovery.run, discovery.checker_run)
        )
        validator_runs = tuple(
            stage.attempt_run
            for execution in result.validation_executions
            for stage in execution.stage_runs
        )
        for run in (*nonvalidator_runs, *validator_runs):
            self.assertEqual(run.attempt.scheduled_at, expected_timestamp)
            self.assertEqual(run.telemetry.timestamp, expected_timestamp)
            self.assertEqual(run.terminal_event.timestamp, expected_timestamp)
        for route in result.routes.values():
            self.assertEqual(route.audit.timestamp, expected_timestamp)
            self.assertEqual(route.closure.timestamp, expected_timestamp)
            self.assertTrue(
                all(
                    item.timestamp == expected_timestamp
                    for item in route.reproductions
                )
            )
            self.assertTrue(
                all(
                    item.timestamp == expected_timestamp
                    for item in route.reproduction_executions
                )
            )
        self.assertEqual(result.dossier.generated_at, expected_timestamp)
        self.assertEqual(
            result.workspace_evidence.trace_index.created_at, expected_timestamp
        )

        result.workspace_evidence.reverify()
        with RuntimeWorkspace(result.workspace_evidence.runtime_root) as workspace:
            workspace.validate_integrity()
            blob_labels = {
                item.label
                for item in result.workspace_evidence.trace_index.blob_refs
            }
            record_labels = {
                item.label
                for item in result.workspace_evidence.trace_index.record_refs
            }
            for role, semantic_result in result.claim_results.items():
                label = f"claim_result:{role}"
                self.assertIn(label, blob_labels)
                self.assertNotIn(label, record_labels)
                payload = workspace.storage.get_bytes(
                    result.workspace_evidence.blob(label).digest
                )
                self.assertEqual(
                    ClaimResultIdentity.from_dict(json.loads(payload)),
                    semantic_result,
                )
                self.assertEqual(
                    payload,
                    canonical_json_bytes(semantic_result.to_dict()),
                )
                with self.assertRaisesRegex(
                    TypeError,
                    "unsupported durable typed record",
                ):
                    workspace.load_typed_record(
                        semantic_result.digest,
                        expected_type=ClaimResultIdentity,
                    )
            for role, discovery in result.discoveries.items():
                for attempt_role, event_types in (
                    (
                        "discovery",
                        ("started", "succeeded", "candidate_imported"),
                    ),
                    ("checker", ("started", "succeeded")),
                ):
                    prefix = f"runtime:{role}:{attempt_role}"
                    for record_role in (
                        "attempt",
                        "node_spec",
                        "configuration",
                        "environment",
                        "telemetry",
                    ):
                        self.assertIn(
                            f"{prefix}:record:{record_role}", blob_labels
                        )
                    for sequence, event_type in enumerate(event_types):
                        self.assertIn(
                            f"{prefix}:event:{sequence:02d}:{event_type}",
                            blob_labels,
                        )
                    self.assertIn(f"{prefix}:execution:stdout", blob_labels)
                    self.assertIn(f"{prefix}:execution:stderr", blob_labels)
                for import_role in (
                    "receipt",
                    "artifact_envelope",
                    "payload",
                ):
                    self.assertIn(
                        f"runtime:{role}:candidate_import:{import_role}",
                        blob_labels,
                    )
                producer_events = workspace.ledger.events(
                    discovery.run.attempt.attempt_id
                )
                checker_events = workspace.ledger.events(
                    discovery.checker_run.attempt.attempt_id
                )
                self.assertEqual(
                    tuple(item.event_type for item in producer_events),
                    ("started", "succeeded", "candidate_imported"),
                )
                self.assertEqual(
                    tuple(item.event_type for item in checker_events),
                    ("started", "succeeded"),
                )
                self.assertEqual(
                    workspace.derive_attempt_state(
                        discovery.run.attempt.attempt_id
                    ).imported_artifact_digests,
                    (result.evidence_artifacts[
                        "assignment" if role == "lower" else "refutation"
                    ].artifact_digest,),
                )
            for role, route in result.routes.items():
                self.assertEqual(
                    workspace.storage.get_bytes(
                        result.workspace_evidence.blob(
                            f"reproduction_bundle:{role}"
                        ).digest
                    ),
                    route.bundle.archive_bytes,
                )
            trace_contract = json.loads(
                workspace.storage.get_bytes(
                    result.workspace_evidence.blob(
                        "runtime:attempt_trace_index"
                    ).digest
                )
            )
            self.assertIs(trace_contract["proof_authority"], False)
            self.assertIs(trace_contract["replayed_by_result_capsule"], False)
            self.assertEqual(set(trace_contract["attempts"]), {"lower", "upper"})
            self.assertEqual(
                set(trace_contract["candidate_imports"]), {"lower", "upper"}
            )
            referenced_labels: set[str] = set()

            def collect_labels(value: object) -> None:
                if isinstance(value, dict):
                    for key, item in value.items():
                        if key.endswith("label"):
                            self.assertIsInstance(item, str)
                            referenced_labels.add(item)
                        collect_labels(item)
                elif isinstance(value, list):
                    for item in value:
                        collect_labels(item)

            collect_labels(trace_contract)
            self.assertTrue(referenced_labels)
            self.assertLessEqual(referenced_labels, blob_labels)
            for label in referenced_labels:
                reference = result.workspace_evidence.blob(label)
                self.assertEqual(
                    sha256_digest(workspace.storage.get_bytes(reference.digest)),
                    reference.digest,
                )

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-r33-runtime-copy-"
        ) as raw:
            copied_root = Path(raw) / "runtime"
            shutil.copytree(result.workspace_evidence.runtime_root, copied_root)
            with RuntimeWorkspace(copied_root) as copied:
                copied.validate_integrity()
                copied_trace = copied.load_typed_record(
                    result.workspace_evidence.trace_index.digest,
                    expected_type=CampaignTraceIndex,
                )
                self.assertEqual(
                    copied_trace, result.workspace_evidence.trace_index
                )
                for reference in copied_trace.blob_refs:
                    self.assertEqual(
                        sha256_digest(copied.storage.get_bytes(reference.digest)),
                        reference.digest,
                    )

    def test_semantic_result_is_stable_across_run_specific_traces(self) -> None:
        first = self.result
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-r33-semantic-result-second-"
        ) as raw:
            second = run_ramsey_r33_campaign(
                PACKAGE,
                Path(raw) / "campaign",
                approval=self.approval,
            )

            self.assertIs(first.status, ClaimStatus.PROVED)
            self.assertIs(second.status, ClaimStatus.PROVED)
            self.assertEqual(first.campaign_activation, second.campaign_activation)
            self.assertEqual(first.claims, second.claims)
            self.assertEqual(first.claim_results, second.claim_results)
            for role in ("lower", "upper", "root"):
                first.repository.require_eligible(first.routes[role].closure)
                second.repository.require_eligible(second.routes[role].closure)
                self.assertEqual(
                    derive_claim_result(
                        second.routes[role].closure,
                        second.repository,
                    ),
                    first.claim_results[role],
                )

            first_wall_times = tuple(
                stage.attempt_run.execution.wall_time_seconds
                for execution in first.validation_executions
                for stage in execution.stage_runs
            )
            second_wall_times = tuple(
                stage.attempt_run.execution.wall_time_seconds
                for execution in second.validation_executions
                for stage in execution.stage_runs
            )
            self.assertEqual(len(first_wall_times), len(second_wall_times))
            self.assertTrue(first_wall_times)
            self.assertTrue(all(value >= 0 for value in first_wall_times))
            self.assertTrue(all(value >= 0 for value in second_wall_times))
            if first_wall_times != second_wall_times:
                self.assertNotEqual(
                    first.routes["root"].closure.digest,
                    second.routes["root"].closure.digest,
                )
                self.assertNotEqual(first.dossier.digest, second.dossier.digest)
                self.assertNotEqual(
                    first.workspace_evidence.trace_index.digest,
                    second.workspace_evidence.trace_index.digest,
                )
                self.assertTrue(
                    any(
                        first.routes[role].bundle.bundle_digest
                        != second.routes[role].bundle.bundle_digest
                        for role in ("lower", "upper", "root")
                    )
                )

            with RuntimeWorkspace(second.workspace_evidence.runtime_root) as workspace:
                workspace.validate_integrity()
                for role, semantic_result in second.claim_results.items():
                    reference = second.workspace_evidence.blob(
                        f"claim_result:{role}"
                    )
                    self.assertEqual(
                        workspace.storage.get_bytes(reference.digest),
                        canonical_json_bytes(semantic_result.to_dict()),
                    )

    def test_dossier_preserves_status_trust_audit_and_replay_axes(self) -> None:
        dossier = self.result.dossier
        self.assertIs(dossier.outcome, CampaignOutcome.PROVED)
        self.assertIs(dossier.root.status, ClaimStatus.PROVED)
        self.assertIs(
            dossier.root.trust_classification,
            TrustClassification.EXTERNAL_CHECKED,
        )
        self.assertIs(dossier.root.audit_status, AuditStatus.AUDITED)
        self.assertEqual(
            dossier.root.reproduction_levels,
            (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            ),
        )
        self.assertEqual(len(dossier.accepted_descendants), 2)
        self.assertEqual(
            set(dossier.reportable_descendant_digests),
            {
                self.result.claims["lower"].claim_digest,
                self.result.claims["upper"].claim_digest,
            },
        )

    def test_offline_verifier_rejects_mutations_at_route_boundaries(self) -> None:
        def mutate_activation(root: Path) -> None:
            path = root / "campaign-activation.json"
            value = json.loads(path.read_bytes())
            value["activated_at"] = "2026-08-12T23:49:49Z"
            path.write_bytes(canonical_json_bytes(value))

        def mutate_scope(root: Path) -> None:
            path = root / "claim.json"
            value = json.loads(path.read_bytes())
            value["logical_scope"]["scope_payload"]["obligations"] = [
                "k6_upper_boundary"
            ]
            path.write_bytes(canonical_json_bytes(value))

        def mutate_coverage(root: Path) -> None:
            path = root / "coverage-composite.json"
            value = json.loads(path.read_bytes())
            value["payload"]["child_obligation_sets"].reverse()
            path.write_bytes(canonical_json_bytes(value))

        def mutate_child_closure(root: Path) -> None:
            path = root / "graph/prior-routes/lower/closure.json"
            value = json.loads(path.read_bytes())
            value["derived_status"] = "disproved"
            path.write_bytes(canonical_json_bytes(value))

        def add_surplus(root: Path) -> None:
            (root / "undeclared-input.bin").write_bytes(b"surplus")

        mutations = {
            "approval-bound activation": ("lower", mutate_activation),
            "exact child scope": ("lower", mutate_scope),
            "coverage exact union": ("root", mutate_coverage),
            "child closure polarity": ("root", mutate_child_closure),
            "exact bundle inputs": ("upper", add_surplus),
        }
        for boundary, (role, mutation) in mutations.items():
            with self.subTest(boundary=boundary):
                completed = self._run_mutated_capsule(role, mutation)
                self.assertEqual(completed.returncode, 1)
                self.assertEqual(completed.stdout, b"")
                failure = json.loads(completed.stderr)
                self.assertIs(failure["accepted"], False)
                self.assertTrue(failure["error"])


if __name__ == "__main__":
    unittest.main()
