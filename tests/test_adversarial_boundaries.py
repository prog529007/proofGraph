from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, replace
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from proofgraph.bundle import (
    BundleCommand,
    BundleExecutionError,
    BundleExtractionError,
    BundleFile,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    build_bundle,
    bundle_digest,
    current_platform_constraints,
    extract_bundle,
    run_bundle_command,
    verify_bundle,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.cli import main as cli_main
from proofgraph.closure import ClosureRepository
from proofgraph.errors import ClosureError, IsolationError, PolicyError
from proofgraph.executor import LocalExecutor
from proofgraph.graph import ClaimGraph, DependencyClosure
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.ledger import LedgerIntegrityError, SQLiteLedger
from proofgraph.manifest import (
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
)
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    ArtifactValidationRequirement,
    AttemptEvent,
    AttemptRecord,
    AuditRecord,
    AuditStatus,
    CampaignSpec,
    Claim,
    ClaimStatus,
    ClosureRecord,
    ClosureRouteSubject,
    EvidenceEdge,
    NativeDecidePolicy,
    NodeSpec,
    ProblemManifest,
    ReproducerEntry,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    TrustClassification,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorExecutionRecord,
    ValidatorInputBinding,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorStorageClass,
    ValidatorWorkflowSpec,
)
from proofgraph.policy import (
    compare_acceptance_policies,
    require_artifact_validations,
    require_reproduction_eligible,
)
from proofgraph.reproduction import (
    ReproductionExecutionSnapshot,
    run_and_issue_reproduction,
)
from proofgraph.runtime import (
    CandidateImportError,
    RuntimeReferenceError,
    RuntimeWorkspace,
    TelemetryContext,
    ValidationExecutionSnapshot,
)
from proofgraph.storage import (
    BlobNotFound,
    FilesystemContentAddressedStore,
    StorageError,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def scope(label: str) -> ScopeRef:
    return ScopeRef(
        domain_pack_and_version="adversarial@1",
        normalized_scope_digest=digest(f"scope:{label}"),
        scope_payload={"label": label},
    )


def artifact(label: str, kind: str, logical_scope: ScopeRef) -> Artifact:
    return Artifact(
        payload_digest=digest(f"payload:{label}"),
        kind=kind,
        problem_version="adversarial-problem@1",
        domain_pack_and_version="adversarial@1",
        logical_scope=logical_scope,
        producer_attempt=f"attempt:{label}",
        parent_artifact_digests=(),
        declared_trust_requirements={"minimum": "external_checked"},
        provenance={"fixture": label},
        media_type="application/octet-stream",
    ).with_digest()


def node_spec(*, deterministic: bool = True) -> NodeSpec:
    return NodeSpec(
        id="adversarial-node",
        version="1",
        implementation_digest=digest("node-implementation"),
        domain_pack_and_version="adversarial@1",
        input_types=(),
        output_types=("tests/Candidate@1",),
        deterministic=deterministic,
        resource_limits={
            "memory_bytes": 128 * 1024 * 1024,
            "process_limit": 1,
            "wall_seconds": 2,
        },
        network_policy={"mode": "forbidden"},
        required_validation_capabilities=("candidate.validate",),
        retry_policy={"max_attempts": 1},
        toolchain_digest=digest("node-toolchain"),
    )


def persist_campaign_activation(
    workspace: RuntimeWorkspace, campaign_id: str
) -> tuple[CampaignSpec, str]:
    registry = ValidatorRegistry(
        validator_entries=(), reproducer_entries=()
    ).with_digest()
    policy = AcceptancePolicy(
        version="adversarial-runtime-policy-v1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(),
        minimum_trust_classification=TrustClassification.UNVERIFIED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.19.0",
        mathlib_revision="not-used",
        result_verification_required=False,
        build_reproduction_required=False,
        independent_second_check_required=False,
    ).with_digest()
    semantic_fingerprint = digest(f"semantic:{campaign_id}")
    manifest = ProblemManifest(
        id="adversarial.runtime.problem",
        version="adversarial-problem@1",
        source={"citation": "adversarial fixture"},
        parameters={},
        formal_target={
            "theorem": "Adversarial.target",
            "specification_hash": semantic_fingerprint,
        },
        acceptance_policy_digest=policy.digest,
        models={},
        symmetries=(),
    )
    approval = SemanticLockApproval(
        type=SEMANTIC_APPROVAL_TYPE,
        decision=SEMANTIC_APPROVAL_DECISION,
        problem_id=manifest.id,
        problem_version=manifest.version,
        semantic_fingerprint=semantic_fingerprint,
        acceptance_policy_digest=policy.digest,
        validator_registry_digest=registry.digest,
        approved_by="adversarial-test-fixture",
        approved_at="2026-08-11T00:00:00Z",
    ).with_digest()
    campaign = CampaignSpec(
        campaign_id=campaign_id,
        version="adversarial-runtime-v1",
        problem_version=manifest.version,
        root_claim={"claim_digest": digest("runtime-claim")},
        knowledge_snapshot={"semantic_fingerprint": semantic_fingerprint},
        budget={"attempts": 10},
        stop_policy={"on_root_closure": True},
        acceptance_policy_digest=policy.digest,
        tool_and_model_policy={"models": []},
        network_policy={"mode": "forbidden"},
        human_approval_policy={"approval_digest": approval.digest},
        publication_policy={"release": False},
    ).with_digest()
    comparison = compare_acceptance_policies(policy, policy)
    workspace.persist_typed_record(registry)
    workspace.persist_typed_record(policy)
    manifest_digest = workspace.persist_typed_record(manifest)
    workspace.persist_typed_record(approval)
    workspace.persist_typed_record(campaign)
    workspace.persist_typed_record(comparison)
    activation = workspace.activate_campaign(
        campaign_spec_digest=campaign.digest,
        problem_manifest_digest=manifest_digest,
        semantic_approval_digest=approval.digest,
        policy_comparison_digest=comparison.digest,
        activated_at="2026-08-11T00:00:01Z",
    )
    return campaign, activation.digest


def telemetry_context() -> TelemetryContext:
    return TelemetryContext(
        problem_version="adversarial-problem@1",
        claim_digest=digest("runtime-claim"),
        problem_features={"vertices": 4},
        problem_feature_extractor_digest=digest("runtime-problem-features"),
        claim_features={"kind": "search"},
        claim_feature_extractor_digest=digest("runtime-claim-features"),
        representation_ids=("adjacency-bits",),
        strategy_id="adversarial-boundary",
        scheduler_policy_digest=digest("runtime-scheduler"),
        candidate_action_digests=(digest("runtime-action"),),
        selected_action_digest=digest("runtime-action"),
        selection_probability=1.0,
        budget_state_before={"remaining": 1},
        budget_state_after={"remaining": 0},
        tool_and_model_versions={"executor": "adversarial/1"},
        validator_digest=digest("runtime-validator"),
        random_seed=0,
        diagnostic_class="none",
        diagnostic_classifier_digest=digest("runtime-diagnostic-classifier"),
        coverage_delta={"new": 0},
        reused_artifacts=(),
        human_interventions=(),
        token_cost=0,
        compute_cost=0.0,
        peak_memory_bytes=2048,
    )


class RuntimeOutputExecutor:
    interface_version = "adversarial.runtime-executor/1"

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        output = request.output_directory / "candidate.bin"
        output.write_bytes(b"runtime candidate")
        return ExecutionResult(
            exit_code=0,
            exit_status="succeeded",
            stdout=b"runtime stdout\n",
            stderr=b"runtime stderr\n",
            wall_time_seconds=0.125,
            timed_out=False,
            peak_memory_bytes=1024,
            isolation_backend="adversarial-runtime/1",
            output_paths=(output,),
        )


def invoke_cli(arguments: list[str]) -> tuple[int, dict[str, object] | None, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        exit_code = cli_main(arguments)
    output = stdout.getvalue()
    parsed = json.loads(output) if output else None
    if parsed is not None:
        assert isinstance(parsed, dict)
        assert output == canonical_json_bytes(parsed).decode("utf-8") + "\n"
    return exit_code, parsed, stderr.getvalue()


class CanonicalPersistenceBoundaryTests(unittest.TestCase):
    def test_nonfinite_and_duplicate_json_never_cross_ledger_or_runtime(self) -> None:
        hostile_envelopes = (
            b'{"schema_version":1,"value":NaN}',
            b'{"schema_version":1,"value":1,"value":1}',
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with SQLiteLedger(root / "standalone.sqlite3") as ledger:
                for envelope in hostile_envelopes:
                    with self.subTest(boundary="ledger", envelope=envelope):
                        with self.assertRaises(LedgerIntegrityError):
                            ledger.append_record("HostileRecord", envelope)
                self.assertEqual(ledger.records(), ())

            with RuntimeWorkspace(root / "runtime") as workspace:
                for envelope in hostile_envelopes:
                    with self.subTest(boundary="runtime", envelope=envelope):
                        with self.assertRaises(CandidateImportError) as raised:
                            workspace.import_candidate(envelope, b"candidate")
                        self.assertEqual(
                            workspace.storage.get_quarantined(
                                raised.exception.quarantined_envelope_digest
                            ),
                            envelope,
                        )
                self.assertEqual(workspace.ledger.records(kind="Artifact"), ())

    def test_embedded_identity_and_envelope_digest_cannot_be_substituted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = FilesystemContentAddressedStore(root / "store")
            logical_scope = scope("identity")
            claim = Claim(
                problem_version="adversarial-problem@1",
                kind="Goal",
                statement_artifact_digest=digest("statement"),
                logical_scope=logical_scope,
            ).with_digest()
            envelope = canonical_json_bytes(claim.to_dict())
            envelope_digest = store.put(envelope)

            with SQLiteLedger(root / "ledger.sqlite3") as ledger:
                record = ledger.append_record(
                    "Claim", envelope, identity_field="claim_digest"
                )
                self.assertEqual(record.content_id, claim.claim_digest)
                self.assertEqual(record.envelope_digest, envelope_digest)
                self.assertNotEqual(record.content_id, record.envelope_digest)
                with self.assertRaises(KeyError):
                    ledger.get_record(envelope_digest)
                with self.assertRaises(LedgerIntegrityError):
                    ledger.append_record(
                        "Claim",
                        envelope,
                        identity_field="claim_digest",
                        expected_id=envelope_digest,
                    )
            with self.assertRaises(BlobNotFound):
                store.get(claim.claim_digest)
            self.assertEqual(store.get(envelope_digest), envelope)


class StorageRuntimeBoundaryTests(unittest.TestCase):
    @staticmethod
    def blob_path(workspace: RuntimeWorkspace, content_id: str) -> Path:
        hexadecimal = content_id.removeprefix("sha256:")
        return (
            workspace.storage.layout.objects
            / hexadecimal[:2]
            / hexadecimal[2:]
        )

    @staticmethod
    def quarantine_path(workspace: RuntimeWorkspace, content_id: str) -> Path:
        hexadecimal = content_id.removeprefix("sha256:")
        return (
            workspace.storage.layout.quarantine
            / hexadecimal[:2]
            / hexadecimal[2:]
        )

    @staticmethod
    def schedule_runtime_attempt(
        workspace: RuntimeWorkspace,
        attempt_id: str,
        *,
        campaign_id: str = "runtime-campaign",
    ) -> AttemptRecord:
        campaign, activation_digest = persist_campaign_activation(
            workspace, campaign_id
        )
        return workspace.schedule_attempt(
            attempt_id=attempt_id,
            campaign_id=campaign_id,
            campaign_activation_digest=activation_digest,
            node_spec=node_spec(deterministic=False),
            configuration={"command": ["runtime-boundary-executor"]},
            environment={"MODE": "adversarial"},
        )

    def test_runtime_integrity_rejects_cas_symlink_swap_and_tamper(self) -> None:
        mutations = ("symlink", "swap", "tamper")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                with RuntimeWorkspace(root / "workspace") as workspace:
                    primary = workspace.persist_configuration(
                        {
                            "command": ["python3", "-c", "print('primary')"],
                            "label": "primary",
                            "mutation": mutation,
                        }
                    )
                    secondary = workspace.persist_configuration(
                        {
                            "command": ["python3", "-c", "print('secondary')"],
                            "label": "secondary",
                            "mutation": mutation,
                        }
                    )
                    workspace.validate_integrity()
                    primary_path = self.blob_path(workspace, primary)
                    secondary_path = self.blob_path(workspace, secondary)
                    if mutation == "tamper":
                        primary_path.write_bytes(b"out-of-band tamper")
                    elif mutation == "swap":
                        primary_bytes = primary_path.read_bytes()
                        secondary_bytes = secondary_path.read_bytes()
                        primary_path.write_bytes(secondary_bytes)
                        secondary_path.write_bytes(primary_bytes)
                    else:
                        original = primary_path.read_bytes()
                        outside = root / "outside-envelope.json"
                        outside.write_bytes(original)
                        primary_path.unlink()
                        try:
                            primary_path.symlink_to(outside)
                        except (NotImplementedError, OSError) as exc:
                            self.skipTest(f"symlinks unavailable: {exc}")
                    with self.assertRaises(StorageError):
                        workspace.validate_integrity()

    def test_cli_audit_revalidates_runtime_mirrored_record_envelopes(self) -> None:
        """CLI audit shares the runtime's mandatory envelope-mirror invariant."""

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "workspace"
            with RuntimeWorkspace(root) as workspace:
                record_id = workspace.persist_configuration(
                    {"command": ["python3", "-c", "print('record')"]}
                )
                record = workspace.ledger.get_record(record_id)
                mirrored_path = self.blob_path(workspace, record.envelope_digest)
                mirrored_path.write_bytes(b"tampered mirrored envelope")

            code, _, _ = invoke_cli(["workspace", "audit", str(root)])
            self.assertEqual(code, 3)

    def test_runtime_integrity_revalidates_every_noncache_event_blob(self) -> None:
        mutations = ("delete-output", "tamper-diagnostic")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                with RuntimeWorkspace(Path(temporary) / "workspace") as workspace:
                    attempt = self.schedule_runtime_attempt(
                        workspace, f"attempt-{mutation}"
                    )
                    run = workspace.run_attempt(
                        attempt.attempt_id,
                        RuntimeOutputExecutor(),
                        telemetry_context(),
                    )
                    self.assertEqual(
                        workspace.ledger.records(kind="ExecutionCacheEntry"), ()
                    )
                    workspace.validate_integrity()
                    if mutation == "delete-output":
                        target = self.quarantine_path(
                            workspace, run.quarantined_output_digests[0]
                        )
                        target.unlink()
                    else:
                        target = self.quarantine_path(
                            workspace, run.quarantined_stderr_digest
                        )
                        target.write_bytes(b"tampered terminal diagnostic")
                    with self.assertRaisesRegex(
                        RuntimeReferenceError, "quarantine blob"
                    ):
                        workspace.validate_integrity()

    def test_runtime_integrity_rejects_dangling_import_and_telemetry_refs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with RuntimeWorkspace(Path(temporary) / "missing-import") as workspace:
                attempt = self.schedule_runtime_attempt(
                    workspace, "attempt-missing-import"
                )
                workspace._append_event(
                    attempt.attempt_id,
                    "candidate_imported",
                    imported_artifact_digests=(digest("missing-artifact"),),
                )
                with self.assertRaisesRegex(
                    RuntimeReferenceError, "Artifact"
                ):
                    workspace.validate_integrity()

            with RuntimeWorkspace(Path(temporary) / "missing-telemetry") as workspace:
                attempt = self.schedule_runtime_attempt(
                    workspace, "attempt-missing-telemetry"
                )
                workspace.begin_attempt(attempt.attempt_id)
                stdout_digest = workspace.storage.quarantine_bytes(
                    b"stdout", reason="adversarial stdout"
                )
                stderr_digest = workspace.storage.quarantine_bytes(
                    b"stderr", reason="adversarial stderr"
                )
                workspace._append_event(
                    attempt.attempt_id,
                    "succeeded",
                    exit_status="succeeded",
                    output_blob_digests=(),
                    diagnostic_blob_digests=(stdout_digest, stderr_digest),
                    resource_usage={
                        "cache_hit": False,
                        "exit_code": 0,
                        "isolation_backend": "adversarial-runtime/1",
                        "peak_memory_bytes": 0,
                        "telemetry_record_digest": digest("missing-telemetry"),
                        "timed_out": False,
                        "wall_time_seconds": 0.0,
                    },
                )
                with self.assertRaisesRegex(
                    RuntimeReferenceError, "telemetry record"
                ):
                    workspace.validate_integrity()

    def test_runtime_integrity_binds_imports_to_their_producer_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with RuntimeWorkspace(Path(temporary) / "workspace") as workspace:
                producer = self.schedule_runtime_attempt(
                    workspace, "attempt-actual-producer"
                )
                importer = self.schedule_runtime_attempt(
                    workspace, "attempt-substituted-producer"
                )
                payload = b"cross-attempt artifact"
                payload_digest = workspace.storage.put(payload)
                imported = Artifact(
                    payload_digest=payload_digest,
                    kind="tests/Candidate@1",
                    problem_version="adversarial-problem@1",
                    domain_pack_and_version="adversarial@1",
                    producer_attempt=producer.attempt_id,
                    parent_artifact_digests=(),
                    declared_trust_requirements={},
                    provenance={"fixture": "cross-attempt"},
                    media_type="application/octet-stream",
                ).with_digest()
                workspace._persist_schema_record(
                    "Artifact",
                    canonical_json_bytes(imported.to_dict()),
                    identity_field="artifact_digest",
                    expected_id=imported.artifact_digest,
                )
                workspace._append_event(
                    importer.attempt_id,
                    "candidate_imported",
                    imported_artifact_digests=(imported.artifact_digest,),
                )
                with self.assertRaisesRegex(
                    RuntimeReferenceError, "producer_attempt"
                ):
                    workspace.validate_integrity()

    def test_runtime_integrity_rejects_terminal_telemetry_substitution(self) -> None:
        mutations = {
            "attempt_id": "different-attempt",
            "campaign_id": "different-campaign",
            "campaign_spec_digest": digest("different-campaign-spec"),
            "node_spec_digest": digest("different-node"),
            "input_digests": (digest("different-input"),),
            "output_digests": (digest("different-output"),),
            "outcome": "failed",
            "raw_diagnostic_digest": digest("different-diagnostic"),
            "wall_time": 9.5,
            "peak_memory": 9999,
        }
        for field_name, changed_value in mutations.items():
            with self.subTest(field=field_name), tempfile.TemporaryDirectory() as temporary:
                with RuntimeWorkspace(Path(temporary) / "workspace") as workspace:
                    source = self.schedule_runtime_attempt(
                        workspace, "attempt-telemetry-source"
                    )
                    source_run = workspace.run_attempt(
                        source.attempt_id,
                        RuntimeOutputExecutor(),
                        telemetry_context(),
                    )
                    target = self.schedule_runtime_attempt(
                        workspace,
                        "attempt-telemetry-target",
                        campaign_id="target-campaign",
                    )
                    workspace.begin_attempt(target.attempt_id)
                    valid_telemetry = replace(
                        source_run.telemetry,
                        attempt_id=target.attempt_id,
                        campaign_id=target.campaign_id,
                        campaign_spec_digest=target.campaign_spec_digest,
                        node_spec_digest=target.node_spec_digest,
                        input_digests=target.input_artifact_digests,
                    )
                    substituted = replace(
                        valid_telemetry, **{field_name: changed_value}
                    )
                    telemetry_digest = workspace._persist_telemetry(substituted)
                    workspace._append_event(
                        target.attempt_id,
                        "succeeded",
                        exit_status="succeeded",
                        output_blob_digests=source_run.quarantined_output_digests,
                        diagnostic_blob_digests=(
                            source_run.quarantined_stdout_digest,
                            source_run.quarantined_stderr_digest,
                        ),
                        resource_usage={
                            "cache_hit": False,
                            "exit_code": 0,
                            "isolation_backend": "adversarial-runtime/1",
                            "peak_memory_bytes": source_run.telemetry.peak_memory,
                            "telemetry_record_digest": telemetry_digest,
                            "timed_out": False,
                            "wall_time_seconds": source_run.telemetry.wall_time,
                        },
                    )
                    with self.assertRaisesRegex(
                        RuntimeReferenceError, field_name
                    ):
                        workspace.validate_integrity()


class LedgerProjectionBoundaryTests(unittest.TestCase):
    def test_rebuild_replaces_a_same_named_but_wrong_sql_index(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "ledger.sqlite3"
            with SQLiteLedger(database) as ledger:
                attempt = AttemptRecord(
                    attempt_id="attempt-adversarial-index",
                    campaign_id="campaign",
                    campaign_spec_digest=digest("campaign"),
                    campaign_activation_digest=digest("campaign-activation"),
                    parent_attempt_ids=(),
                    node_spec_digest=digest("node"),
                    configuration_digest=digest("configuration"),
                    input_artifact_digests=(),
                    environment_digest=digest("environment"),
                    scheduled_at="2026-08-11T00:00:00Z",
                )
                ledger.append_attempt(
                    attempt.attempt_id, canonical_json_bytes(attempt.to_dict())
                )
                event = AttemptEvent(
                    attempt_id=attempt.attempt_id,
                    sequence_number=0,
                    event_type="started",
                    timestamp="2026-08-11T00:00:01Z",
                ).with_digest()
                ledger.append_event(
                    attempt.attempt_id,
                    0,
                    event.event_type,
                    canonical_json_bytes(event.to_dict()),
                )
                before = ledger.events(attempt.attempt_id)

                connection = sqlite3.connect(database, isolation_level=None)
                try:
                    connection.execute('DROP INDEX "idx_attempt_events_type"')
                    connection.execute(
                        'CREATE INDEX "idx_attempt_events_type" '
                        "ON canonical_records(record_kind)"
                    )
                finally:
                    connection.close()

                # The index is disposable acceleration state, not authority.
                ledger.validate_integrity()
                ledger.rebuild_derived_indexes()
                ledger.validate_integrity()
                connection = sqlite3.connect(database)
                try:
                    columns = [
                        row[2]
                        for row in connection.execute(
                            'PRAGMA index_info("idx_attempt_events_type")'
                        )
                    ]
                finally:
                    connection.close()
                self.assertEqual(columns, ["event_type", "attempt_id", "sequence"])
                self.assertEqual(ledger.events(attempt.attempt_id), before)


class WorkspaceCompatibilityBoundaryTests(unittest.TestCase):
    def test_cli_and_runtime_share_one_literal_versioned_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "cli-first"
            code, initialized, error = invoke_cli(
                ["workspace", "init", str(root)]
            )
            self.assertEqual(code, 0, error)
            assert initialized is not None
            self.assertEqual(initialized["workspace_layout_version"], 1)
            store = FilesystemContentAddressedStore(root / "v1/store")
            shared_blob = store.put(b"shared across CLI and runtime")

            with RuntimeWorkspace(root) as workspace:
                self.assertEqual(workspace.layout.root, root.resolve() / "v1")
                self.assertEqual(workspace.layout.content_store, root.resolve() / "v1/store")
                self.assertEqual(workspace.layout.ledger, root.resolve() / "v1/ledger.sqlite3")
                self.assertEqual(workspace.layout.runs, root.resolve() / "v1/runs")
                self.assertEqual(
                    workspace.storage.get(shared_blob), b"shared across CLI and runtime"
                )
                campaign, activation_digest = persist_campaign_activation(
                    workspace, "campaign-layout"
                )
                attempt = workspace.schedule_attempt(
                    attempt_id="attempt-layout",
                    campaign_id="campaign-layout",
                    campaign_activation_digest=activation_digest,
                    node_spec=node_spec(),
                    configuration={"command": ["python3", "-c", "print(1)"]},
                    environment={"MODE": "adversarial"},
                )
                workspace.validate_integrity()
                self.assertEqual(
                    workspace.ledger.get_attempt(attempt.attempt_id).attempt_id,
                    attempt.attempt_id,
                )

            code, audited, error = invoke_cli(["workspace", "audit", str(root)])
            self.assertEqual(code, 0, error)
            assert audited is not None
            self.assertEqual(audited["attempt_count"], 1)
            self.assertTrue(audited["projections_rebuilt"])
            self.assertTrue((root / "v1/runs").is_dir())

            runtime_first = Path(temporary) / "runtime-first"
            with RuntimeWorkspace(runtime_first) as workspace:
                runtime_blob = workspace.storage.put(b"runtime-first")
                workspace.validate_integrity()
            code, repeated, error = invoke_cli(
                ["workspace", "init", str(runtime_first)]
            )
            self.assertEqual(code, 0, error)
            assert repeated is not None
            self.assertTrue(repeated["initialized"])
            reopened_store = FilesystemContentAddressedStore(
                runtime_first / "v1/store"
            )
            self.assertEqual(reopened_store.get(runtime_blob), b"runtime-first")


class StrictUnitValidationResolver:
    """Narrow policy-test resolver; closure tests use real runtime evidence."""

    def require_chain(
        self,
        validation_record: ValidationRecord,
        artifact: Artifact,
        capability: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ValidatorEntry,
        problem_manifest_digest: str,
    ) -> tuple[ValidatorExecutionRecord, ...]:
        if (
            validation_record.artifact_digest != artifact.artifact_digest
            or validation_record.acceptance_policy_digest != policy.digest
            or validation_record.validator_digest != entry.validator_digest
            or validation_record.toolchain_digest != entry.toolchain_digest
            or policy.validator_registry_digest != registry.digest
        ):
            raise LookupError("validation context substitution")
        if sum(candidate == entry for candidate in registry.validator_entries) != 1:
            raise LookupError("validator entry is not unique")
        return (
            ValidatorExecutionRecord(
                validation_record_digest=validation_record.digest,
                stage="artifact_binding",
                artifact_digest=artifact.artifact_digest,
                capability=capability,
                acceptance_policy_digest=policy.digest,
                validator_registry_digest=registry.digest,
                validator_digest=entry.validator_digest,
                validator_implementation_digest=entry.implementation_digest,
                validator_toolchain_digest=entry.toolchain_digest,
                workflow_spec_digest=entry.implementation_digest,
                command_spec_digest=digest(f"unit-command:{capability}"),
                stage_implementation_digest=digest(f"unit-stage:{capability}"),
                stage_toolchain_digest=entry.toolchain_digest,
                executable_alias="python3",
                executable_digest=digest("unit-python"),
                resolved_executable_path="/usr/bin/python3",
                attempt_id=f"unit-{capability}",
                attempt_record_digest=digest(f"unit-attempt:{capability}"),
                terminal_event_digest=digest(f"unit-terminal:{capability}"),
                input_bindings=(
                    ValidatorInputBinding(
                        role="artifact_envelope",
                        relative_path="artifact.json",
                        blob_digest=artifact.artifact_digest,
                        storage_class=ValidatorStorageClass.ORDINARY,
                    ),
                    ValidatorInputBinding(
                        role="artifact_payload",
                        relative_path="payload.bin",
                        blob_digest=artifact.payload_digest,
                        storage_class=ValidatorStorageClass.ORDINARY,
                    ),
                ),
                upstream_execution_digests=(),
                result_blob_digest=digest(f"unit-result:{validation_record.digest}"),
                stdout_digest=digest(f"unit-stdout:{validation_record.digest}"),
                stderr_digest=digest(f"unit-stderr:{validation_record.digest}"),
                executor_authority_digest=digest("unit-validator-authority"),
                executor_interface_version="core.executor/1",
                isolation_backend="unit-policy/1",
                timestamp=validation_record.timestamp,
            ).with_digest(),
        )


class StrictUnitReproductionResolver:
    """Construct a receipt only for an exactly bound policy-unit context."""

    def require_execution(
        self,
        record: ReproductionRecord,
        *,
        route_subject: ClosureRouteSubject,
        problem_manifest_digest: str,
        bundle: VerifiedReproductionBundle,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
    ) -> ReproductionExecutionRecord:
        commands = tuple(
            command
            for command in bundle.manifest.commands
            if command.level is record.level
            and command.command_digest == record.command_digest
        )
        if (
            len(commands) != 1
            or record.subject_digest != route_subject.digest
            or route_subject.problem_manifest_digest != problem_manifest_digest
            or record.bundle_digest != bundle.bundle_digest
            or record.acceptance_policy_digest != policy.digest
            or policy.validator_registry_digest != registry.digest
            or sum(candidate == entry for candidate in registry.reproducer_entries) != 1
        ):
            raise LookupError("reproduction context substitution")
        command = commands[0]
        return ReproductionExecutionRecord(
            reproduction_record_digest=record.digest,
            route_subject_digest=route_subject.digest,
            problem_manifest_digest=problem_manifest_digest,
            bundle_digest=bundle.bundle_digest,
            level=record.level,
            command_digest=command.command_digest,
            executable_digest=command.executable_digest,
            resolved_executable_path="/usr/bin/python3",
            runner_digest=record.runner_digest,
            runner_implementation_digest=entry.implementation_digest,
            toolchain_digest=record.toolchain_digest,
            acceptance_policy_digest=policy.digest,
            exit_code=record.exit_code,
            exit_status="succeeded",
            result=record.result,
            stdout_digest=digest(f"unit-reproduction-stdout:{record.digest}"),
            stderr_digest=digest(f"unit-reproduction-stderr:{record.digest}"),
            output_blob_digests=(),
            output_manifest_digest=digest(
                f"unit-reproduction-output-manifest:{record.digest}"
            ),
            log_digest=record.log_digest,
            environment_digest=record.environment_digest,
            executor_authority_digest=digest("unit-reproduction-executor"),
            issuer_authority_digest=digest("unit-reproduction-issuer"),
            executor_interface_version="core.executor/1",
            isolation_backend="unit-policy/1",
            timestamp=record.timestamp,
        ).with_digest()


STRICT_UNIT_VALIDATIONS = StrictUnitValidationResolver()
STRICT_UNIT_REPRODUCTIONS = StrictUnitReproductionResolver()


@dataclass(frozen=True)
class PolicyFixture:
    scope: ScopeRef
    artifact: Artifact
    primary: ValidatorEntry
    secondary: ValidatorEntry
    reproducer: ReproducerEntry
    registry: ValidatorRegistry
    policy: AcceptancePolicy
    validations: tuple[ValidationRecord, ...]
    reproduction: ReproductionRecord
    route: ClosureRouteSubject
    bundle: VerifiedReproductionBundle
    problem_manifest_digest: str


def make_policy_fixture() -> PolicyFixture:
    logical_scope = scope("policy")
    item = artifact("policy", "tests/Candidate@1", logical_scope)
    primary = ValidatorEntry(
        capability="candidate.primary",
        validator_digest=digest("primary-validator"),
        implementation_digest=digest("primary-implementation"),
        toolchain_digest=digest("primary-toolchain"),
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
    )
    secondary = ValidatorEntry(
        capability="candidate.secondary",
        validator_digest=digest("secondary-validator"),
        implementation_digest=digest("secondary-implementation"),
        toolchain_digest=digest("secondary-toolchain"),
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
    )
    reproduction_command = BundleCommand.create(
        level=ReproductionLevel.RESULT_VERIFICATION,
        argv=("python3", "-c", "raise SystemExit(0)"),
        executable_digest=digest("unit-reproduction-executable"),
        timeout_seconds=10,
        memory_bytes=128 * 1024 * 1024,
        process_limit=1,
    )
    reproducer = ReproducerEntry(
        level=ReproductionLevel.RESULT_VERIFICATION,
        runner_digest=digest("result-runner"),
        allowed_command_digests=(reproduction_command.command_digest,),
        implementation_digest=digest("runner-implementation"),
        toolchain_digest=digest("runner-toolchain"),
    )
    registry = ValidatorRegistry(
        validator_entries=(primary, secondary),
        reproducer_entries=(reproducer,),
    ).with_digest()
    policy = AcceptancePolicy(
        version="adversarial-policy@1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(
            primary.capability,
            secondary.capability,
        ),
        artifact_validation_requirements=(
            ArtifactValidationRequirement(
                artifact_kind=item.kind,
                required_capabilities=(),
            ),
        ),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.32.2",
        mathlib_revision="adversarial-revision",
        result_verification_required=True,
        build_reproduction_required=False,
        independent_second_check_required=True,
    ).with_digest()
    validations = tuple(
        ValidationRecord(
            artifact_digest=item.artifact_digest,
            validator_digest=entry.validator_digest,
            logical_scope=logical_scope,
            result="passed",
            supported_trust_classification=entry.supported_trust_classification,
            toolchain_digest=entry.toolchain_digest,
            acceptance_policy_digest=policy.digest,
            timestamp=f"2026-08-11T00:00:0{index}Z",
        ).with_digest()
        for index, entry in enumerate((primary, secondary))
    )
    problem_manifest_digest = digest("policy-problem-manifest")
    route = ClosureRouteSubject(
        problem_manifest_digest=problem_manifest_digest,
        claim_digest=digest("policy-claim"),
        logical_scope=logical_scope,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=digest("policy-edge"),
        dependency_closure_digest=digest("policy-dependency"),
        acceptance_policy_digest=policy.digest,
        closure_validator_digest=digest("policy-closure-validator"),
    ).with_digest()
    bundle_manifest = ReproductionBundleManifest(
        subject_digest=route.digest,
        problem_id="adversarial.policy",
        problem_version="1",
        problem_manifest_digest=problem_manifest_digest,
        problem_specification_hash=digest("policy-specification"),
        acceptance_policy_digest=policy.digest,
        toolchain_digest=reproducer.toolchain_digest,
        required_platform=current_platform_constraints(),
        files=(),
        commands=(reproduction_command,),
        provenance={"fixture": "policy-substitution"},
        citation={"title": "Policy substitution fixture"},
        license={"spdx": "CC0-1.0"},
    ).with_digest()
    bundle = verify_bundle(build_bundle(bundle_manifest, {}))
    reproduction = ReproductionRecord(
        subject_digest=route.digest,
        acceptance_policy_digest=policy.digest,
        level=ReproductionLevel.RESULT_VERIFICATION,
        result="passed",
        bundle_digest=bundle.bundle_digest,
        runner_digest=reproducer.runner_digest,
        command_digest=reproducer.allowed_command_digests[0],
        log_digest=digest("reproduction-log"),
        exit_code=0,
        environment_digest=digest("reproduction-environment"),
        toolchain_digest=reproducer.toolchain_digest,
        timestamp="2026-08-11T00:01:00Z",
    ).with_digest()
    return PolicyFixture(
        scope=logical_scope,
        artifact=item,
        primary=primary,
        secondary=secondary,
        reproducer=reproducer,
        registry=registry,
        policy=policy,
        validations=validations,
        reproduction=reproduction,
        route=route,
        bundle=bundle,
        problem_manifest_digest=problem_manifest_digest,
    )


class PolicySubstitutionBoundaryTests(unittest.TestCase):
    def test_validator_registry_and_reproducer_substitutions_fail_closed(self) -> None:
        fixture = make_policy_fixture()
        self.assertEqual(
            require_artifact_validations(
                fixture.artifact,
                fixture.validations,
                policy=fixture.policy,
                registry=fixture.registry,
                execution_resolver=STRICT_UNIT_VALIDATIONS,
                problem_manifest_digest=fixture.problem_manifest_digest,
            ),
            fixture.validations,
        )
        self.assertEqual(
            require_reproduction_eligible(
                fixture.reproduction,
                route_subject=fixture.route,
                problem_manifest_digest=fixture.problem_manifest_digest,
                bundle=fixture.bundle,
                policy=fixture.policy,
                registry=fixture.registry,
                execution_resolver=STRICT_UNIT_REPRODUCTIONS,
            ),
            fixture.reproducer,
        )

        substituted_primary = replace(
            fixture.validations[0],
            digest="",
            validator_digest=fixture.secondary.validator_digest,
        ).with_digest()
        with self.assertRaises(PolicyError):
            require_artifact_validations(
                fixture.artifact,
                (substituted_primary, fixture.validations[1]),
                policy=fixture.policy,
                registry=fixture.registry,
                execution_resolver=STRICT_UNIT_VALIDATIONS,
                problem_manifest_digest=fixture.problem_manifest_digest,
            )

        attacker_primary = replace(
            fixture.primary,
            validator_digest=digest("attacker-validator"),
            implementation_digest=digest("attacker-implementation"),
        )
        attacker_registry = ValidatorRegistry(
            validator_entries=(attacker_primary, fixture.secondary),
            reproducer_entries=(fixture.reproducer,),
        ).with_digest()
        with self.assertRaisesRegex(PolicyError, "not bound"):
            require_artifact_validations(
                fixture.artifact,
                fixture.validations,
                policy=fixture.policy,
                registry=attacker_registry,
                execution_resolver=STRICT_UNIT_VALIDATIONS,
                problem_manifest_digest=fixture.problem_manifest_digest,
            )

        substitutions = (
            {"runner_digest": digest("substitute-runner")},
            {"command_digest": digest("substitute-command")},
            {"toolchain_digest": digest("substitute-toolchain")},
            {"bundle_digest": digest("substitute-bundle")},
        )
        for changes in substitutions:
            with self.subTest(changes=changes):
                changed = replace(
                    fixture.reproduction,
                    digest="",
                    **changes,
                ).with_digest()
                with self.assertRaises(PolicyError):
                    require_reproduction_eligible(
                        changed,
                        route_subject=fixture.route,
                        problem_manifest_digest=fixture.problem_manifest_digest,
                        bundle=fixture.bundle,
                        policy=fixture.policy,
                        registry=fixture.registry,
                        execution_resolver=STRICT_UNIT_REPRODUCTIONS,
                    )


@dataclass(frozen=True)
class ClosureFixture:
    claim: Claim
    edge: EvidenceEdge
    artifacts: tuple[Artifact, ...]
    dependency: DependencyClosure
    validations: tuple[ValidationRecord, ...]
    audit: AuditRecord
    reproduction: ReproductionRecord
    closure: ClosureRecord
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    route: ClosureRouteSubject
    bundle: VerifiedReproductionBundle
    problem_manifest: ProblemManifest
    problem_manifest_digest: str
    validation_snapshot: ValidationExecutionSnapshot
    reproduction_snapshot: ReproductionExecutionSnapshot

    def repository(
        self,
        *,
        closure: ClosureRecord | None = None,
        reproduction: ReproductionRecord | None = None,
        extra_dependencies: tuple[DependencyClosure, ...] = (),
    ) -> ClosureRepository:
        selected = self.closure if closure is None else closure
        selected_reproduction = (
            self.reproduction if reproduction is None else reproduction
        )
        return ClosureRepository(
            claims=(self.claim,),
            edges=(self.edge,),
            artifacts=self.artifacts,
            dependency_closures=(self.dependency, *extra_dependencies),
            validations=self.validations,
            audits=(self.audit,),
            reproductions=(selected_reproduction,),
            closures=(selected,),
            route_subjects=(self.route,),
            reproduction_bundles=(self.bundle,),
            problem_manifest=self.problem_manifest,
            problem_manifest_digest=self.problem_manifest_digest,
            validation_execution_resolver=self.validation_snapshot,
            reproduction_execution_resolver=self.reproduction_snapshot,
            policy=self.policy,
            registry=self.registry,
        )


ADVERSARIAL_VALIDATOR_SCRIPT = b"""\
from pathlib import Path
import hashlib
import json
import sys

artifact = json.loads(Path(sys.argv[1]).read_text())
payload = Path(sys.argv[2]).read_bytes()
assert artifact["payload_digest"] == "sha256:" + hashlib.sha256(payload).hexdigest()
print('{"accepted":true,"schema_version":1}')
"""

ADVERSARIAL_REPRODUCTION_SCRIPT = b"print('verified')\n"


def make_closure_fixture() -> ClosureFixture:
    python_digest = LocalExecutor().resolved_executable_identity("python3")[1]
    validator_command = ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=digest("closure-artifact-stage"),
        stage_toolchain_digest=digest("closure-artifact-toolchain"),
        executable_alias="python3",
        executable_digest=python_digest,
        argv_template=(
            "python3",
            "{validator_script}",
            "{artifact_envelope}",
            "{artifact_payload}",
        ),
        input_layout={
            "artifact_envelope": "inputs/artifact.json",
            "artifact_payload": "inputs/artifact.payload",
            "validator_script": "bin/validate.py",
        },
        passive_input_roles=(),
        fixed_input_digests={
            "validator_script": sha256_digest(ADVERSARIAL_VALIDATOR_SCRIPT)
        },
        dynamic_input_roles=("artifact_envelope", "artifact_payload"),
        required_upstream_bindings={},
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
    validator_workflow = ValidatorWorkflowSpec(
        validator_digest=digest("closure-artifact-validator"),
        toolchain_digest=digest("closure-artifact-toolchain"),
        command_spec_digests=(validator_command.digest,),
    ).with_digest()
    reproduction_command = BundleCommand.create(
        level=ReproductionLevel.RESULT_VERIFICATION,
        argv=("python3", "verify.py"),
        executable_digest=python_digest,
        timeout_seconds=10,
        memory_bytes=256 * 1024 * 1024,
        process_limit=1,
    )
    artifact_validator = ValidatorEntry(
        capability="artifact.validate",
        validator_digest=digest("closure-artifact-validator"),
        implementation_digest=validator_workflow.digest,
        toolchain_digest=digest("closure-artifact-toolchain"),
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
    )
    closure_validator = ValidatorEntry(
        capability="core.closure.validate",
        validator_digest=digest("closure-validator"),
        implementation_digest=digest("closure-implementation"),
        toolchain_digest=digest("closure-toolchain"),
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
    )
    auditor = ValidatorEntry(
        capability="core.audit.dependency",
        validator_digest=digest("closure-auditor"),
        implementation_digest=digest("closure-auditor-implementation"),
        toolchain_digest=digest("closure-auditor-toolchain"),
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
    )
    reproducer = ReproducerEntry(
        level=ReproductionLevel.RESULT_VERIFICATION,
        runner_digest=digest("closure-runner"),
        allowed_command_digests=(reproduction_command.command_digest,),
        implementation_digest=digest("closure-runner-implementation"),
        toolchain_digest=digest("closure-runner-toolchain"),
    )
    registry = ValidatorRegistry(
        validator_entries=(artifact_validator, closure_validator, auditor),
        reproducer_entries=(reproducer,),
    ).with_digest()
    kinds = ("tests/Statement@1", "tests/Certificate@1")
    policy = AcceptancePolicy(
        version="closure-policy@1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(artifact_validator.capability,),
        artifact_validation_requirements=tuple(
            ArtifactValidationRequirement(
                artifact_kind=kind,
                required_capabilities=(),
            )
            for kind in kinds
        ),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.32.2",
        mathlib_revision="closure-revision",
        result_verification_required=True,
        build_reproduction_required=False,
        independent_second_check_required=False,
    ).with_digest()
    logical_scope = scope("closure")
    statement = artifact("closure-statement", kinds[0], logical_scope)
    evidence = artifact("closure-evidence", kinds[1], logical_scope)
    claim = Claim(
        problem_version="adversarial-problem@1",
        kind="Goal",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=logical_scope,
    ).with_digest()
    edge = EvidenceEdge(
        kind="verified_by",
        parent_claim_digest=claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(evidence.artifact_digest,),
    ).with_digest()
    dependency = ClaimGraph((claim,), (edge,)).dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    problem_manifest = ProblemManifest(
        id="proofgraph.adversarial.closure",
        version=claim.problem_version,
        source={"statement_snapshot": "statement.md"},
        parameters={"variables": []},
        formal_target={
            "module": "Adversarial",
            "theorem": "Adversarial.target",
            "specification_hash": digest("closure-specification"),
        },
        acceptance_policy_digest=policy.digest,
        models={"executable": "model.py"},
        symmetries=(),
    )

    clock = [0]

    def next_timestamp() -> str:
        clock[0] += 1
        minute, second = divmod(clock[0], 60)
        return f"2026-08-11T00:{minute:02d}:{second:02d}Z"

    with tempfile.TemporaryDirectory() as temporary:
        with RuntimeWorkspace(
            Path(temporary) / "validation-workspace",
            timestamp_factory=next_timestamp,
        ) as workspace:
            workspace.storage.put(
                ADVERSARIAL_VALIDATOR_SCRIPT,
                expected_id=validator_command.fixed_input_digests[
                    "validator_script"
                ],
            )
            workspace.persist_typed_record(validator_command)
            workspace.persist_typed_record(validator_workflow)
            workspace.persist_typed_record(registry)
            workspace.persist_typed_record(policy)
            problem_manifest_digest = workspace.persist_typed_record(
                problem_manifest
            )
            specification_hash = str(
                problem_manifest.formal_target["specification_hash"]
            )
            approval = SemanticLockApproval(
                type=SEMANTIC_APPROVAL_TYPE,
                decision=SEMANTIC_APPROVAL_DECISION,
                problem_id=problem_manifest.id,
                problem_version=problem_manifest.version,
                semantic_fingerprint=specification_hash,
                acceptance_policy_digest=policy.digest,
                validator_registry_digest=registry.digest,
                approved_by="adversarial-closure-test",
                approved_at="2026-08-11T00:00:00Z",
            ).with_digest()
            campaign = CampaignSpec(
                campaign_id="adversarial-closure-campaign",
                version="1",
                problem_version=problem_manifest.version,
                root_claim={"claim_digest": claim.claim_digest},
                knowledge_snapshot={"semantic_fingerprint": specification_hash},
                budget={"attempts": 10},
                stop_policy={"on_root_closure": True},
                acceptance_policy_digest=policy.digest,
                tool_and_model_policy={},
                network_policy={"mode": "forbidden"},
                human_approval_policy={"approval_digest": approval.digest},
                publication_policy={"release": False},
            ).with_digest()
            comparison = compare_acceptance_policies(policy, policy)
            workspace.persist_typed_record(approval)
            workspace.persist_typed_record(campaign)
            workspace.persist_typed_record(comparison)
            activation = workspace.activate_campaign(
                campaign_spec_digest=campaign.digest,
                problem_manifest_digest=problem_manifest_digest,
                semantic_approval_digest=approval.digest,
                policy_comparison_digest=comparison.digest,
                activated_at="2026-08-11T00:00:01Z",
            )
            local_executor = LocalExecutor()
            issued_validations: list[ValidationRecord] = []
            artifacts_by_digest = {
                item.artifact_digest: item for item in (statement, evidence)
            }
            for index, artifact_digest in enumerate(
                dependency.artifact_digests, start=1
            ):
                item = artifacts_by_digest[artifact_digest]
                label = item.provenance["fixture"]
                assert isinstance(label, str)
                payload = f"payload:{label}".encode("utf-8")
                workspace.storage.put(payload, expected_id=item.payload_digest)
                workspace.persist_typed_record(item)
                envelope_digest = workspace.ledger.get_record(
                    item.artifact_digest
                ).envelope_digest
                action = digest(f"closure-validation-action:{index}")
                telemetry = replace(
                    telemetry_context(),
                    claim_digest=claim.claim_digest,
                    candidate_action_digests=(action,),
                    selected_action_digest=action,
                    validator_digest=artifact_validator.validator_digest,
                )
                stage = workspace.run_validator_stage(
                    attempt_id=f"closure-validation-{index}",
                    campaign_activation_digest=activation.digest,
                    artifact_digest=item.artifact_digest,
                    capability=artifact_validator.capability,
                    command_spec_digest=validator_command.digest,
                    input_bindings=(
                        ValidatorInputBinding(
                            role="artifact_envelope",
                            relative_path="inputs/artifact.json",
                            blob_digest=envelope_digest,
                            storage_class=ValidatorStorageClass.ORDINARY,
                        ),
                        ValidatorInputBinding(
                            role="artifact_payload",
                            relative_path="inputs/artifact.payload",
                            blob_digest=item.payload_digest,
                            storage_class=ValidatorStorageClass.ORDINARY,
                        ),
                        ValidatorInputBinding(
                            role="validator_script",
                            relative_path="bin/validate.py",
                            blob_digest=validator_command.fixed_input_digests[
                                "validator_script"
                            ],
                            storage_class=ValidatorStorageClass.ORDINARY,
                        ),
                    ),
                    executor=local_executor,
                    telemetry=telemetry,
                )
                validation, _receipts = workspace.execute_validation(
                    stage_runs=(stage,),
                    logical_scope=logical_scope,
                )
                issued_validations.append(validation)
            validations = tuple(issued_validations)
            validation_snapshot = workspace.validation_execution_snapshot()

    audit = AuditRecord(
        subject_digest=dependency.digest,
        acceptance_policy_digest=policy.digest,
        check_results=({"check": "exact_dependency", "passed": True},),
        findings=(),
        result=AuditStatus.AUDITED,
        auditor_digest=auditor.validator_digest,
        toolchain_digest=auditor.toolchain_digest,
        environment_digest=digest("closure-audit-environment"),
        timestamp="2026-08-11T00:01:00Z",
    ).with_digest()
    route = ClosureRouteSubject(
        problem_manifest_digest=problem_manifest_digest,
        claim_digest=claim.claim_digest,
        logical_scope=logical_scope,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        acceptance_policy_digest=policy.digest,
        closure_validator_digest=closure_validator.validator_digest,
    ).with_digest()
    reproduction_manifest = ReproductionBundleManifest(
        subject_digest=route.digest,
        problem_id=problem_manifest.id,
        problem_version=problem_manifest.version,
        problem_manifest_digest=problem_manifest_digest,
        problem_specification_hash=str(
            problem_manifest.formal_target["specification_hash"]
        ),
        acceptance_policy_digest=policy.digest,
        toolchain_digest=reproducer.toolchain_digest,
        required_platform=current_platform_constraints(),
        files=(
            BundleFile.from_bytes(
                path="verify.py",
                payload=ADVERSARIAL_REPRODUCTION_SCRIPT,
                media_type="text/x-python",
            ),
        ),
        commands=(reproduction_command,),
        provenance={"fixture": "adversarial-closure"},
        citation={"title": "Adversarial closure reproduction"},
        license={"spdx": "CC0-1.0"},
    ).with_digest()
    bundle = verify_bundle(
        build_bundle(
            reproduction_manifest,
            {"verify.py": ADVERSARIAL_REPRODUCTION_SCRIPT},
        )
    )
    with tempfile.TemporaryDirectory() as reproduction_directory:
        issuance = run_and_issue_reproduction(
            bundle=bundle,
            route_subject=route,
            problem_manifest_digest=problem_manifest_digest,
            policy=policy,
            registry=registry,
            entry=reproducer,
            output_directory=Path(reproduction_directory) / "output",
            timestamp="2026-08-11T00:02:00Z",
            executor=LocalExecutor(),
        )
        reproduction = issuance.reproduction_record
        reproduction_snapshot = issuance.snapshot()
    closure = ClosureRecord(
        claim_digest=claim.claim_digest,
        logical_scope=logical_scope,
        acceptance_policy_digest=policy.digest,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        closure_validator_digest=closure_validator.validator_digest,
        validation_record_digests=tuple(item.digest for item in validations),
        coverage_validation_record_digests=(),
        audit_record_digests=(audit.digest,),
        reproduction_record_digests=(reproduction.digest,),
        timestamp="2026-08-11T00:03:00Z",
    ).with_digest()
    return ClosureFixture(
        claim=claim,
        edge=edge,
        artifacts=(statement, evidence),
        dependency=dependency,
        validations=validations,
        audit=audit,
        reproduction=reproduction,
        closure=closure,
        policy=policy,
        registry=registry,
        route=route,
        bundle=bundle,
        problem_manifest=problem_manifest,
        problem_manifest_digest=problem_manifest_digest,
        validation_snapshot=validation_snapshot,
        reproduction_snapshot=reproduction_snapshot,
    )


class ClosureReferenceBoundaryTests(unittest.TestCase):
    def test_fabricated_positive_reproduction_without_receipt_is_rejected(self) -> None:
        fixture = make_closure_fixture()
        fabricated = replace(
            fixture.reproduction,
            digest="",
            log_digest=digest("fabricated-positive-log"),
        ).with_digest()
        fabricated_closure = replace(
            fixture.closure,
            digest="",
            reproduction_record_digests=(fabricated.digest,),
        ).with_digest()
        repository = fixture.repository(
            closure=fabricated_closure,
            reproduction=fabricated,
        )
        with self.assertRaisesRegex(ClosureError, "reproduction is not eligible"):
            repository.require_eligible(fabricated_closure)

    def test_digest_valid_stale_dependency_policy_and_scope_are_rejected(self) -> None:
        fixture = make_closure_fixture()
        self.assertEqual(
            fixture.repository().require_eligible(fixture.closure), fixture.closure
        )

        stale_root = digest("stale-root-claim")
        stale_dependency = DependencyClosure(
            root_claim_digest=stale_root,
            claim_digests=(stale_root,),
            edge_digests=(),
            artifact_digests=(),
            child_closure_digests=(),
        ).with_digest()
        mutations = (
            (
                replace(
                    fixture.closure,
                    digest="",
                    dependency_closure_digest=stale_dependency.digest,
                ).with_digest(),
                (stale_dependency,),
            ),
            (
                replace(
                    fixture.closure,
                    digest="",
                    acceptance_policy_digest=digest("stale-policy"),
                ).with_digest(),
                (),
            ),
            (
                replace(
                    fixture.closure,
                    digest="",
                    logical_scope=scope("stale-scope"),
                ).with_digest(),
                (),
            ),
        )
        for changed, extra_dependencies in mutations:
            with self.subTest(closure=changed.digest):
                repository = fixture.repository(
                    closure=changed, extra_dependencies=extra_dependencies
                )
                with self.assertRaises(ClosureError):
                    repository.require_eligible(changed)


class RecordingExecutor:
    interface_version = "adversarial.executor/1"

    def __init__(self) -> None:
        self.requests: list[ExecutionRequest] = []

    def can_enforce(self, request: ExecutionRequest) -> bool:
        return True

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.requests.append(request)
        return ExecutionResult(
            exit_code=0,
            exit_status="succeeded",
            stdout=b"ok\n",
            stderr=b"",
            wall_time_seconds=0.01,
            timed_out=False,
            peak_memory_bytes=1024,
            isolation_backend="adversarial-test/1",
            output_paths=(),
        )


def bundle_fixture() -> tuple[ReproductionBundleManifest, bytes, bytes]:
    payload = b"print('verified')\n"
    declared = BundleFile.from_bytes(
        path="checks/check.py", payload=payload, media_type="text/x-python"
    )
    command = BundleCommand.create(
        level=ReproductionLevel.RESULT_VERIFICATION,
        argv=("python3", "check.py"),
        executable_digest=LocalExecutor().resolved_executable_identity("python3")[1],
        cwd="checks",
        timeout_seconds=10,
        memory_bytes=128 * 1024 * 1024,
        process_limit=1,
    )
    manifest = ReproductionBundleManifest(
        subject_digest=digest("bundle-subject"),
        problem_id="adversarial.bundle",
        problem_version="1",
        problem_manifest_digest=digest("bundle-problem-manifest"),
        problem_specification_hash=digest("bundle-specification"),
        acceptance_policy_digest=digest("bundle-policy"),
        toolchain_digest=digest("bundle-toolchain"),
        required_platform=dict(current_platform_constraints()),
        files=(declared,),
        commands=(command,),
        provenance={"fixture": "adversarial"},
        citation={"title": "Adversarial bundle"},
        license={"spdx": "MIT"},
    ).with_digest()
    return manifest, build_bundle(manifest, {declared.path: payload}), payload


class ReproductionBundleBoundaryTests(unittest.TestCase):
    def test_command_path_and_platform_substitutions_fail_before_execution(self) -> None:
        manifest, archive, payload = bundle_fixture()
        command = manifest.commands[0]
        executor = RecordingExecutor()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = run_bundle_command(
                archive,
                command_digest=command.command_digest,
                level=command.level,
                output_directory=root / "baseline-output",
                executor=executor,
            )
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(len(executor.requests), 1)

            substituted_command = BundleCommand.create(
                level=command.level,
                argv=("python3", "-c", "print('substituted')"),
                executable_digest=command.executable_digest,
                cwd=command.cwd,
                timeout_seconds=command.timeout_seconds,
                memory_bytes=command.memory_bytes,
                process_limit=command.process_limit,
            )
            command_manifest = replace(
                manifest,
                digest="",
                commands=(substituted_command,),
            ).with_digest()
            command_archive = build_bundle(
                command_manifest, {manifest.files[0].path: payload}
            )
            self.assertNotEqual(bundle_digest(command_archive), bundle_digest(archive))
            with self.assertRaises(BundleExecutionError):
                run_bundle_command(
                    command_archive,
                    command_digest=command.command_digest,
                    level=command.level,
                    output_directory=root / "command-output",
                    executor=executor,
                )

            extraction = root / "extracted"
            extract_bundle(archive, extraction)
            declared_path = extraction / manifest.files[0].path
            substituted_path = declared_path.with_name("substituted.py")
            declared_path.rename(substituted_path)
            with self.assertRaises(BundleExtractionError):
                run_bundle_command(
                    archive,
                    command_digest=command.command_digest,
                    level=command.level,
                    output_directory=root / "path-output",
                    extraction_directory=extraction,
                    executor=executor,
                )

            constraints = dict(manifest.required_platform)
            constraints["system"] = constraints["system"] + "-substituted"
            platform_manifest = replace(
                manifest,
                digest="",
                required_platform=constraints,
            ).with_digest()
            platform_archive = build_bundle(
                platform_manifest, {manifest.files[0].path: payload}
            )
            self.assertNotEqual(bundle_digest(platform_archive), bundle_digest(archive))
            with self.assertRaises(IsolationError):
                run_bundle_command(
                    platform_archive,
                    command_digest=command.command_digest,
                    level=command.level,
                    output_directory=root / "platform-output",
                    executor=executor,
                )
            self.assertEqual(len(executor.requests), 1)


if __name__ == "__main__":
    unittest.main()
