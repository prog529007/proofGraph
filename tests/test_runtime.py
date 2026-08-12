from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sqlite3
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.errors import SchemaError
from proofgraph.executor import LocalExecutor
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.manifest import (
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
)
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    CampaignActivationRecord,
    CampaignSpec,
    NativeDecidePolicy,
    NodeSpec,
    ProblemManifest,
    TrustClassification,
    ValidatorRegistry,
)
from proofgraph.policy import compare_acceptance_policies
from proofgraph.runtime import (
    CacheIntegrityError,
    CandidateImportError,
    IncompleteTelemetryError,
    RuntimeReferenceError,
    RuntimeWorkspace,
    TelemetryContext,
)
from proofgraph.sandbox import sandbox_capabilities
from proofgraph.storage import BlobNotFound


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def node_spec(*, deterministic: bool = True) -> NodeSpec:
    return NodeSpec(
        id="candidate-generator",
        version="1",
        implementation_digest=digest("implementation"),
        domain_pack_and_version="tests@1",
        input_types=(),
        output_types=("tests/Candidate@1",),
        deterministic=deterministic,
        resource_limits={
            "wall_seconds": 2,
            "memory_bytes": 256 * 1024 * 1024,
            "process_limit": 1,
        },
        network_policy={"mode": "forbidden"},
        required_validation_capabilities=("check.candidate",),
        retry_policy={"max_attempts": 1},
        toolchain_digest=digest("toolchain"),
    )


@dataclass(frozen=True)
class CampaignFixture:
    campaign: CampaignSpec
    activation: CampaignActivationRecord


def persist_campaign_fixture(
    workspace: RuntimeWorkspace,
    campaign_id: str = "campaign-1",
) -> CampaignFixture:
    registry = ValidatorRegistry(
        validator_entries=(), reproducer_entries=()
    ).with_digest()
    policy = AcceptancePolicy(
        version="runtime-test-policy-v1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(),
        minimum_trust_classification=TrustClassification.UNVERIFIED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.32.2",
        mathlib_revision="not-used",
        result_verification_required=False,
        build_reproduction_required=False,
        independent_second_check_required=False,
    ).with_digest()
    semantic_fingerprint = digest("runtime-semantic-fingerprint")
    manifest = ProblemManifest(
        id="runtime.test.problem",
        version="problem@1",
        source={"citation": "runtime unit fixture"},
        parameters={"n": 4},
        formal_target={
            "module": "RuntimeTest",
            "theorem": "target",
            "specification_hash": semantic_fingerprint,
        },
        acceptance_policy_digest=policy.digest,
        models={"executable": "model.py", "lean": "Spec.lean"},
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
        approved_by="runtime-unit-fixture",
        approved_at="2026-08-10T00:00:00Z",
    ).with_digest()
    campaign = CampaignSpec(
        campaign_id=campaign_id,
        version="runtime-test-v1",
        problem_version=manifest.version,
        root_claim={"claim_digest": digest("claim")},
        knowledge_snapshot={"semantic_fingerprint": semantic_fingerprint},
        budget={"attempts": 20},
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
        activated_at="2026-08-10T00:00:01Z",
    )
    return CampaignFixture(campaign=campaign, activation=activation)


def telemetry_context(**changes: object) -> TelemetryContext:
    values: dict[str, object] = {
        "problem_version": "problem@1",
        "claim_digest": digest("claim"),
        "problem_features": {"size": 4},
        "problem_feature_extractor_digest": digest("problem-features"),
        "claim_features": {"kind": "conjecture"},
        "claim_feature_extractor_digest": digest("claim-features"),
        "representation_ids": ("adjacency-bits",),
        "strategy_id": "exhaustive",
        "scheduler_policy_digest": digest("scheduler"),
        "candidate_action_digests": (digest("action"),),
        "selected_action_digest": digest("action"),
        "selection_probability": 1.0,
        "budget_state_before": {"attempts": 2},
        "budget_state_after": {"attempts": 1},
        "tool_and_model_versions": {"python": "test"},
        "validator_digest": digest("validator"),
        "random_seed": 7,
        "diagnostic_class": "none",
        "diagnostic_classifier_digest": digest("diagnostic-classifier"),
        "coverage_delta": {"new": 0},
        "reused_artifacts": (),
        "human_interventions": (),
        "token_cost": 0,
        "compute_cost": 0.01,
        "peak_memory_bytes": 4096,
    }
    values.update(changes)
    return TelemetryContext(**values)  # type: ignore[arg-type]


@dataclass
class FakeExecutor:
    status: str = "succeeded"
    stdout: bytes = b"stdout\n"
    stderr: bytes = b"stderr\n"
    output_payloads: tuple[bytes, ...] = (b"candidate payload",)
    crash: bool = False
    calls: int = 0

    interface_version = "fake.executor/1"

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.calls += 1
        if self.crash:
            raise RuntimeError("synthetic executor crash")
        paths: list[Path] = []
        for index, payload in enumerate(self.output_payloads):
            path = request.output_directory / f"candidate-{index}.bin"
            path.write_bytes(payload)
            paths.append(path)
        return ExecutionResult(
            exit_code=0 if self.status == "succeeded" else 1,
            exit_status=self.status,
            stdout=self.stdout,
            stderr=self.stderr,
            wall_time_seconds=0.25,
            timed_out=self.status == "timed_out",
            peak_memory_bytes=2048,
            isolation_backend="fake/1",
            output_paths=tuple(paths),
        )


class RuntimeWorkspaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.clock_tick = 0

        def timestamp() -> str:
            self.clock_tick += 1
            return f"2026-08-11T00:00:{self.clock_tick:02d}Z"

        self.workspace = RuntimeWorkspace(
            self.root / "workspace", timestamp_factory=timestamp
        )
        self.addCleanup(self.workspace.close)
        fixture = persist_campaign_fixture(self.workspace)
        self.campaign = fixture.campaign
        self.activation = fixture.activation

    @staticmethod
    def configuration(code: str = "print('unused')") -> dict[str, object]:
        return {"command": ["python3", "-c", code], "parameter": 4}

    def schedule(
        self,
        attempt_id: str,
        *,
        node: NodeSpec | None = None,
        configuration: dict[str, object] | None = None,
        parents: tuple[str, ...] = (),
        inputs: tuple[str, ...] = (),
    ):
        return self.workspace.schedule_attempt(
            attempt_id=attempt_id,
            campaign_id=self.campaign.campaign_id,
            campaign_activation_digest=self.activation.digest,
            node_spec=node or node_spec(),
            configuration=configuration or self.configuration(),
            environment={"TEST_MODE": "1"},
            input_artifact_digests=inputs,
            parent_attempt_ids=parents,
        )

    def quarantine_path(self, content_digest: str) -> Path:
        hexadecimal = content_digest.removeprefix("sha256:")
        return (
            self.workspace.storage.layout.quarantine
            / hexadecimal[:2]
            / hexadecimal[2:]
        )

    def test_success_quarantines_every_raw_output_and_records_telemetry(self) -> None:
        attempt = self.schedule("attempt-success")
        executor = FakeExecutor()
        result = self.workspace.run_attempt(
            attempt.attempt_id, executor, telemetry_context()
        )

        self.assertEqual(executor.calls, 1)
        self.assertEqual(result.execution.exit_status, "succeeded")
        self.assertEqual(
            self.workspace.storage.get_quarantined(
                result.quarantined_stdout_digest
            ),
            executor.stdout,
        )
        self.assertEqual(
            self.workspace.storage.get_quarantined(
                result.quarantined_stderr_digest
            ),
            executor.stderr,
        )
        output_digest = result.quarantined_output_digests[0]
        self.assertEqual(
            self.workspace.storage.get_quarantined(output_digest),
            b"candidate payload",
        )
        with self.assertRaises(BlobNotFound):
            self.workspace.storage.get(output_digest)
        self.assertEqual(self.workspace.ledger.records(kind="Artifact"), ())
        self.assertEqual(
            [event.event_type for event in self.workspace.ledger.events(attempt.attempt_id)],
            ["started", "succeeded"],
        )
        self.assertEqual(
            self.workspace.load_telemetry(result.telemetry_record_digest),
            result.telemetry,
        )
        self.assertEqual(result.telemetry.wall_time, 0.25)
        self.assertEqual(result.telemetry.peak_memory, 2048)
        self.assertEqual(result.telemetry.output_digests, (output_digest,))
        self.assertEqual(
            self.workspace.derive_attempt_state(attempt.attempt_id).status,
            "succeeded",
        )

    def test_failure_timeout_and_executor_crash_are_terminal_and_quarantined(self) -> None:
        cases = (
            ("failed", False),
            ("timed_out", False),
            ("executor_crashed", True),
        )
        for status, crash in cases:
            with self.subTest(status=status):
                attempt_id = f"attempt-{status}"
                self.schedule(attempt_id, node=node_spec(deterministic=False))
                result = self.workspace.run_attempt(
                    attempt_id,
                    FakeExecutor(status=status, crash=crash),
                    telemetry_context(diagnostic_class=status),
                )
                self.assertEqual(result.execution.exit_status, status)
                self.assertEqual(
                    self.workspace.derive_attempt_state(attempt_id).status, status
                )
                self.workspace.storage.get_quarantined(
                    result.quarantined_stderr_digest
                )
                for output_digest in result.quarantined_output_digests:
                    with self.assertRaises(BlobNotFound):
                        self.workspace.storage.get(output_digest)

    def test_candidate_import_is_explicit_validated_and_not_acceptance(self) -> None:
        attempt = self.schedule("attempt-import")
        run = self.workspace.run_attempt(
            attempt.attempt_id, FakeExecutor(), telemetry_context()
        )
        payload_digest = run.quarantined_output_digests[0]
        artifact = Artifact(
            payload_digest=payload_digest,
            kind="tests/Candidate@1",
            problem_version="problem@1",
            domain_pack_and_version="tests@1",
            producer_attempt=attempt.attempt_id,
            parent_artifact_digests=(),
            declared_trust_requirements={"requires": "validation"},
            provenance={
                "producer_attempt": attempt.attempt_id,
                "node_spec_digest": attempt.node_spec_digest,
                "quarantined_payload_digest": payload_digest,
            },
            media_type="application/octet-stream",
        ).with_digest()
        envelope = canonical_json_bytes(artifact.to_dict())

        imported = self.workspace.import_candidate(envelope, b"candidate payload")
        self.assertEqual(imported.artifact, artifact)
        self.assertEqual(
            self.workspace.storage.get(artifact.payload_digest), b"candidate payload"
        )
        self.assertEqual(
            self.workspace.ledger.get_record(artifact.artifact_digest).kind,
            "Artifact",
        )
        self.assertEqual(
            self.workspace.derive_attempt_state(attempt.attempt_id).status,
            "succeeded",
        )
        self.assertEqual(
            self.workspace.derive_attempt_state(
                attempt.attempt_id
            ).imported_artifact_digests,
            (artifact.artifact_digest,),
        )
        self.assertEqual(self.workspace.ledger.records(kind="ValidationRecord"), ())
        self.assertEqual(self.workspace.ledger.records(kind="EvidenceEdge"), ())
        self.assertEqual(self.workspace.ledger.records(kind="ClosureRecord"), ())

        # Re-import is idempotent and does not append a duplicate audit event.
        event_count = len(self.workspace.ledger.events(attempt.attempt_id))
        self.workspace.import_candidate(artifact, b"candidate payload")
        self.assertEqual(len(self.workspace.ledger.events(attempt.attempt_id)), event_count)

    def test_schema_invalid_candidate_is_quarantined_before_rejection(self) -> None:
        invalid_envelope = b'{"not":"an Artifact"}'
        payload = b"invalid candidate payload"
        with self.assertRaises(CandidateImportError) as raised:
            self.workspace.import_candidate(invalid_envelope, payload)
        error = raised.exception
        self.assertEqual(
            self.workspace.storage.get_quarantined(
                error.quarantined_envelope_digest
            ),
            invalid_envelope,
        )
        self.assertEqual(
            self.workspace.storage.get_quarantined(error.quarantined_payload_digest),
            payload,
        )
        with self.assertRaises(BlobNotFound):
            self.workspace.storage.get(error.quarantined_payload_digest)
        self.assertEqual(self.workspace.ledger.records(kind="Artifact"), ())

    def test_deterministic_cache_hit_is_a_new_auditable_attempt(self) -> None:
        executor = FakeExecutor()
        first = self.schedule("attempt-cache-source")
        source = self.workspace.run_attempt(
            first.attempt_id, executor, telemetry_context()
        )
        second = self.schedule("attempt-cache-hit")
        hit = self.workspace.run_attempt(
            second.attempt_id, executor, telemetry_context()
        )

        self.assertEqual(executor.calls, 1)
        self.assertFalse(source.cache_hit)
        self.assertTrue(hit.cache_hit)
        self.assertEqual(
            hit.quarantined_output_digests, source.quarantined_output_digests
        )
        self.assertEqual(
            [event.event_type for event in self.workspace.ledger.events(second.attempt_id)],
            ["started", "cache_hit"],
        )
        state = self.workspace.derive_attempt_state(second.attempt_id)
        self.assertEqual(state.status, "succeeded")
        self.assertTrue(state.cache_hit)
        self.assertEqual(hit.telemetry.outcome, "cache_hit")

    def test_nondeterministic_node_bypasses_cache(self) -> None:
        executor = FakeExecutor()
        node = node_spec(deterministic=False)
        first = self.schedule("attempt-random-1", node=node)
        second = self.schedule("attempt-random-2", node=node)
        self.workspace.run_attempt(first.attempt_id, executor, telemetry_context())
        self.workspace.run_attempt(second.attempt_id, executor, telemetry_context())
        self.assertEqual(executor.calls, 2)
        self.assertEqual(self.workspace.ledger.records(kind="ExecutionCacheEntry"), ())

    def test_corrupt_cache_fails_closed_without_execution(self) -> None:
        executor = FakeExecutor()
        source = self.schedule("attempt-cache-corrupt-source")
        run = self.workspace.run_attempt(
            source.attempt_id, executor, telemetry_context()
        )
        self.quarantine_path(run.quarantined_output_digests[0]).write_bytes(b"tampered")
        target = self.schedule("attempt-cache-corrupt-target")

        with self.assertRaises(CacheIntegrityError):
            self.workspace.run_attempt(
                target.attempt_id, executor, telemetry_context()
            )
        self.assertEqual(executor.calls, 1)
        self.assertEqual(
            self.workspace.derive_attempt_state(target.attempt_id).status,
            "scheduled",
        )

    def test_interrupted_attempt_resumes_with_descendant_events(self) -> None:
        attempt = self.schedule(
            "attempt-resume", node=node_spec(deterministic=False)
        )
        self.workspace.begin_attempt(attempt.attempt_id)
        self.assertEqual(
            self.workspace.derive_attempt_state(attempt.attempt_id).status,
            "running",
        )
        result = self.workspace.resume_attempt(
            attempt.attempt_id, FakeExecutor(), telemetry_context()
        )
        events = self.workspace.ledger.events(attempt.attempt_id)
        self.assertEqual(
            [event.event_type for event in events],
            ["started", "recovery_started", "succeeded"],
        )
        self.assertEqual([event.sequence for event in events], [0, 1, 2])
        self.assertEqual(result.execution.exit_status, "succeeded")
        self.assertEqual(
            self.workspace.derive_attempt_state(attempt.attempt_id).recovery_count,
            1,
        )
        self.assertTrue(
            (self.workspace.layout.runs / attempt.attempt_id / "execution-1").is_dir()
        )

    def test_parent_and_input_references_fail_closed(self) -> None:
        with self.assertRaises(RuntimeReferenceError):
            self.schedule("attempt-dangling-parent", parents=("missing-parent",))
        with self.assertRaises(RuntimeReferenceError):
            self.schedule("attempt-dangling-input", inputs=(digest("missing"),))
        with self.assertRaises(KeyError):
            self.workspace.ledger.get_attempt("attempt-dangling-parent")

        parent = self.schedule("attempt-parent")
        child = self.schedule("attempt-child", parents=(parent.attempt_id,))
        self.assertEqual(child.parent_attempt_ids, (parent.attempt_id,))

    def test_schedule_requires_exact_persisted_campaign_binding(self) -> None:
        with self.assertRaises(RuntimeReferenceError):
            self.workspace.schedule_attempt(
                attempt_id="attempt-missing-campaign",
                campaign_id="missing-campaign",
                campaign_activation_digest=digest("missing-activation"),
                node_spec=node_spec(),
                configuration=self.configuration(),
                environment={},
            )
        with self.assertRaises(RuntimeReferenceError):
            self.workspace.schedule_attempt(
                attempt_id="attempt-spec-is-not-activation",
                campaign_id=self.campaign.campaign_id,
                campaign_activation_digest=self.campaign.digest,
                node_spec=node_spec(),
                configuration=self.configuration(),
                environment={},
            )
        with self.assertRaises(RuntimeReferenceError):
            self.workspace.schedule_attempt(
                attempt_id="attempt-wrong-campaign-id",
                campaign_id="other-campaign",
                campaign_activation_digest=self.activation.digest,
                node_spec=node_spec(),
                configuration=self.configuration(),
                environment={},
            )
        with self.assertRaises(KeyError):
            self.workspace.ledger.get_attempt("attempt-missing-campaign")
        with self.assertRaises(KeyError):
            self.workspace.ledger.get_attempt("attempt-spec-is-not-activation")
        with self.assertRaises(KeyError):
            self.workspace.ledger.get_attempt("attempt-wrong-campaign-id")

        scheduled = self.schedule("attempt-activation-bound")
        self.assertEqual(
            scheduled.campaign_activation_digest, self.activation.digest
        )
        self.assertEqual(scheduled.campaign_spec_digest, self.campaign.digest)

    def test_reopen_integrity_and_projection_rebuild(self) -> None:
        attempt = self.schedule("attempt-reopen")
        self.workspace.run_attempt(attempt.attempt_id, FakeExecutor(), telemetry_context())
        workspace_root = self.root / "workspace"
        self.workspace.close()

        with RuntimeWorkspace(workspace_root) as reopened:
            reopened.rebuild_derived_indexes()
            reopened.validate_integrity()
            self.assertEqual(
                reopened.derive_attempt_state(attempt.attempt_id).status,
                "succeeded",
            )

    def test_incomplete_telemetry_is_rejected_before_attempt_start(self) -> None:
        attempt = self.schedule("attempt-incomplete-telemetry")
        with self.assertRaises(IncompleteTelemetryError):
            self.workspace.run_attempt(
                attempt.attempt_id,
                FakeExecutor(),
                None,  # type: ignore[arg-type]
            )
        self.assertEqual(self.workspace.ledger.events(attempt.attempt_id), ())
        with self.assertRaises(IncompleteTelemetryError):
            telemetry_context(peak_memory_bytes=-1)

    def test_timestamp_factory_values_are_strictly_validated(self) -> None:
        invalid_schedule = RuntimeWorkspace(
            self.root / "invalid-schedule-time",
            timestamp_factory=lambda: "not-a-timestamp",
        )
        self.addCleanup(invalid_schedule.close)
        invalid_schedule_fixture = persist_campaign_fixture(invalid_schedule)
        with self.assertRaises(SchemaError):
            invalid_schedule.schedule_attempt(
                attempt_id="attempt-invalid-schedule-time",
                campaign_id=invalid_schedule_fixture.campaign.campaign_id,
                campaign_activation_digest=invalid_schedule_fixture.activation.digest,
                node_spec=node_spec(),
                configuration=self.configuration(),
                environment={},
            )

        invalid_event = RuntimeWorkspace(
            self.root / "invalid-event-time",
            timestamp_factory=lambda: "not-a-timestamp",
        )
        self.addCleanup(invalid_event.close)
        invalid_event_fixture = persist_campaign_fixture(invalid_event)
        invalid_event.schedule_attempt(
            attempt_id="attempt-invalid-event-time",
            campaign_id=invalid_event_fixture.campaign.campaign_id,
            campaign_activation_digest=invalid_event_fixture.activation.digest,
            node_spec=node_spec(),
            configuration=self.configuration(),
            environment={},
            scheduled_at="2026-08-11T00:00:00Z",
        )
        with self.assertRaises(SchemaError):
            invalid_event.begin_attempt("attempt-invalid-event-time")
        self.assertEqual(
            invalid_event.ledger.events("attempt-invalid-event-time"), ()
        )

        timestamps = iter(("2026-08-11T00:00:01Z", "not-a-timestamp"))
        invalid_telemetry = RuntimeWorkspace(
            self.root / "invalid-telemetry-time",
            timestamp_factory=lambda: next(timestamps),
        )
        self.addCleanup(invalid_telemetry.close)
        invalid_telemetry_fixture = persist_campaign_fixture(invalid_telemetry)
        invalid_telemetry.schedule_attempt(
            attempt_id="attempt-invalid-telemetry-time",
            campaign_id=invalid_telemetry_fixture.campaign.campaign_id,
            campaign_activation_digest=invalid_telemetry_fixture.activation.digest,
            node_spec=node_spec(deterministic=False),
            configuration=self.configuration(),
            environment={},
            scheduled_at="2026-08-11T00:00:00Z",
        )
        with self.assertRaises(SchemaError):
            invalid_telemetry.run_attempt(
                "attempt-invalid-telemetry-time",
                FakeExecutor(),
                telemetry_context(),
            )
        self.assertEqual(
            [
                event.event_type
                for event in invalid_telemetry.ledger.events(
                    "attempt-invalid-telemetry-time"
                )
            ],
            ["started"],
        )

    def test_chronology_rejects_pre_activation_schedule_and_backdated_events(
        self,
    ) -> None:
        with self.assertRaisesRegex(RuntimeReferenceError, "predates campaign activation"):
            self.workspace.schedule_attempt(
                attempt_id="attempt-before-activation",
                campaign_id=self.campaign.campaign_id,
                campaign_activation_digest=self.activation.digest,
                node_spec=node_spec(),
                configuration=self.configuration(),
                environment={},
                scheduled_at="2026-08-09T23:59:59Z",
            )
        with self.assertRaises(KeyError):
            self.workspace.ledger.get_attempt("attempt-before-activation")

        event_times = iter(
            ("2026-08-11T00:00:10Z", "2026-08-11T00:00:09Z")
        )
        backdated_event = RuntimeWorkspace(
            self.root / "backdated-event",
            timestamp_factory=lambda: next(event_times),
        )
        self.addCleanup(backdated_event.close)
        fixture = persist_campaign_fixture(backdated_event)
        attempt = backdated_event.schedule_attempt(
            attempt_id="attempt-backdated-start",
            campaign_id=fixture.campaign.campaign_id,
            campaign_activation_digest=fixture.activation.digest,
            node_spec=node_spec(),
            configuration=self.configuration(),
            environment={},
        )
        self.assertEqual(attempt.scheduled_at, "2026-08-11T00:00:10Z")
        with self.assertRaisesRegex(RuntimeReferenceError, "preceding AttemptEvent"):
            backdated_event.begin_attempt(attempt.attempt_id)
        self.assertEqual(backdated_event.ledger.events(attempt.attempt_id), ())

    def test_chronology_rejects_backdated_telemetry_and_terminal_event(self) -> None:
        telemetry_times = iter(
            ("2026-08-11T00:00:01Z", "2026-08-11T00:00:00Z")
        )
        backdated_telemetry = RuntimeWorkspace(
            self.root / "backdated-telemetry",
            timestamp_factory=lambda: next(telemetry_times),
        )
        self.addCleanup(backdated_telemetry.close)
        fixture = persist_campaign_fixture(backdated_telemetry)
        backdated_telemetry.schedule_attempt(
            attempt_id="attempt-backdated-telemetry",
            campaign_id=fixture.campaign.campaign_id,
            campaign_activation_digest=fixture.activation.digest,
            node_spec=node_spec(deterministic=False),
            configuration=self.configuration(),
            environment={},
            scheduled_at="2026-08-11T00:00:00Z",
        )
        with self.assertRaisesRegex(RuntimeReferenceError, "AttemptTelemetry.timestamp"):
            backdated_telemetry.run_attempt(
                "attempt-backdated-telemetry",
                FakeExecutor(),
                telemetry_context(),
            )
        self.assertEqual(
            [
                event.event_type
                for event in backdated_telemetry.ledger.events(
                    "attempt-backdated-telemetry"
                )
            ],
            ["started"],
        )

        terminal_times = iter(
            (
                "2026-08-11T00:00:01Z",
                "2026-08-11T00:00:03Z",
                "2026-08-11T00:00:02Z",
            )
        )
        backdated_terminal = RuntimeWorkspace(
            self.root / "backdated-terminal",
            timestamp_factory=lambda: next(terminal_times),
        )
        self.addCleanup(backdated_terminal.close)
        fixture = persist_campaign_fixture(backdated_terminal)
        backdated_terminal.schedule_attempt(
            attempt_id="attempt-backdated-terminal",
            campaign_id=fixture.campaign.campaign_id,
            campaign_activation_digest=fixture.activation.digest,
            node_spec=node_spec(deterministic=False),
            configuration=self.configuration(),
            environment={},
            scheduled_at="2026-08-11T00:00:00Z",
        )
        with self.assertRaisesRegex(RuntimeReferenceError, "predates its AttemptTelemetry"):
            backdated_terminal.run_attempt(
                "attempt-backdated-terminal",
                FakeExecutor(),
                telemetry_context(),
            )
        self.assertEqual(
            [
                event.event_type
                for event in backdated_terminal.ledger.events(
                    "attempt-backdated-terminal"
                )
            ],
            ["started"],
        )

    def test_local_executor_success_flows_through_quarantine(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        code = (
            "import os,pathlib; "
            "p=pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'])/'answer.bin'; "
            "p.write_bytes(b'42'); print('local-ok')"
        )
        attempt = self.schedule(
            "attempt-local", configuration=self.configuration(code)
        )
        result = self.workspace.run_attempt(
            attempt.attempt_id, LocalExecutor(), telemetry_context()
        )
        self.assertEqual(result.execution.exit_status, "succeeded", result.execution.stderr)
        self.assertEqual(
            self.workspace.storage.get_quarantined(
                result.quarantined_output_digests[0]
            ),
            b"42",
        )
        with self.assertRaises(BlobNotFound):
            self.workspace.storage.get(result.quarantined_output_digests[0])


if __name__ == "__main__":
    unittest.main()
