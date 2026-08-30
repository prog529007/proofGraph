from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, replace
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import ResearchNodeTelemetry, wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research import single_vm_launch as launch_module
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.distributed_archive import (
    GitRepositoryIdentity,
    restore_campaign_archive,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.distributed_static import (
    StaticCoordinatorEndpoint,
    StaticDistributedTopology,
    StaticWorkerEnrollment,
)
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.live_readiness_canary import (
    ConcurrentLiveReadinessReport,
    LiveReadinessActionEvidence,
    build_live_readiness_requests,
    write_live_readiness_report,
)
from proofgraph_research.models import CheckedResearchAttempt, bind_check_outcome
from proofgraph_research.single_vm_launch import (
    PINNED_COORDINATOR_PORT,
    PINNED_REQUIRED_BINARIES,
    PINNED_WORKER_COUNT,
    PinnedSingleVMLaunchManifest,
    PinnedSingleVMPathLayout,
    worker_principal_id,
)
from proofgraph_research.single_vm_processes import (
    PINNED_PROCESS_EVENT_PROFILE,
    PINNED_PROCESS_PLAN_PROFILE,
    PINNED_PROCESS_ROLES,
)
from proofgraph_spider_research.end_to_end_live import (
    SpiderLiveCodexBoundaryManifest,
    SpiderLiveRuntimeRootIdentity,
)
from proofgraph_target_pilots.campaign import TOTAL_COLORING_LEMMA_ACTION_KIND
from proofgraph_target_pilots.live_launch_permit import (
    TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS,
    TotalColoringLiveLaunchPermit,
    write_total_coloring_live_launch_permit,
)
from proofgraph_target_pilots.synthesis import (
    TotalColoringSynthesisChecker,
    TotalColoringSynthesisStageTask,
    _fixture_stage_payload,
    total_coloring_synthesis_output_media_type,
)
from proofgraph_target_pilots.theorem import (
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringLemmaChecker,
    TotalColoringLemmaTask,
    TotalColoringSkepticChecker,
    TotalColoringSkepticReport,
    TotalColoringSkepticTask,
)
from proofgraph_target_pilots.theorem_scale_archive import (
    THEOREM_SCALE_ARCHIVE_INDEX_RECORD_KIND,
    TotalColoringTheoremScaleArchiveError,
    TotalColoringTheoremScaleWaveArchiveIndex,
    create_total_coloring_theorem_scale_wave_archive,
    materialize_total_coloring_theorem_scale_wave_archive_metadata,
    reopen_total_coloring_theorem_scale_wave_archive,
)
from proofgraph_target_pilots.theorem_scale_corpus import (
    build_total_coloring_theorem_scale_corpus,
    publish_total_coloring_theorem_scale_corpus,
)
from proofgraph_target_pilots import theorem_scale_distributed as distributed_module
from proofgraph_target_pilots.theorem_scale_distributed import (
    BOOTSTRAP_FILENAME,
    BOUNDARY_FILENAME,
    CORPUS_FILENAME,
    PERMIT_DIRECTORY,
    PLAN_FILENAME,
    PRIOR_REPORT_FILENAME,
    READINESS_DIRECTORY,
    REPORT_FILENAME,
    RESOLUTION_FILENAME,
    RUNNER_FILENAME,
    TARGET_FILENAME,
    THEOREM_SCALE_VERIFICATION_PROFILE,
    VERIFICATION_DIRECTORY,
    main as theorem_scale_distributed_main,
)
from proofgraph_target_pilots.theorem_scale_review import (
    TOTAL_COLORING_WAVE_C_REVIEW_FILENAME,
    TotalColoringWaveCHumanReview,
    create_total_coloring_wave_c_human_review,
)
from proofgraph_target_pilots.theorem_scale_plan import (
    WAVE_A,
    WAVE_B,
    WAVE_C,
    TotalColoringTheoremScalePlan,
    TotalColoringWaveResolution,
    build_total_coloring_theorem_scale_plan,
    materialize_total_coloring_wave_runner_payload,
    resolve_total_coloring_wave,
)
from proofgraph_target_pilots.theorem_scale_runner import (
    PreparedTotalColoringTheoremScaleWave,
    TotalColoringTheoremScaleWaveReport,
    finalize_total_coloring_theorem_scale_wave,
    prepare_total_coloring_theorem_scale_wave,
)


REPOSITORY = Path(__file__).resolve().parent.parent


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _write_owner(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    path.chmod(0o600)


class _FailFirstLemma:
    """Exercise the live two-strategy fallback without weakening checkers."""

    interface_version = "proofgraph.test/fail-first-theorem-scale-lemma@1"

    def __init__(self, delegate: _LiveDeterministicLocalExecutor):
        self.delegate = delegate

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        if (
            action.binding.action_kind == TOTAL_COLORING_LEMMA_ACTION_KIND
            and action.binding.strategy_id == "codex-local-lemma-v1"
        ):
            return CheckedResearchAttempt(
                action,
                None,
                ResearchNodeTelemetry(
                    node_envelope_digest=action.envelope.payload_digest,
                    worker_identity_digest=action.binding.worker_identity_digest,
                    outcome="inconclusive",
                    submission_digest=None,
                    diagnostic="exercise the independent bounded fallback",
                    measurement_state="measured",
                    wall_time_ms=1,
                    peak_memory_bytes=0,
                    tool_calls=0,
                    network_requests=0,
                ),
                None,
            )
        return self.delegate.execute(action, resolved_inputs)


def _checked_attempt(action, resolved_inputs, payload, media_type, checker):  # type: ignore[no-untyped-def]
    submission = wrap_worker_outputs(
        action.envelope,
        action.binding.worker_identity_digest,
        ((media_type, payload),),
    )
    checked = bind_check_outcome(
        action,
        submission,
        checker.check(action.envelope, submission, resolved_inputs),
    )
    return CheckedResearchAttempt(
        action,
        submission,
        ResearchNodeTelemetry(
            node_envelope_digest=action.envelope.payload_digest,
            worker_identity_digest=action.binding.worker_identity_digest,
            outcome="submitted",
            submission_digest=submission.payload_digest,
            diagnostic="deterministic live-route archive fixture",
            measurement_state="measured",
            wall_time_ms=1,
            peak_memory_bytes=0,
            tool_calls=0,
            network_requests=0,
        ),
        checked,
    )


class _LiveDeterministicLocalExecutor:
    interface_version = "proofgraph.test/live-route-local-fixture@1"

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        if action.binding.action_kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
            task = TotalColoringLemmaTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = TotalColoringLemmaCandidate(
                task_payload_digest=task.payload_digest,
                source_handoff_payload_digests=task.source_handoff_payload_digests,
                candidate_id="archive-live-route-local-extension",
                hypotheses=("The exact checked local handoff is available.",),
                conclusion="A bounded recoloring step isolates the next obligation.",
                mechanism="Deterministic archive replay fixture.",
                proof_obligations=("Prove the recoloring step preserves conflicts.",),
            ).to_bytes()
            return _checked_attempt(
                action,
                resolved_inputs,
                payload,
                TOTAL_COLORING_LEMMA_MEDIA_TYPE,
                TotalColoringLemmaChecker(),
            )
        task = TotalColoringSkepticTask.from_bytes(
            resolved_inputs[action.envelope.target_digest]
        )
        payload = TotalColoringSkepticReport(
            task_payload_digest=task.payload_digest,
            lemma_candidate_payload_digest=task.lemma_candidate_payload_digest,
            disposition="blocked",
            blocking_obligations=("The finite fixture is not a universal proof.",),
            generalization_risks=("Local evidence may not cover all graphs.",),
            recommended_next_actions=("Resolve the explicit obstruction measure.",),
        ).to_bytes()
        return _checked_attempt(
            action,
            resolved_inputs,
            payload,
            TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
            TotalColoringSkepticChecker(),
        )


class _LiveDeterministicSynthesisExecutor:
    interface_version = "proofgraph.test/live-route-synthesis-fixture@1"

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        task = TotalColoringSynthesisStageTask.from_bytes(
            resolved_inputs[action.envelope.target_digest]
        )
        return _checked_attempt(
            action,
            resolved_inputs,
            _fixture_stage_payload(task),
            total_coloring_synthesis_output_media_type(task.stage),
            TotalColoringSynthesisChecker(task.stage),
        )


@dataclass(slots=True)
class _WaveFixture:
    paths: PinnedSingleVMPathLayout
    store: FilesystemContentAddressedStore
    launch: PinnedSingleVMLaunchManifest
    plan: TotalColoringTheoremScalePlan
    resolution: TotalColoringWaveResolution
    prepared: PreparedTotalColoringTheoremScaleWave
    report: TotalColoringTheoremScaleWaveReport
    permit_digest: str
    readiness_digest: str


class TotalColoringTheoremScaleArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-theorem-scale-archive-test-"
        )
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.runs_root = self.root / "runs"
        self.repository_root = self.root / "repository"
        self.auth_file = self.root / "auth" / "auth.json"
        self.runs_root.mkdir()
        self.repository_root.mkdir()
        self.auth_file.parent.mkdir()
        self.auth_file.write_bytes(b'{"token":"excluded-test-secret"}\n')
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(
            mock.patch.object(launch_module, "PINNED_RUNS_ROOT", self.runs_root)
        )
        self.patches.enter_context(
            mock.patch.object(
                launch_module, "PINNED_REPOSITORY_ROOT", self.repository_root
            )
        )
        self.patches.enter_context(
            mock.patch.object(
                launch_module, "PINNED_CODEX_AUTH_FILE", self.auth_file
            )
        )
        self.target_payload = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]
        self.git_identity = GitRepositoryIdentity(commit="a" * 40, tree="b" * 40)
        self.boundary = self._boundary_manifest()
        self._next_run = 0

    def _boundary_manifest(self) -> SpiderLiveCodexBoundaryManifest:
        runtime = self.root / "runtime"
        runtime.mkdir()
        codex = runtime / "codex"
        codex.write_bytes(b"#!/bin/sh\nexit 0\n")
        codex.chmod(codex.stat().st_mode | stat.S_IXUSR)
        bwrap = runtime / "bwrap"
        bwrap.write_bytes(b"fixture-bwrap")
        bwrap.chmod(bwrap.stat().st_mode | stat.S_IXUSR)
        codex_payload = codex.read_bytes()
        bwrap_payload = bwrap.read_bytes()
        return SpiderLiveCodexBoundaryManifest(
            model="gpt-5.6-sol",
            codex_executable_path=codex.as_posix(),
            codex_executable_digest=sha256_digest(codex_payload),
            codex_executable_size_bytes=len(codex_payload),
            bubblewrap_executable_path=bwrap.as_posix(),
            bubblewrap_executable_digest=sha256_digest(bwrap_payload),
            bubblewrap_executable_size_bytes=len(bwrap_payload),
            ripgrep_executable_path=codex.as_posix(),
            read_only_runtime_roots=(codex.as_posix(),),
            read_only_runtime_root_identities=(
                SpiderLiveRuntimeRootIdentity(
                    path=codex.as_posix(),
                    kind="file",
                    mode=stat.S_IMODE(codex.stat().st_mode),
                    payload_digest=sha256_digest(codex_payload),
                    entry_count=1,
                    total_bytes=len(codex_payload),
                ),
            ),
            lean_toolchain_root_path=None,
            lean_toolchain_digest=None,
            lean_toolchain_identity_profile=None,
            lean_launcher_root_path=None,
            lean_launcher_root_identity=None,
            lean_launcher_manifest_digest=None,
            lean_launcher_identity_profile=None,
            codex_home_path=(self.root / "codex-home").as_posix(),
            scratch_root_path=(self.root / "scratch").as_posix(),
        )

    def _downstream_bindings(
        self,
        plan: TotalColoringTheoremScalePlan,
        wave_id: str,
        prior: _WaveFixture,
        destination: FilesystemContentAddressedStore,
    ) -> tuple[tuple[str, str, str, str, str], ...]:
        indexed = {
            (prior.report.wave_id, campaign_id, role): (media, digest_value)
            for campaign_id, role, media, digest_value in prior.report.output_index
        }
        rows = []
        for source_wave, campaign_id, role, media in plan.wave(
            wave_id
        ).required_artifacts:
            observed_media, digest_value = indexed[(source_wave, campaign_id, role)]
            self.assertEqual(observed_media, media)
            destination.put(
                prior.store.get(digest_value), expected_id=digest_value
            )
            rows.append((source_wave, campaign_id, role, media, digest_value))
        return tuple(rows)

    def _topology(
        self,
        prepared: PreparedTotalColoringTheoremScaleWave,
        coordinator_identity: str,
    ) -> StaticDistributedTopology:
        return StaticDistributedTopology(
            coordinator=StaticCoordinatorEndpoint(
                coordinator_id="proofgraph-coordinator",
                base_url=f"https://127.0.0.1:{PINNED_COORDINATOR_PORT}",
                coordinator_identity_digest=coordinator_identity,
                server_certificate_digest=_digest("server-certificate"),
            ),
            broker_backend_identity_digest=_digest("broker-backend"),
            object_service_identity_digest=_digest("object-service"),
            campaign_digests=tuple(
                digest_value for digest_value, _campaign in prepared.campaign_ids_by_digest
            ),
            workers=tuple(
                StaticWorkerEnrollment(
                    principal_id=worker_principal_id(slot),
                    bootstrap_manifest_digest=prepared.bootstrap_manifest_digest,
                    client_certificate_digest=_digest(f"worker-certificate-{slot}"),
                    capabilities=prepared.route_inventory,
                )
                for slot in range(PINNED_WORKER_COUNT)
            ),
        )

    def _write_launch_evidence(
        self,
        paths: PinnedSingleVMPathLayout,
        prepared: PreparedTotalColoringTheoremScaleWave,
        *,
        coordinator_exit_code: int,
        coordinator_terminated: bool = False,
    ) -> tuple[str, str]:
        actions = []
        for index, (envelope, _inputs) in enumerate(build_live_readiness_requests()):
            source = envelope.node_id == "live-readiness-source"
            actions.append(
                LiveReadinessActionEvidence(
                    node_id=envelope.node_id,
                    envelope_digest=envelope.payload_digest,
                    target_digest=envelope.target_digest,
                    output_digest=_digest(f"readiness-output-{self._next_run}-{index}"),
                    started_offset_ms=index,
                    finished_offset_ms=100 + index,
                    wall_time_ms=100,
                    event_count=6,
                    tool_calls=2,
                    network_requests=1 if source else 0,
                    source_url=(
                        "https://arxiv.org/abs/2507.12737" if source else None
                    ),
                )
            )
        readiness = ConcurrentLiveReadinessReport(
            model=self.boundary.model,
            actions=tuple(actions),
            overlap_ms=99,
        )
        readiness_root = paths.run_root / READINESS_DIRECTORY
        readiness_root.mkdir(mode=0o700)
        readiness_root.chmod(0o700)
        readiness_path = readiness_root / "fixture-readiness.json"
        readiness_digest = write_live_readiness_report(readiness, readiness_path)
        modified_ns = readiness_path.stat().st_mtime_ns
        issued_ms = modified_ns // 1_000_000
        permit = TotalColoringLiveLaunchPermit(
            model=self.boundary.model,
            live_readiness_report_digest=readiness_digest,
            live_readiness_report_modified_at_unix_ns=modified_ns,
            git_identity=self.git_identity,
            target_snapshot_digest=sha256_digest(self.target_payload),
            bootstrap_digest=prepared.bootstrap_manifest_digest,
            issued_at_unix_ms=issued_ms,
            expires_at_unix_ms=issued_ms + TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS,
        )
        permit_root = paths.run_root / PERMIT_DIRECTORY
        permit_root.mkdir(mode=0o700)
        permit_root.chmod(0o700)
        permit_digest = permit.payload_digest
        write_total_coloring_live_launch_permit(
            permit,
            permit_root / f"{permit_digest.removeprefix('sha256:')}.json",
        )
        verification_root = paths.run_root / VERIFICATION_DIRECTORY
        verification_root.mkdir(mode=0o700)
        verification_root.chmod(0o700)
        for role in PINNED_PROCESS_ROLES:
            _write_owner(
                verification_root / f"{role}.json",
                canonical_json_bytes(
                    {
                        "authority_effect": "none",
                        "bootstrap_manifest_digest": (
                            prepared.bootstrap_manifest_digest
                        ),
                        "live_launch_permit_digest": permit_digest,
                        "live_readiness_report_digest": readiness_digest,
                        "mathematical_authority": False,
                        "profile": THEOREM_SCALE_VERIFICATION_PROFILE,
                        "role": role,
                        "schema_version": 1,
                    }
                ),
            )

        generation_root = paths.ui_root / "processes" / "generation-0001"
        generation_root.mkdir(parents=True, mode=0o700)
        generation_root.parent.chmod(0o700)
        generation_root.chmod(0o700)
        commands = [
            {
                "argv": [
                    "/usr/bin/env",
                    "python3",
                    role,
                    "--bootstrap-manifest-digest",
                    prepared.bootstrap_manifest_digest,
                    "--live-launch-permit-digest",
                    permit_digest,
                    "--live-readiness-report-digest",
                    readiness_digest,
                ],
                "role": role,
            }
            for role in PINNED_PROCESS_ROLES
        ]
        _write_owner(
            generation_root / "command-plan.json",
            canonical_json_bytes(
                {
                    "authority_effect": "none",
                    "commands": commands,
                    "profile": PINNED_PROCESS_PLAN_PROFILE,
                    "working_directory": self.repository_root.as_posix(),
                }
            ),
        )
        lifecycle_rows = [
            ("generation-prepared", None, None),
            ("fleet-ready", None, None),
        ]
        if coordinator_terminated:
            lifecycle_rows.append(("terminate-sent", None, 12345))
        lifecycle_rows.extend(
            (
                ("exited", coordinator_exit_code, None),
                ("fleet-stopped", None, None),
            )
        )
        lifecycle = []
        for sequence, (event, exit_code, pid) in enumerate(
            lifecycle_rows, start=1
        ):
            lifecycle.append(
                canonical_json_bytes(
                    {
                        "authority_effect": "none",
                        "event": event,
                        "exit_code": exit_code,
                        "generation": 1,
                        "pid": pid,
                        "profile": PINNED_PROCESS_EVENT_PROFILE,
                        "role": "coordinator",
                        "sequence": sequence,
                    }
                )
                + b"\n"
            )
        _write_owner(generation_root / "lifecycle.jsonl", b"".join(lifecycle))
        return permit_digest, readiness_digest

    def _populate_broker(
        self,
        paths: PinnedSingleVMPathLayout,
        store: FilesystemContentAddressedStore,
        prepared: PreparedTotalColoringTheoremScaleWave,
    ) -> None:
        ledger = SQLiteLedger(paths.authority_ledger_path)
        broker = ExperimentalSQLiteResearchBroker(paths.broker_database_path, store)
        try:
            journal = ResearchJournal(ledger, store)
            for slot in prepared.slots:
                state = journal.resume(slot.campaign_digest)
                for ordinal, decision in enumerate(state.decisions):
                    action = journal.load_proposed_action(
                        decision.selected_action_digest
                    )
                    work = ResearchWorkOrder.bind(decision, action)
                    broker.publish(work, action)
                    if ordinal >= len(state.step_terminals):
                        continue
                    terminal = state.step_terminals[ordinal]
                    lease = broker.claim(
                        f"fixture-worker-{decision.ordinal % 2}:consumer",
                        action.binding.worker_identity_digest,
                        action.binding.checker_identity_digest,
                    )
                    self.assertIsNotNone(lease)
                    assert lease is not None
                    attempt = journal.load_checked_attempt(
                        action_digest=decision.selected_action_digest,
                        submission_digest=terminal.submission_digest,
                        telemetry_digest=terminal.telemetry_digest,
                        check_result_digest=terminal.check_result_digest,
                    )
                    completion = broker.complete(lease, attempt)
                    broker.acknowledge(work.work_digest, completion.completion_digest)
            broker.check_integrity()
        finally:
            broker.close()
            ledger.close()

    def _build_wave(
        self,
        wave_id: str,
        *,
        prior: _WaveFixture | None = None,
        fail_first_lemma: bool = False,
        partial: bool = False,
        partial_elapsed_wall_time_ms: int | None = None,
        partial_open_model_decision: bool = False,
        operator_stop: bool = False,
    ) -> _WaveFixture:
        if partial_open_model_decision and (not partial or wave_id != WAVE_A):
            raise AssertionError(
                "open-model partial fixture is defined only for partial Wave A"
            )
        if operator_stop and not partial:
            raise AssertionError("operator-stop fixture must be partial")
        self._next_run += 1
        paths = PinnedSingleVMPathLayout(
            run_id=f"theorem-scale-archive-{self._next_run:02d}"
        )
        paths.run_root.mkdir(parents=True)
        store = FilesystemContentAddressedStore(paths.authority_store_root)
        plan = build_total_coloring_theorem_scale_plan(self.target_payload)
        if wave_id == WAVE_A:
            bindings = publish_total_coloring_theorem_scale_corpus(
                store, self.target_payload, plan=plan
            )
        else:
            if prior is None:
                raise AssertionError("downstream fixture lacks prior wave")
            bindings = self._downstream_bindings(plan, wave_id, prior, store)
        resolution = resolve_total_coloring_wave(plan, wave_id, bindings)
        runner_payload = materialize_total_coloring_wave_runner_payload(
            plan, resolution
        )
        prior_actions = 0 if prior is None else prior.report.aggregate_model_actions
        prepared = prepare_total_coloring_theorem_scale_wave(
            plan=plan,
            resolution=resolution,
            runner_payload=runner_payload,
            store=store,
            fixture=False,
            model=self.boundary.model,
            boundary_manifest_digest=self.boundary.payload_digest,
            prior_model_actions=prior_actions,
        )
        for payload, expected in (
            (self.target_payload, plan.target_snapshot_digest),
            (plan.to_bytes(), plan.payload_digest),
            (resolution.to_bytes(), resolution.payload_digest),
            (runner_payload, sha256_digest(runner_payload)),
            (self.boundary.to_bytes(), self.boundary.payload_digest),
            (prepared.bootstrap_payload(), prepared.bootstrap_manifest_digest),
        ):
            store.put(payload, expected_id=expected)

        coordinator_identity = _digest(
            f"coordinator:{prepared.bootstrap_manifest_digest}"
        )
        topology = self._topology(prepared, coordinator_identity)
        launch = PinnedSingleVMLaunchManifest(
            run_id=paths.run_id,
            topology_digest=topology.topology_digest,
            coordinator_identity_digest=coordinator_identity,
            bootstrap_manifest_digest=prepared.bootstrap_manifest_digest,
            campaign_digests=tuple(
                digest_value for digest_value, _campaign in prepared.campaign_ids_by_digest
            ),
            route_inventory=prepared.route_inventory,
            worker_route_assignments=tuple(
                prepared.route_inventory for _slot in range(PINNED_WORKER_COUNT)
            ),
            binary_bindings=tuple(
                (name, f"/opt/proofgraph/bin/{name}")
                for name in PINNED_REQUIRED_BINARIES
            ),
            paths=paths,
        )
        paths.launch_manifest_path.write_bytes(launch.to_bytes())
        paths.topology_path.write_bytes(topology.to_bytes())
        owner_records = (
            (TARGET_FILENAME, self.target_payload),
            (PLAN_FILENAME, plan.to_bytes()),
            (RESOLUTION_FILENAME, resolution.to_bytes()),
            (RUNNER_FILENAME, runner_payload),
            (BOOTSTRAP_FILENAME, prepared.bootstrap_payload()),
            (BOUNDARY_FILENAME, self.boundary.to_bytes()),
        )
        for name, payload in owner_records:
            _write_owner(paths.run_root / name, payload)
        if wave_id == WAVE_A:
            corpus = build_total_coloring_theorem_scale_corpus(
                self.target_payload, plan=plan
            )
            _write_owner(paths.run_root / CORPUS_FILENAME, corpus.to_bytes())
        elif prior is not None:
            _write_owner(
                paths.run_root / PRIOR_REPORT_FILENAME, prior.report.to_bytes()
            )
            store.put(
                prior.report.to_bytes(), expected_id=prior.report.payload_digest
            )

        exit_code = 2 if partial else 0
        permit_digest, readiness_digest = self._write_launch_evidence(
            paths,
            prepared,
            coordinator_exit_code=exit_code,
            coordinator_terminated=operator_stop,
        )
        bound = prepared.bind_live_launch_evidence(
            live_launch_permit_digest=permit_digest,
            live_readiness_report_digest=readiness_digest,
        )
        ledger = SQLiteLedger(paths.authority_ledger_path)
        try:
            journal = ResearchJournal(ledger, store)
            if partial:
                for slot in bound.slots:
                    journal.persist_initial_graph(slot.initial_graph)
                    journal.append_campaign(slot.spec)
                if partial_open_model_decision:
                    slot = bound.slots[0]
                    router = bound.build_executor_router(
                        lambda _descriptor: _LiveDeterministicLocalExecutor()
                    )
                    campaign_runner = ResearchCampaignRunner(journal, router)
                    for _step in range(6):
                        decision = campaign_runner.advance_to_open_decision(
                            slot.spec, slot.initial_graph, slot.adapter
                        )
                        if not hasattr(decision, "selected_action_digest"):
                            self.fail("partial fixture sealed before its model decision")
                        action = journal.load_proposed_action(
                            decision.selected_action_digest
                        )
                        if action.binding.action_kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
                            break
                        resolved = {
                            digest_value: store.get(digest_value)
                            for digest_value in {
                                action.envelope.target_digest,
                                *action.envelope.context_digests,
                            }
                        }
                        attempt = router.execute(action, resolved)
                        campaign_runner.accept_checked_attempt(
                            slot.campaign_digest, slot.adapter, attempt
                        )
                    else:
                        self.fail("partial fixture did not open a model decision")
                results = ()
                extra_failures = (
                    ("wave-wall-time-exceeded",)
                    if partial_elapsed_wall_time_ms is not None
                    else (
                        distributed_module.THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON,
                    )
                    if operator_stop
                    else ("fixture-stopped-before-first-action",)
                )
            else:
                if wave_id == WAVE_A:
                    local_executor = _LiveDeterministicLocalExecutor()
                    model_executor = (
                        _FailFirstLemma(local_executor)
                        if fail_first_lemma
                        else local_executor
                    )
                else:
                    model_executor = _LiveDeterministicSynthesisExecutor()
                router = bound.build_executor_router(
                    lambda _descriptor: model_executor
                )
                campaign_runner = ResearchCampaignRunner(journal, router)
                results = tuple(
                    campaign_runner.run(slot.spec, slot.initial_graph, slot.adapter)
                    for slot in bound.slots
                )
                extra_failures = ()
            report = finalize_total_coloring_theorem_scale_wave(
                bound,
                results,
                elapsed_wall_time_ms=(
                    1
                    if partial_elapsed_wall_time_ms is None
                    else partial_elapsed_wall_time_ms
                ),
                maximum_overlapping_distinct_campaign_leases=2,
                human_reviewed_credible_architectures=(
                    0 if wave_id == WAVE_C else 1
                ),
                extra_failure_reasons=extra_failures,
            )
            if partial_open_model_decision:
                report = replace(
                    report,
                    model_actions=1,
                    aggregate_model_actions=prior_actions + 1,
                )
                report.__post_init__()
                store.put(report.to_bytes(), expected_id=report.payload_digest)
        finally:
            ledger.close()
        if not partial or partial_open_model_decision:
            self._populate_broker(paths, store, bound)
        else:
            broker = ExperimentalSQLiteResearchBroker(
                paths.broker_database_path, store
            )
            broker.close()
        _write_owner(paths.run_root / REPORT_FILENAME, report.to_bytes())
        return _WaveFixture(
            paths=paths,
            store=store,
            launch=launch,
            plan=plan,
            resolution=resolution,
            prepared=bound,
            report=report,
            permit_digest=permit_digest,
            readiness_digest=readiness_digest,
        )

    def _wave_c_review(
        self,
        wave: _WaveFixture,
        *,
        credible: bool = True,
    ) -> TotalColoringWaveCHumanReview:
        revised_digest = next(
            digest_value
            for _campaign, role, _media, digest_value in wave.report.output_index
            if role == "revised-reduction-architecture"
        )
        return create_total_coloring_wave_c_human_review(
            wave.plan,
            wave.report,
            wave.store,
            expected_terminal_report_digest=wave.report.payload_digest,
            expected_revised_architecture_digest=revised_digest,
            reviewer_id="archive-reviewer",
            review_notes=(
                "I inspected the exact revised architecture and second critic; "
                "the artifact is credible only for another research pass."
            ),
            credible_for_followup=credible,
        )

    def test_wave_a_source_archive_reopens_and_publishes_exact_wave_b_handoff(
        self,
    ) -> None:
        wave = self._build_wave(WAVE_A)
        result = create_total_coloring_theorem_scale_wave_archive(
            wave.paths.run_root,
            self.root / "wave-a-archive",
            git_identity=self.git_identity,
        )
        replay = result.target_replay
        self.assertEqual(replay.wave_id, WAVE_A)
        self.assertEqual(replay.outcome, "success")
        self.assertTrue(replay.promotion_passed)
        self.assertEqual(len(replay.campaigns), 12)
        self.assertTrue(all(item.completed_steps == 4 for item in replay.campaigns))
        self.assertEqual(len(replay.output_index), 48)
        self.assertIsNotNone(replay.next_wave_resolution_digest)
        self.assertFalse(replay.mathematical_authority)
        ordinary = set(result.generic_reopen.ordinary_content_ids)
        self.assertTrue(
            {
                wave.prepared.bootstrap_manifest_digest,
                wave.plan.payload_digest,
                wave.resolution.payload_digest,
                wave.report.payload_digest,
                wave.permit_digest,
                wave.readiness_digest,
                result.index.process_command_plan_digest,
                result.index.process_lifecycle_digest,
                *(
                    digest_value
                    for _role, digest_value
                    in result.index.process_verification_digests
                ),
                result.index.payload_digest,
                replay.next_wave_resolution_digest,
            }.issubset(ordinary)
        )

        restored = self.root / "wave-a-restored"
        restore_campaign_archive(
            self.root / "wave-a-archive",
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        independently_reopened = reopen_total_coloring_theorem_scale_wave_archive(
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        self.assertEqual(independently_reopened, replay)

        with (
            mock.patch(
                "proofgraph_research.distributed_archive.capture_git_identity",
                return_value=self.git_identity,
            ) as capture_identity,
            mock.patch(
                "proofgraph_target_pilots.theorem_scale_archive."
                "create_total_coloring_theorem_scale_wave_archive",
                return_value=result,
            ),
            redirect_stdout(io.StringIO()) as output,
        ):
            exit_code = theorem_scale_distributed_main(
                [
                    "archive",
                    "--run-root",
                    wave.paths.run_root.as_posix(),
                    "--archive-root",
                    (self.root / "cli-archive").as_posix(),
                ]
            )
        self.assertEqual(exit_code, 0)
        capture_identity.assert_called_once_with(
            distributed_module.PINNED_REPOSITORY_ROOT
        )
        archive_output = json.loads(output.getvalue())
        self.assertEqual(
            archive_output["archive_manifest_digest"],
            result.manifest.manifest_digest,
        )
        self.assertTrue(archive_output["base_promotion_passed"])
        self.assertTrue(archive_output["effective_promotion_passed"])
        self.assertIsNone(archive_output["wave_c_human_review_digest"])
        self.assertEqual(
            archive_output["process_command_plan_digest"],
            replay.process_command_plan_digest,
        )

        with (
            mock.patch(
                "proofgraph_research.distributed_archive.restore_campaign_archive",
                return_value=result.generic_reopen,
            ),
            mock.patch(
                "proofgraph_target_pilots.theorem_scale_archive."
                "reopen_total_coloring_theorem_scale_wave_archive",
                return_value=replay,
            ),
            redirect_stdout(io.StringIO()) as output,
        ):
            exit_code = theorem_scale_distributed_main(
                [
                    "restore-replay",
                    "--archive-root",
                    (self.root / "wave-a-archive").as_posix(),
                    "--restore-root",
                    (self.root / "cli-restored").as_posix(),
                    "--expected-manifest-digest",
                    result.manifest.manifest_digest,
                ]
            )
        self.assertEqual(exit_code, 0)
        restore_output = json.loads(output.getvalue())
        self.assertEqual(
            restore_output["archive_index_digest"], replay.archive_index_digest
        )
        self.assertTrue(restore_output["broker_integrity_passed"])
        self.assertEqual(
            restore_output["process_lifecycle_digest"],
            replay.process_lifecycle_digest,
        )

    def test_wave_b_replay_uses_stage_roles_and_publishes_wave_c_handoff(self) -> None:
        wave_a = self._build_wave(WAVE_A)
        wave_b = self._build_wave(WAVE_B, prior=wave_a)
        result = create_total_coloring_theorem_scale_wave_archive(
            wave_b.paths.run_root,
            self.root / "wave-b-archive",
            git_identity=self.git_identity,
        )
        replay = result.target_replay
        self.assertEqual(replay.wave_id, WAVE_B)
        self.assertEqual(len(replay.campaigns), 3)
        self.assertEqual(len(replay.output_index), 12)
        self.assertEqual(
            replay.prior_wave_report_digest, wave_a.report.payload_digest
        )
        expected_roles = {
            "synthesis-proposal",
            "critic-one-report",
            "revised-synthesis",
            "critic-two-report",
        }
        for campaign in replay.campaigns:
            self.assertEqual({role for role, _media, _digest in campaign.outputs}, expected_roles)
        self.assertIsNotNone(replay.next_wave_resolution_digest)
        next_payload = wave_b.store.get(replay.next_wave_resolution_digest)
        next_resolution = TotalColoringWaveResolution.from_bytes(
            next_payload, wave_b.plan
        )
        self.assertEqual(next_resolution.wave_id, WAVE_C)

        unpromoted = replace(wave_a.report, promotion_passed=False)
        wave_b.store.put(
            unpromoted.to_bytes(), expected_id=unpromoted.payload_digest
        )
        _write_owner(
            wave_b.paths.run_root / PRIOR_REPORT_FILENAME,
            unpromoted.to_bytes(),
        )
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError, "did not authorize"
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                wave_b.paths.run_root,
                expected_git_identity=self.git_identity,
            )

    def test_wave_c_review_is_separate_optional_and_fail_closed(self) -> None:
        wave_a = self._build_wave(WAVE_A)
        wave_b = self._build_wave(WAVE_B, prior=wave_a)

        unreviewed = self._build_wave(WAVE_C, prior=wave_b)
        self.assertFalse(unreviewed.report.promotion_passed)
        unreviewed_archive = create_total_coloring_theorem_scale_wave_archive(
            unreviewed.paths.run_root,
            self.root / "wave-c-unreviewed-archive",
            git_identity=self.git_identity,
        )
        self.assertFalse(unreviewed_archive.target_replay.promotion_passed)
        self.assertFalse(
            unreviewed_archive.target_replay.effective_promotion_passed
        )
        self.assertIsNone(
            unreviewed_archive.target_replay.wave_c_human_review_digest
        )

        reviewed = self._build_wave(WAVE_C, prior=wave_b)
        review = self._wave_c_review(reviewed)
        review_path = (
            reviewed.paths.run_root / TOTAL_COLORING_WAVE_C_REVIEW_FILENAME
        )
        _write_owner(review_path, review.to_bytes())
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError, "absent from ordinary CAS"
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                reviewed.paths.run_root,
                expected_git_identity=self.git_identity,
            )

        tampered_raw = json.loads(review.to_bytes())
        tampered_raw["promotion_passed"] = False
        tampered_payload = canonical_json_bytes(tampered_raw)
        tampered = TotalColoringWaveCHumanReview.from_bytes(tampered_payload)
        reviewed.store.put(
            tampered_payload, expected_id=tampered.payload_digest
        )
        _write_owner(review_path, tampered_payload)
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError, "failed exact replay"
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                reviewed.paths.run_root,
                expected_git_identity=self.git_identity,
            )

        reviewed.store.put(
            review.to_bytes(), expected_id=review.payload_digest
        )
        _write_owner(review_path, review.to_bytes())
        reviewed_archive = create_total_coloring_theorem_scale_wave_archive(
            reviewed.paths.run_root,
            self.root / "wave-c-reviewed-archive",
            git_identity=self.git_identity,
        )
        replay = reviewed_archive.target_replay
        self.assertFalse(replay.promotion_passed)
        self.assertTrue(replay.effective_promotion_passed)
        self.assertEqual(
            replay.wave_c_human_review_digest, review.payload_digest
        )
        self.assertIsNone(replay.next_wave_resolution_digest)
        self.assertIn(
            review.payload_digest,
            set(reviewed_archive.generic_reopen.ordinary_content_ids),
        )

        wrong_wave_path = wave_b.paths.run_root / TOTAL_COLORING_WAVE_C_REVIEW_FILENAME
        _write_owner(wrong_wave_path, review.to_bytes())
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError,
            "Wave A/B source unexpectedly owns",
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                wave_b.paths.run_root,
                expected_git_identity=self.git_identity,
            )

    def test_wave_a_live_fallback_retry_replays_the_successful_attempt(self) -> None:
        wave = self._build_wave(WAVE_A, fail_first_lemma=True)
        self.assertTrue(all(row[4] == 1 for row in wave.report.campaign_rows))
        result = create_total_coloring_theorem_scale_wave_archive(
            wave.paths.run_root,
            self.root / "wave-a-retry-archive",
            git_identity=self.git_identity,
        )
        replay = result.target_replay
        self.assertEqual(replay.outcome, "success")
        self.assertTrue(all(item.completed_steps == 5 for item in replay.campaigns))
        self.assertTrue(all(item.failed_steps == 1 for item in replay.campaigns))
        self.assertTrue(
            all(
                item.action_kinds.count(TOTAL_COLORING_LEMMA_ACTION_KIND) == 2
                for item in replay.campaigns
            )
        )

    def test_partial_wave_reopens_without_fabricating_outputs_or_handoff(self) -> None:
        wave = self._build_wave(WAVE_A, partial=True)
        result = create_total_coloring_theorem_scale_wave_archive(
            wave.paths.run_root,
            self.root / "wave-a-partial-archive",
            git_identity=self.git_identity,
        )
        replay = result.target_replay
        self.assertEqual(replay.outcome, "partial")
        self.assertFalse(replay.promotion_passed)
        self.assertEqual(len(replay.campaigns), 12)
        self.assertEqual(replay.output_index, ())
        self.assertIsNone(replay.next_wave_resolution_digest)
        self.assertTrue(all(item.outputs == () for item in replay.campaigns))

    def test_partial_wall_timeout_is_retained_beyond_success_budget(self) -> None:
        wall_limit = build_total_coloring_theorem_scale_plan(
            self.target_payload
        ).wave(WAVE_A).wall_time_ms
        wave = self._build_wave(
            WAVE_A,
            partial=True,
            partial_elapsed_wall_time_ms=wall_limit + 1,
        )
        self.assertIn("wave-wall-time-exceeded", wave.report.failure_reasons)
        result = create_total_coloring_theorem_scale_wave_archive(
            wave.paths.run_root,
            self.root / "wave-a-timeout-archive",
            git_identity=self.git_identity,
        )
        self.assertEqual(result.target_replay.outcome, "partial")
        self.assertIsNone(result.target_replay.next_wave_resolution_digest)

    def test_partial_open_model_decision_replays_exact_action_accounting(self) -> None:
        wave = self._build_wave(
            WAVE_A,
            partial=True,
            partial_open_model_decision=True,
        )
        self.assertEqual(wave.report.model_actions, 1)
        result = create_total_coloring_theorem_scale_wave_archive(
            wave.paths.run_root,
            self.root / "wave-a-open-model-partial-archive",
            git_identity=self.git_identity,
        )
        self.assertEqual(result.target_replay.outcome, "partial")
        self.assertEqual(result.target_replay.aggregate_model_actions, 1)
        self.assertIsNone(result.target_replay.next_wave_resolution_digest)

        tampered = replace(
            wave.report,
            model_actions=0,
            aggregate_model_actions=0,
        )
        tampered.__post_init__()
        wave.store.put(tampered.to_bytes(), expected_id=tampered.payload_digest)
        _write_owner(wave.paths.run_root / REPORT_FILENAME, tampered.to_bytes())
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError,
            "terminal report plan/bootstrap/model-action budget changed",
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                wave.paths.run_root,
                expected_git_identity=self.git_identity,
            )

    def test_operator_stop_report_requires_exact_coordinator_term(self) -> None:
        wave = self._build_wave(WAVE_A, partial=True, operator_stop=True)
        result = create_total_coloring_theorem_scale_wave_archive(
            wave.paths.run_root,
            self.root / "wave-a-operator-stop-archive",
            git_identity=self.git_identity,
        )
        self.assertEqual(result.target_replay.outcome, "partial")

        lifecycle_path = (
            wave.paths.ui_root
            / "processes/generation-0001/lifecycle.jsonl"
        )
        retained = tuple(
            json.loads(line) for line in lifecycle_path.read_bytes().splitlines()
        )
        without_term = []
        for item in retained:
            if item["event"] == "terminate-sent":
                continue
            replacement = dict(item)
            replacement["sequence"] = len(without_term) + 1
            without_term.append(replacement)
        _write_owner(
            lifecycle_path,
            b"".join(canonical_json_bytes(item) + b"\n" for item in without_term),
        )
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError,
            "no clean stopped process generation",
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                wave.paths.run_root,
                expected_git_identity=self.git_identity,
            )

        natural = self._build_wave(WAVE_A, partial=True)
        natural_lifecycle = (
            natural.paths.ui_root
            / "processes/generation-0001/lifecycle.jsonl"
        )
        retained = [
            json.loads(line)
            for line in natural_lifecycle.read_bytes().splitlines()
        ]
        retained.insert(
            2,
            {
                "authority_effect": "none",
                "event": "terminate-sent",
                "exit_code": None,
                "generation": 1,
                "pid": 12345,
                "profile": PINNED_PROCESS_EVENT_PROFILE,
                "role": "coordinator",
                "sequence": 3,
            },
        )
        for sequence, item in enumerate(retained, start=1):
            item["sequence"] = sequence
        _write_owner(
            natural_lifecycle,
            b"".join(canonical_json_bytes(item) + b"\n" for item in retained),
        )
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError,
            "no clean stopped process generation",
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                natural.paths.run_root,
                expected_git_identity=self.git_identity,
            )

    def test_source_rejects_process_plan_without_exact_bootstrap(self) -> None:
        wave = self._build_wave(WAVE_A)
        command_path = (
            wave.paths.ui_root
            / "processes"
            / "generation-0001"
            / "command-plan.json"
        )
        payload = command_path.read_bytes().replace(
            wave.prepared.bootstrap_manifest_digest.encode("ascii"),
            _digest("wrong-bootstrap").encode("ascii"),
        )
        _write_owner(command_path, payload)
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError,
            "stopped process generation",
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                wave.paths.run_root, expected_git_identity=self.git_identity
            )

    def test_source_rejects_tampered_launch_and_process_evidence(self) -> None:
        wave = self._build_wave(WAVE_A)
        permit_path = (
            wave.paths.run_root
            / PERMIT_DIRECTORY
            / f"{wave.permit_digest.removeprefix('sha256:')}.json"
        )
        bootstrap_path = wave.paths.run_root / BOOTSTRAP_FILENAME
        lifecycle_path = (
            wave.paths.ui_root
            / "processes"
            / "generation-0001"
            / "lifecycle.jsonl"
        )
        verification_path = (
            wave.paths.run_root / VERIFICATION_DIRECTORY / "worker-000.json"
        )
        cases = (
            (permit_path, lambda payload: payload + b"\n", "permit"),
            (bootstrap_path, lambda payload: payload + b"\n", "bootstrap"),
            (
                lifecycle_path,
                lambda payload: payload.replace(b'"exit_code":0', b'"exit_code":1'),
                "lifecycle",
            ),
            (
                verification_path,
                lambda payload: payload.replace(
                    wave.prepared.bootstrap_manifest_digest.encode("ascii"),
                    _digest("wrong-verification-bootstrap").encode("ascii"),
                ),
                "verification",
            ),
        )
        for path, mutate, label in cases:
            original = path.read_bytes()
            with self.subTest(label=label):
                _write_owner(path, mutate(original))
                with self.assertRaises(TotalColoringTheoremScaleArchiveError):
                    materialize_total_coloring_theorem_scale_wave_archive_metadata(
                        wave.paths.run_root,
                        expected_git_identity=self.git_identity,
                    )
                _write_owner(path, original)

    def test_index_is_strict_canonical_and_authority_inert(self) -> None:
        wave = self._build_wave(WAVE_A)
        index = materialize_total_coloring_theorem_scale_wave_archive_metadata(
            wave.paths.run_root, expected_git_identity=self.git_identity
        )
        self.assertEqual(
            TotalColoringTheoremScaleWaveArchiveIndex.from_bytes(index.to_bytes()),
            index,
        )
        raw = index.to_dict()
        raw["authority_effect"] = "proof"
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError, "authority"
        ):
            TotalColoringTheoremScaleWaveArchiveIndex.from_bytes(
                canonical_json_bytes(raw)
            )

        injected = replace(
            index, terminal_report_digest=_digest("cross-wired-report")
        )
        wave.store.put(injected.to_bytes(), expected_id=injected.payload_digest)
        ledger = SQLiteLedger(wave.paths.authority_ledger_path)
        try:
            ledger.append_record(
                THEOREM_SCALE_ARCHIVE_INDEX_RECORD_KIND,
                injected.to_bytes(),
                expected_id=injected.payload_digest,
            )
        finally:
            ledger.close()
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleArchiveError, "different theorem-scale archive index"
        ):
            materialize_total_coloring_theorem_scale_wave_archive_metadata(
                wave.paths.run_root, expected_git_identity=self.git_identity
            )


if __name__ == "__main__":
    unittest.main()
