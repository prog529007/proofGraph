from __future__ import annotations

from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import tempfile
import time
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
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.distributed_archive import (
    GitRepositoryIdentity,
    create_campaign_archive,
    restore_campaign_archive,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.distributed_campaign_fleet import (
    ExperimentalDistributedCampaignFleet,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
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
from proofgraph_target_pilots.archive import (
    TOTAL_COLORING_ARCHIVE_INDEX_RECORD_KIND,
    TotalColoringArchiveError,
    TotalColoringArchiveIndex,
    create_total_coloring_campaign_archive,
    materialize_total_coloring_archive_metadata,
    reopen_total_coloring_campaign_archive,
)
from proofgraph_target_pilots.campaign import (
    TOTAL_COLORING_CANDIDATE_ACTION_KIND,
    TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
    TotalColoringCampaignExecutor,
    TotalColoringCandidateChecker,
)
from proofgraph_target_pilots.distributed_campaign import (
    TOTAL_COLORING_BOOTSTRAP_FILENAME,
    TOTAL_COLORING_BOUNDARY_FILENAME,
    TOTAL_COLORING_LIVE_PERMIT_DIRECTORY,
    TOTAL_COLORING_LIVE_READINESS_DIRECTORY,
    TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND,
    TOTAL_COLORING_REPORT_FILENAME,
    TOTAL_COLORING_WALL_TIME_FAILURE_KIND,
    _NoCoordinatorExecution,
    _build_bootstrap,
    _coordinator_report_for_tick,
    _partial_failure_report,
    _terminal_report,
    fixture_total_coloring_certificates,
)
from proofgraph_target_pilots.live_launch_permit import (
    TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS,
    TotalColoringLiveLaunchPermit,
    write_total_coloring_live_launch_permit,
)
from proofgraph_target_pilots.research import TotalColoringResearchTask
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


REPOSITORY = Path(__file__).resolve().parent.parent


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _ArchiveClock:
    def __init__(self) -> None:
        self.value = 1_000

    def __call__(self) -> int:
        return self.value


class _FixedModelStages:
    def __init__(self) -> None:
        self.certificates = {
            certificate.graph_payload_digest: certificate.to_bytes()
            for certificate in fixture_total_coloring_certificates().values()
        }

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        kind = action.binding.action_kind
        if kind == TOTAL_COLORING_CANDIDATE_ACTION_KIND:
            task = TotalColoringResearchTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = self.certificates[task.graph_payload_digest]
            media_type = TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
            checker = TotalColoringCandidateChecker()
        elif kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
            task = TotalColoringLemmaTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = TotalColoringLemmaCandidate(
                task_payload_digest=task.payload_digest,
                source_handoff_payload_digests=task.source_handoff_payload_digests,
                candidate_id="archive-replay-fixture-lemma",
                hypotheses=("The exact checked local coloring handoff is available.",),
                conclusion="A bounded fan step isolates the next proof obligation.",
                mechanism="Deterministic archive replay fixture.",
                proof_obligations=("Prove the fan step preserves all conflicts.",),
            ).to_bytes()
            media_type = TOTAL_COLORING_LEMMA_MEDIA_TYPE
            checker = TotalColoringLemmaChecker()
        elif kind == TOTAL_COLORING_SKEPTIC_ACTION_KIND:
            task = TotalColoringSkepticTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = TotalColoringSkepticReport(
                task_payload_digest=task.payload_digest,
                lemma_candidate_payload_digest=task.lemma_candidate_payload_digest,
                disposition="blocked",
                blocking_obligations=("The fixture does not prove universal descent.",),
                generalization_risks=("Four graphs are not a universal theorem.",),
                recommended_next_actions=("Resolve the recorded fan obligation.",),
            ).to_bytes()
            media_type = TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
            checker = TotalColoringSkepticChecker()
        else:
            raise AssertionError(f"unsupported fixed stage {kind}")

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
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "deterministic archive fixture",
            "measured",
            1,
            0,
            0,
            0,
        )
        return CheckedResearchAttempt(action, submission, telemetry, checked)


class _InconclusiveArchiveExecutor:
    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del resolved_inputs
        return CheckedResearchAttempt(
            action,
            None,
            ResearchNodeTelemetry(
                node_envelope_digest=action.envelope.payload_digest,
                worker_identity_digest=action.binding.worker_identity_digest,
                outcome="inconclusive",
                submission_digest=None,
                diagnostic="archive fixture strategy exhausted",
                measurement_state="measured",
                wall_time_ms=1,
                peak_memory_bytes=0,
                tool_calls=0,
                network_requests=0,
            ),
            None,
        )


class _TotalColoringDistributedArchiveFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-total-archive-test-"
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
            mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", self.auth_file)
        )
        self.paths = PinnedSingleVMPathLayout(run_id="total-archive-fixture")
        self.paths.run_root.mkdir(parents=True)
        self.target_path = self.root / "target.json"
        self.target_payload = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]
        self.target_path.write_bytes(self.target_payload + b"\n")
        self.boundary = self._boundary_manifest()
        self.git_identity = GitRepositoryIdentity(commit="a" * 40, tree="b" * 40)
        self.store = FilesystemContentAddressedStore(
            self.paths.authority_store_root
        )
        self.bootstrap, self.slots = _build_bootstrap(
            model=self.boundary.model,
            boundary_manifest=self.boundary,
            target_snapshot_payload=self.target_payload,
            store=self.store,
            live=True,
        )
        self.topology = self._topology()
        self.launch = self._launch_manifest()
        self.paths.launch_manifest_path.write_bytes(self.launch.to_bytes())
        self.paths.topology_path.write_bytes(self.topology.to_bytes())
        (self.paths.run_root / TOTAL_COLORING_BOOTSTRAP_FILENAME).write_bytes(
            self.bootstrap.to_bytes()
        )
        (self.paths.run_root / TOTAL_COLORING_BOUNDARY_FILENAME).write_bytes(
            self.boundary.to_bytes()
        )
        self._write_launch_evidence()
        self._run_campaign_fixture()

    def _run_campaign_fixture(self) -> None:
        self._run_terminal_campaigns()

    def _coordinator_exit_code(self) -> int:
        return 0

    def _coordinator_terminate_before_exit(self) -> bool:
        return False

    def _write_launch_evidence(self) -> None:
        requests = build_live_readiness_requests()
        actions: list[LiveReadinessActionEvidence] = []
        for index, (envelope, _inputs) in enumerate(requests):
            source = envelope.node_id == "live-readiness-source"
            actions.append(
                LiveReadinessActionEvidence(
                    node_id=envelope.node_id,
                    envelope_digest=envelope.payload_digest,
                    target_digest=envelope.target_digest,
                    output_digest=_digest(f"archive-readiness-output-{index}"),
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
        report = ConcurrentLiveReadinessReport(
            model=self.bootstrap.model,
            actions=tuple(actions),
            overlap_ms=99,
        )
        readiness_root = (
            self.paths.run_root / TOTAL_COLORING_LIVE_READINESS_DIRECTORY
        )
        readiness_root.mkdir(mode=0o700)
        readiness_root.chmod(0o700)
        self.readiness_path = readiness_root / "fixture-readiness.json"
        self.readiness_digest = write_live_readiness_report(
            report, self.readiness_path
        )
        modified_ns = self.readiness_path.stat().st_mtime_ns
        issued_ms = modified_ns // 1_000_000
        permit = TotalColoringLiveLaunchPermit(
            model=self.bootstrap.model,
            live_readiness_report_digest=self.readiness_digest,
            live_readiness_report_modified_at_unix_ns=modified_ns,
            git_identity=self.git_identity,
            target_snapshot_digest=self.bootstrap.target_snapshot_digest,
            bootstrap_digest=self.bootstrap.payload_digest,
            issued_at_unix_ms=issued_ms,
            expires_at_unix_ms=(
                issued_ms + TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS
            ),
        )
        permit_root = self.paths.run_root / TOTAL_COLORING_LIVE_PERMIT_DIRECTORY
        permit_root.mkdir(mode=0o700)
        permit_root.chmod(0o700)
        self.permit_digest = permit.payload_digest
        permit_path = permit_root / f"{self.permit_digest.removeprefix('sha256:')}.json"
        write_total_coloring_live_launch_permit(permit, permit_path)

        generation_root = self.paths.ui_root / "processes" / "generation-0001"
        generation_root.mkdir(parents=True, mode=0o700)
        generation_root.parent.chmod(0o700)
        generation_root.chmod(0o700)
        commands = []
        for role in PINNED_PROCESS_ROLES:
            commands.append(
                {
                    "argv": [
                        "/usr/bin/env",
                        "python3",
                        role,
                        "--live-launch-permit-digest",
                        self.permit_digest,
                        "--live-readiness-report-digest",
                        self.readiness_digest,
                    ],
                    "role": role,
                }
            )
        command_plan = canonical_json_bytes(
            {
                "authority_effect": "none",
                "commands": commands,
                "profile": PINNED_PROCESS_PLAN_PROFILE,
                "working_directory": self.repository_root.as_posix(),
            }
        )
        command_path = generation_root / "command-plan.json"
        command_path.write_bytes(command_plan)
        command_path.chmod(0o600)
        lifecycle_facts = [
            ("generation-prepared", None, None),
            ("fleet-ready", None, None),
        ]
        if self._coordinator_terminate_before_exit():
            lifecycle_facts.append(("terminate-sent", None, 42_424))
        lifecycle_facts.extend(
            (
                ("exited", self._coordinator_exit_code(), None),
                ("fleet-stopped", None, None),
            )
        )
        events = []
        for sequence, (event, exit_code, pid) in enumerate(
            lifecycle_facts,
            start=1,
        ):
            events.append(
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
        lifecycle_path = generation_root / "lifecycle.jsonl"
        lifecycle_path.write_bytes(b"".join(events))
        lifecycle_path.chmod(0o600)

    def _boundary_manifest(self) -> SpiderLiveCodexBoundaryManifest:
        runtime = self.root / "runtime"
        runtime.mkdir()
        codex = runtime / "codex"
        codex.write_bytes(b"#!/bin/sh\nexit 0\n")
        codex.chmod(codex.stat().st_mode | stat.S_IXUSR)
        bubblewrap = self.root / "bwrap"
        bubblewrap.write_bytes(b"fixture-bwrap")
        bubblewrap.chmod(bubblewrap.stat().st_mode | stat.S_IXUSR)
        codex_payload = codex.read_bytes()
        bwrap_payload = bubblewrap.read_bytes()
        return SpiderLiveCodexBoundaryManifest(
            model="gpt-5.6-sol",
            codex_executable_path=codex.as_posix(),
            codex_executable_digest=sha256_digest(codex_payload),
            codex_executable_size_bytes=len(codex_payload),
            bubblewrap_executable_path=bubblewrap.as_posix(),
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

    def _topology(self) -> StaticDistributedTopology:
        return StaticDistributedTopology(
            coordinator=StaticCoordinatorEndpoint(
                coordinator_id="proofgraph-coordinator",
                base_url=f"https://127.0.0.1:{PINNED_COORDINATOR_PORT}",
                coordinator_identity_digest=self.bootstrap.coordinator_identity_digest,
                server_certificate_digest=_digest("server-certificate"),
            ),
            broker_backend_identity_digest=_digest("broker-backend"),
            object_service_identity_digest=_digest("object-service"),
            campaign_digests=self.bootstrap.campaign_digests,
            workers=tuple(
                StaticWorkerEnrollment(
                    principal_id=worker_principal_id(slot),
                    bootstrap_manifest_digest=self.bootstrap.payload_digest,
                    client_certificate_digest=_digest(f"worker-certificate-{slot}"),
                    capabilities=self.bootstrap.route_inventory,
                )
                for slot in range(PINNED_WORKER_COUNT)
            ),
        )

    def _launch_manifest(self) -> PinnedSingleVMLaunchManifest:
        assignments = tuple(
            self.bootstrap.route_inventory for _slot in range(PINNED_WORKER_COUNT)
        )
        return PinnedSingleVMLaunchManifest(
            run_id=self.paths.run_id,
            topology_digest=self.topology.topology_digest,
            coordinator_identity_digest=self.bootstrap.coordinator_identity_digest,
            bootstrap_manifest_digest=self.bootstrap.payload_digest,
            campaign_digests=self.bootstrap.campaign_digests,
            route_inventory=self.bootstrap.route_inventory,
            worker_route_assignments=assignments,
            binary_bindings=tuple(
                (name, f"/opt/proofgraph/bin/{name}")
                for name in PINNED_REQUIRED_BINARIES
            ),
            paths=self.paths,
        )

    def _run_terminal_campaigns(self) -> None:
        ledger = SQLiteLedger(self.paths.authority_ledger_path)
        try:
            journal = ResearchJournal(ledger, self.store)
            runner = ResearchCampaignRunner(
                journal,
                TotalColoringCampaignExecutor(_FixedModelStages()),
            )
            results = tuple(
                runner.run(slot.spec, slot.initial_graph, slot.adapter)
                for slot in self.slots
            )
        finally:
            ledger.close()
        ledger = SQLiteLedger(self.paths.authority_ledger_path)
        broker = ExperimentalSQLiteResearchBroker(
            self.paths.broker_database_path,
            self.store,
        )
        try:
            journal = ResearchJournal(ledger, self.store)
            for slot in self.slots:
                state = journal.resume(slot.campaign_digest)
                for decision, terminal in zip(
                    state.decisions, state.step_terminals, strict=True
                ):
                    action = journal.load_proposed_action(
                        decision.selected_action_digest
                    )
                    work = ResearchWorkOrder.bind(decision, action)
                    broker.publish(work, action)
                    lease = broker.claim(
                        f"fixture-worker-{decision.ordinal % 2}:consumer",
                        action.binding.worker_identity_digest,
                        action.binding.checker_identity_digest,
                    )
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
            started = time.monotonic_ns()
            report = _terminal_report(
                self.bootstrap,
                results,
                self.store,
                broker,
                journal,
                coordinator_epoch=1,
                started_ns=started,
                live_launch_permit_digest=self.permit_digest,
                live_readiness_report_digest=self.readiness_digest,
            )
        finally:
            broker.close()
            ledger.close()
        (self.paths.run_root / TOTAL_COLORING_REPORT_FILENAME).write_bytes(report)

    def _generic_archive(self, name: str) -> Path:
        destination = self.root / name
        create_campaign_archive(
            self.paths.run_root,
            destination,
            git_identity=self.git_identity,
        )
        return destination


class TotalColoringDistributedArchiveTests(
    _TotalColoringDistributedArchiveFixture
):
    def test_target_complete_archive_follows_digests_and_replays_all_chains(self) -> None:
        result = create_total_coloring_campaign_archive(
            self.paths.run_root,
            self.root / "complete-archive",
            git_identity=self.git_identity,
            target_snapshot_path=self.target_path,
        )
        ordinary = set(result.generic_reopen.ordinary_content_ids)
        self.assertTrue(
            {
                self.bootstrap.payload_digest,
                self.boundary.payload_digest,
                self.bootstrap.target_snapshot_digest,
                result.index.terminal_report_digest,
                result.index.live_launch_permit_digest,
                result.index.live_readiness_report_digest,
                result.index.process_command_plan_digest,
                result.index.process_lifecycle_digest,
                result.index.payload_digest,
            }.issubset(ordinary)
        )
        self.assertEqual(len(result.target_replay.campaigns), 4)
        self.assertEqual(result.target_replay.outcome, "success")
        self.assertEqual(result.target_replay.failure_count, 0)
        self.assertTrue(result.target_replay.broker_integrity_passed)
        self.assertFalse(result.target_replay.mathematical_authority)
        self.assertEqual(result.target_replay.process_generation, 1)
        self.assertEqual(
            result.target_replay.live_launch_permit_digest, self.permit_digest
        )

        restored = self.root / "independent-restored"
        restore_campaign_archive(
            self.root / "complete-archive",
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        ledger_path = restored / "sqlite" / "authority-ledger.sqlite3"
        broker_path = restored / "sqlite" / "broker-control.sqlite3"
        before = (sha256_digest(ledger_path.read_bytes()), sha256_digest(broker_path.read_bytes()))
        replay = reopen_total_coloring_campaign_archive(
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        after = (sha256_digest(ledger_path.read_bytes()), sha256_digest(broker_path.read_bytes()))
        self.assertEqual(before, after)
        self.assertEqual(replay.archive_index_digest, result.index.payload_digest)
        self.assertEqual(
            tuple(item.child_id for item in replay.campaigns),
            tuple(item.child_id for item in self.bootstrap.children),
        )
        for campaign in replay.campaigns:
            self.assertEqual(campaign.completed_steps, 4)
            self.assertEqual(campaign.failed_steps, 0)
            self.assertEqual(len(campaign.payload_chain), 4)

    def test_reopen_rejects_archive_missing_launch_linked_bootstrap(self) -> None:
        archive = self._generic_archive("missing-target-metadata")
        restored = self.root / "missing-restored"
        restore_campaign_archive(archive, restored)
        with self.assertRaisesRegex(
            TotalColoringArchiveError,
            "bootstrap digest is missing",
        ):
            reopen_total_coloring_campaign_archive(restored)

    def test_reopen_rejects_semantically_injected_cross_wired_index(self) -> None:
        correct = materialize_total_coloring_archive_metadata(
            self.paths.run_root,
            target_snapshot_path=self.target_path,
        )
        injected = TotalColoringArchiveIndex(
            bootstrap_manifest_digest=correct.bootstrap_manifest_digest,
            model_boundary_manifest_digest=correct.model_boundary_manifest_digest,
            target_snapshot_digest=_digest("cross-wired-target"),
            terminal_report_digest=correct.terminal_report_digest,
            live_launch_permit_digest=correct.live_launch_permit_digest,
            live_readiness_report_digest=correct.live_readiness_report_digest,
            process_generation=correct.process_generation,
            process_command_plan_digest=correct.process_command_plan_digest,
            process_lifecycle_digest=correct.process_lifecycle_digest,
            campaign_digests=correct.campaign_digests,
        )
        self.store.put(injected.to_bytes(), expected_id=injected.payload_digest)
        ledger = SQLiteLedger(self.paths.authority_ledger_path)
        try:
            ledger.append_record(
                TOTAL_COLORING_ARCHIVE_INDEX_RECORD_KIND,
                injected.to_bytes(),
                expected_id=injected.payload_digest,
            )
        finally:
            ledger.close()
        archive = self._generic_archive("cross-wired-index")
        restored = self.root / "cross-wired-restored"
        restore_campaign_archive(archive, restored)
        with self.assertRaisesRegex(
            TotalColoringArchiveError,
            "exactly one archive index",
        ):
            reopen_total_coloring_campaign_archive(restored)


class TotalColoringDistributedPartialArchiveTests(
    _TotalColoringDistributedArchiveFixture
):
    def _coordinator_exit_code(self) -> int:
        return 2

    def _run_campaign_fixture(self) -> None:
        clock = _ArchiveClock()
        ledger = SQLiteLedger(self.paths.authority_ledger_path)
        broker = ExperimentalSQLiteResearchBroker(
            self.paths.broker_database_path,
            self.store,
            clock_ns=clock,
            lease_duration_ns=10,
            max_deliveries=1,
        )
        fence = CoordinatorFence.acquire(self.paths.fence_root)
        try:
            journal = ResearchJournal(ledger, self.store)
            for slot in self.slots:
                journal.persist_initial_graph(slot.initial_graph)
                journal.append_campaign(slot.spec)
            runner = ResearchCampaignRunner(journal, _NoCoordinatorExecution())
            coordinator = FencedDistributedResearchCoordinator(
                ExperimentalDistributedResearchCoordinator(runner, broker),
                fence,
            )
            fleet = ExperimentalDistributedCampaignFleet(
                coordinator,
                self.slots,
                max_deliveries=1,
                record_exhausted_attempts=False,
            )
            opened = fleet.tick()
            self.assertEqual(len(opened.published), 4)
            route = opened.published[0]
            lease = broker.claim(
                "worker-000:partial-archive-fixture",
                route.worker_identity_digest,
                route.checker_identity_digest,
            )
            self.assertIsNotNone(lease)
            assert lease is not None
            clock.value = lease.lease_expires_ns
            stalled = fleet.tick()
            self.assertFalse(stalled.all_terminal)
            disposition = _coordinator_report_for_tick(
                self.bootstrap,
                stalled,
                self.store,
                broker,
                journal,
                coordinator_epoch=fence.epoch.epoch,
                started_ns=time.monotonic_ns(),
                live_launch_permit_digest=self.permit_digest,
                live_readiness_report_digest=self.readiness_digest,
            )
            self.assertIsNotNone(disposition)
            assert disposition is not None
            report, exit_code = disposition
            self.assertEqual(exit_code, 2)
            broker.check_integrity()
        finally:
            fence.close()
            broker.close()
            ledger.close()
        (self.paths.run_root / TOTAL_COLORING_REPORT_FILENAME).write_bytes(report)

    def test_partial_failure_archive_reopens_all_rows_and_launch_evidence(self) -> None:
        result = create_total_coloring_campaign_archive(
            self.paths.run_root,
            self.root / "partial-archive",
            git_identity=self.git_identity,
            target_snapshot_path=self.target_path,
        )
        replay = result.target_replay
        self.assertEqual(replay.outcome, "partial_failure")
        self.assertEqual(replay.failure_count, 1)
        self.assertEqual(len(replay.campaigns), 4)
        self.assertEqual(replay.process_generation, 1)
        self.assertEqual(replay.live_launch_permit_digest, self.permit_digest)
        self.assertEqual(
            replay.live_readiness_report_digest,
            self.readiness_digest,
        )
        self.assertIn(
            "transport_dead_letter",
            tuple(item.state for item in replay.campaigns),
        )
        self.assertTrue(replay.broker_integrity_passed)
        self.assertFalse(replay.mathematical_authority)

        restored = self.root / "partial-restored"
        restore_campaign_archive(
            self.root / "partial-archive",
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        independently_reopened = reopen_total_coloring_campaign_archive(
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        self.assertEqual(independently_reopened.outcome, "partial_failure")
        self.assertEqual(independently_reopened.failure_count, 1)
        self.assertEqual(independently_reopened.campaigns, replay.campaigns)
        self.assertEqual(
            independently_reopened.process_command_plan_digest,
            result.index.process_command_plan_digest,
        )
        self.assertEqual(
            independently_reopened.process_lifecycle_digest,
            result.index.process_lifecycle_digest,
        )

    def test_partial_archive_rejects_row_not_matching_restored_state(self) -> None:
        report_path = self.paths.run_root / TOTAL_COLORING_REPORT_FILENAME
        report = json.loads(report_path.read_bytes())
        report["campaigns"][0]["completed_steps"] += 1
        report_path.write_bytes(canonical_json_bytes(report))
        with self.assertRaisesRegex(
            TotalColoringArchiveError,
            "row differs from journal/broker replay",
        ):
            materialize_total_coloring_archive_metadata(
                self.paths.run_root,
                target_snapshot_path=self.target_path,
            )


class TotalColoringDistributedExhaustedArchiveTests(
    _TotalColoringDistributedArchiveFixture
):
    def _coordinator_exit_code(self) -> int:
        return 2

    def _run_campaign_fixture(self) -> None:
        ledger = SQLiteLedger(self.paths.authority_ledger_path)
        broker = ExperimentalSQLiteResearchBroker(
            self.paths.broker_database_path,
            self.store,
        )
        try:
            journal = ResearchJournal(ledger, self.store)
            for slot in self.slots:
                journal.persist_initial_graph(slot.initial_graph)
                journal.append_campaign(slot.spec)
            exhausted = ResearchCampaignRunner(
                journal,
                _InconclusiveArchiveExecutor(),
            ).run(
                self.slots[0].spec,
                self.slots[0].initial_graph,
                self.slots[0].adapter,
            )
            report = _partial_failure_report(
                self.bootstrap,
                (exhausted,),
                broker,
                journal,
                coordinator_epoch=1,
                started_ns=time.monotonic_ns(),
                live_launch_permit_digest=self.permit_digest,
                live_readiness_report_digest=self.readiness_digest,
            )
            self.assertIsNotNone(report)
            assert report is not None
        finally:
            broker.close()
            ledger.close()
        (self.paths.run_root / TOTAL_COLORING_REPORT_FILENAME).write_bytes(report)

    def test_terminal_exhaustion_partial_archive_reopens_without_fake_artifacts(
        self,
    ) -> None:
        result = create_total_coloring_campaign_archive(
            self.paths.run_root,
            self.root / "exhausted-archive",
            git_identity=self.git_identity,
            target_snapshot_path=self.target_path,
        )
        replay = result.target_replay
        self.assertEqual(replay.outcome, "partial_failure")
        self.assertEqual(replay.failure_count, 1)
        failed = next(
            item
            for item in replay.campaigns
            if item.state == "campaign_terminal_failure"
        )
        self.assertEqual(failed.completed_steps, 2)
        self.assertEqual(failed.failed_steps, 2)
        self.assertEqual(
            failed.action_kinds,
            ("total-coloring-candidate", "total-coloring-candidate"),
        )
        self.assertIsNotNone(failed.terminal_digest)
        self.assertIsNone(failed.open_work_digest)

        restored = self.root / "exhausted-restored"
        restore_campaign_archive(
            self.root / "exhausted-archive",
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        reopened = reopen_total_coloring_campaign_archive(
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        self.assertEqual(reopened.outcome, "partial_failure")
        self.assertEqual(reopened.failure_count, 1)
        self.assertEqual(reopened.campaigns, replay.campaigns)


class _TotalColoringDistributedOperationalArchiveFixture(
    _TotalColoringDistributedArchiveFixture
):
    failure_kind: str

    def _coordinator_exit_code(self) -> int:
        return 2

    def _coordinator_terminate_before_exit(self) -> bool:
        return self.failure_kind == TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND

    def _run_campaign_fixture(self) -> None:
        ledger = SQLiteLedger(self.paths.authority_ledger_path)
        broker = ExperimentalSQLiteResearchBroker(
            self.paths.broker_database_path,
            self.store,
        )
        fence = CoordinatorFence.acquire(self.paths.fence_root)
        try:
            journal = ResearchJournal(ledger, self.store)
            for slot in self.slots:
                journal.persist_initial_graph(slot.initial_graph)
                journal.append_campaign(slot.spec)
            runner = ResearchCampaignRunner(journal, _NoCoordinatorExecution())
            coordinator = FencedDistributedResearchCoordinator(
                ExperimentalDistributedResearchCoordinator(runner, broker),
                fence,
            )
            opened = ExperimentalDistributedCampaignFleet(
                coordinator,
                self.slots,
                max_deliveries=self.launch.budgets.maximum_deliveries,
            ).tick()
            self.assertEqual(len(opened.published), 4)
            campaign_wall_ns = (
                self.launch.budgets.maximum_campaign_wall_time_ms * 1_000_000
                if self.failure_kind == TOTAL_COLORING_WALL_TIME_FAILURE_KIND
                else 0
            )
            report = _partial_failure_report(
                self.bootstrap,
                (),
                broker,
                journal,
                coordinator_epoch=fence.epoch.epoch,
                started_ns=time.monotonic_ns() - campaign_wall_ns,
                live_launch_permit_digest=self.permit_digest,
                live_readiness_report_digest=self.readiness_digest,
                operational_failure_kind=self.failure_kind,
            )
            self.assertIsNotNone(report)
            assert report is not None
            broker.check_integrity()
        finally:
            fence.close()
            broker.close()
            ledger.close()
        (self.paths.run_root / TOTAL_COLORING_REPORT_FILENAME).write_bytes(report)

    def _archive_and_reopen_operational_partial(self, name: str):  # type: ignore[no-untyped-def]
        result = create_total_coloring_campaign_archive(
            self.paths.run_root,
            self.root / f"{name}-archive",
            git_identity=self.git_identity,
            target_snapshot_path=self.target_path,
        )
        replay = result.target_replay
        self.assertEqual(replay.outcome, "partial_failure")
        self.assertEqual(replay.failure_count, 1)
        self.assertFalse(replay.mathematical_authority)
        self.assertEqual(replay.authority_effect, "none")
        stopped = next(
            item for item in replay.campaigns if item.state == self.failure_kind
        )
        self.assertIsNone(stopped.terminal_digest)
        self.assertIsNotNone(stopped.open_work_digest)

        restored = self.root / f"{name}-restored"
        restore_campaign_archive(
            self.root / f"{name}-archive",
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        ledger_path = restored / "sqlite" / "authority-ledger.sqlite3"
        broker_path = restored / "sqlite" / "broker-control.sqlite3"
        before = (
            sha256_digest(ledger_path.read_bytes()),
            sha256_digest(broker_path.read_bytes()),
        )
        reopened = reopen_total_coloring_campaign_archive(
            restored,
            expected_manifest_digest=result.manifest.manifest_digest,
        )
        after = (
            sha256_digest(ledger_path.read_bytes()),
            sha256_digest(broker_path.read_bytes()),
        )
        self.assertEqual(after, before)
        self.assertEqual(reopened.campaigns, replay.campaigns)
        self.assertEqual(reopened.failure_count, 1)
        self.assertEqual(reopened.process_lifecycle_digest, result.index.process_lifecycle_digest)
        return result


class TotalColoringDistributedOperatorStopArchiveTests(
    _TotalColoringDistributedOperationalArchiveFixture
):
    failure_kind = TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND

    def test_operator_stop_archive_is_inert_and_restore_replays_exactly(self) -> None:
        self._archive_and_reopen_operational_partial("operator-stop")

    def test_operator_stop_archive_rejects_moved_failure_identity(self) -> None:
        report_path = self.paths.run_root / TOTAL_COLORING_REPORT_FILENAME
        report = json.loads(report_path.read_bytes())
        report["campaigns"][0]["state"] = "in_progress"
        report["campaigns"][1]["state"] = self.failure_kind
        selected = report["campaigns"][1]
        open_work = selected["open_work"]
        failure = report["failures"][0]
        failure.update(
            {
                "action_kind": open_work["action_kind"],
                "campaign_digest": selected["campaign_digest"],
                "child_id": selected["child_id"],
                "decision_digest": open_work["decision_digest"],
                "work_digest": open_work["work_digest"],
            }
        )
        report_path.write_bytes(canonical_json_bytes(report))
        with self.assertRaisesRegex(
            TotalColoringArchiveError,
            "row differs from journal/broker replay",
        ):
            materialize_total_coloring_archive_metadata(
                self.paths.run_root,
                target_snapshot_path=self.target_path,
            )


class TotalColoringDistributedWallTimeArchiveTests(
    _TotalColoringDistributedOperationalArchiveFixture
):
    failure_kind = TOTAL_COLORING_WALL_TIME_FAILURE_KIND

    def test_wall_time_archive_is_inert_and_restore_replays_exactly(self) -> None:
        self._archive_and_reopen_operational_partial("wall-time")

    def test_wall_time_archive_rejects_an_invented_early_timeout(self) -> None:
        report_path = self.paths.run_root / TOTAL_COLORING_REPORT_FILENAME
        report = json.loads(report_path.read_bytes())
        report["wall_time_ms"] = (
            self.launch.budgets.maximum_campaign_wall_time_ms - 1
        )
        report_path.write_bytes(canonical_json_bytes(report))
        with self.assertRaisesRegex(
            TotalColoringArchiveError,
            "wall-time trigger is absent, false, or unbounded",
        ):
            materialize_total_coloring_archive_metadata(
                self.paths.run_root,
                target_snapshot_path=self.target_path,
            )


if __name__ == "__main__":
    unittest.main()
