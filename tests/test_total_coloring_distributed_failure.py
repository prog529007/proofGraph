from __future__ import annotations

import json
from pathlib import Path
import stat
import tempfile
import time
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import ResearchNodeTelemetry
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.distributed_campaign_fleet import (
    ExperimentalDistributedCampaignFleet,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.models import CheckedResearchAttempt
from proofgraph_spider_research.end_to_end_live import (
    SpiderLiveCodexBoundaryManifest,
    SpiderLiveRuntimeRootIdentity,
)
from proofgraph_target_pilots.distributed_campaign import (
    TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE,
    TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND,
    TOTAL_COLORING_WALL_TIME_FAILURE_KIND,
    TotalColoringDistributedCampaignError,
    _NoCoordinatorExecution,
    _build_bootstrap,
    _coordinator_report_for_tick,
    _partial_failure_report,
    _preserve_or_write_terminal_report,
)


REPOSITORY = Path(__file__).resolve().parent.parent
PERMIT_DIGEST = sha256_digest(b"fixture-live-launch-permit")
READINESS_DIGEST = sha256_digest(b"fixture-live-readiness-report")


class _Clock:
    def __init__(self) -> None:
        self.value = 1_000

    def __call__(self) -> int:
        return self.value


class _InconclusiveExecutor:
    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del resolved_inputs
        telemetry = ResearchNodeTelemetry(
            node_envelope_digest=action.envelope.payload_digest,
            worker_identity_digest=action.binding.worker_identity_digest,
            outcome="inconclusive",
            submission_digest=None,
            diagnostic="bounded fixture strategy exhausted",
            measurement_state="measured",
            wall_time_ms=1,
            peak_memory_bytes=0,
            tool_calls=0,
            network_requests=0,
        )
        return CheckedResearchAttempt(action, None, telemetry, None)


class TotalColoringDistributedFailureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-total-distributed-failure-"
        )
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.store = FilesystemContentAddressedStore(self.root / "objects")
        boundary = self._boundary_manifest()
        target = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]
        self.bootstrap, self.slots = _build_bootstrap(
            model=boundary.model,
            boundary_manifest=boundary,
            target_snapshot_payload=target,
            store=self.store,
            live=False,
        )
        self.ledger = SQLiteLedger(self.root / "authority.sqlite3")
        self.addCleanup(self.ledger.close)
        self.journal = ResearchJournal(self.ledger, self.store)
        for slot in self.slots:
            self.journal.persist_initial_graph(slot.initial_graph)
            self.journal.append_campaign(slot.spec)
        self.clock = _Clock()
        self.broker = ExperimentalSQLiteResearchBroker(
            self.root / "broker.sqlite3",
            self.store,
            clock_ns=self.clock,
            lease_duration_ns=10,
            max_deliveries=1,
        )
        self.addCleanup(self.broker.close)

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

    def _report(self, results=()):  # type: ignore[no-untyped-def]
        return _partial_failure_report(
            self.bootstrap,
            results,
            self.broker,
            self.journal,
            coordinator_epoch=1,
            started_ns=time.monotonic_ns(),
            live_launch_permit_digest=PERMIT_DIGEST,
            live_readiness_report_digest=READINESS_DIGEST,
        )

    def test_final_lease_expiry_emits_partial_report_without_fleet_terminal(self) -> None:
        fence = CoordinatorFence.acquire(self.root / "fence")
        self.addCleanup(fence.close)
        runner = ResearchCampaignRunner(self.journal, _NoCoordinatorExecution())
        coordinator = FencedDistributedResearchCoordinator(
            ExperimentalDistributedResearchCoordinator(runner, self.broker), fence
        )
        fleet = ExperimentalDistributedCampaignFleet(
            coordinator,
            self.slots,
            max_deliveries=1,
            record_exhausted_attempts=False,
        )
        opened = fleet.tick()
        self.assertEqual(len(opened.published), 4)
        work = opened.published[0]
        lease = self.broker.claim(
            "worker-000:dead-letter-fixture",
            work.worker_identity_digest,
            work.checker_identity_digest,
        )
        self.assertIsNotNone(lease)
        assert lease is not None
        # Broker claim order is its durable sequence order, whereas the fleet
        # tick projection is campaign-digest sorted.
        work = lease.work
        self.clock.value = lease.lease_expires_ns

        # Reconciliation alone cannot terminalize an uncompleted journal
        # decision.  The report helper observes and expires the final lease.
        stalled = fleet.tick()
        self.assertFalse(stalled.all_terminal)
        disposition = _coordinator_report_for_tick(
            self.bootstrap,
            stalled,
            self.store,
            self.broker,
            self.journal,
            coordinator_epoch=1,
            started_ns=time.monotonic_ns(),
            live_launch_permit_digest=PERMIT_DIGEST,
            live_readiness_report_digest=READINESS_DIGEST,
        )
        self.assertIsNotNone(disposition)
        assert disposition is not None
        payload, exit_code = disposition
        self.assertEqual(exit_code, 2)
        report = json.loads(payload)
        self.assertEqual(payload, canonical_json_bytes(report))
        self.assertEqual(report["profile"], TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE)
        self.assertEqual(report["outcome"], "partial_failure")
        self.assertFalse(report["mathematical_authority"])
        self.assertEqual(report["authority_effect"], "none")
        self.assertEqual(report["live_launch_permit_digest"], PERMIT_DIGEST)
        self.assertEqual(report["live_readiness_report_digest"], READINESS_DIGEST)
        self.assertEqual(len(report["failures"]), 1)
        failure = report["failures"][0]
        self.assertEqual(failure["failure_kind"], "transport_dead_letter")
        self.assertEqual(failure["work_digest"], work.work_digest)
        self.assertEqual(failure["delivery_count"], 1)
        self.assertEqual(failure["max_deliveries"], 1)
        self.assertEqual(
            failure["dead_letter_reason"],
            "lease_expired_after_max_deliveries",
        )
        failed_row = next(
            row
            for row in report["campaigns"]
            if row["campaign_digest"] == work.campaign_digest
        )
        self.assertEqual(failed_row["state"], "transport_dead_letter")
        self.assertEqual(failed_row["open_work"]["status"], "dead_letter")

        # The create-once snapshot remains valid on restart even though the
        # new epoch/wall clock differ and unfinished peer rows are snapshots.
        report_path = self.root / "partial-report.json"
        _preserve_or_write_terminal_report(report_path, payload)
        replay = _partial_failure_report(
            self.bootstrap,
            stalled.terminal_results,
            self.broker,
            self.journal,
            coordinator_epoch=2,
            started_ns=time.monotonic_ns(),
            live_launch_permit_digest=PERMIT_DIGEST,
            live_readiness_report_digest=READINESS_DIGEST,
        )
        self.assertIsNotNone(replay)
        assert replay is not None
        _preserve_or_write_terminal_report(report_path, replay)
        self.assertEqual(report_path.read_bytes(), payload)

    def test_exhausted_child_emits_failure_without_fabricating_transport_fact(self) -> None:
        failed = ResearchCampaignRunner(
            self.journal, _InconclusiveExecutor()
        ).run(
            self.slots[0].spec,
            self.slots[0].initial_graph,
            self.slots[0].adapter,
        )
        self.assertEqual(failed.state.completed_steps, 1)
        self.assertEqual(failed.state.failed_steps, 1)
        self.assertIsNotNone(failed.journal_state.campaign_terminal)

        payload = self._report((failed,))
        self.assertIsNotNone(payload)
        assert payload is not None
        report = json.loads(payload)
        self.assertEqual(report["outcome"], "partial_failure")
        self.assertEqual(len(report["failures"]), 1)
        failure = report["failures"][0]
        self.assertEqual(
            failure["failure_kind"],
            "campaign_terminal_without_causal_chain",
        )
        self.assertEqual(failure["stop_reason"], "no_actions")
        self.assertIsNone(failure["work_digest"])
        self.assertIsNone(failure["dead_letter_reason"])
        child = next(
            row
            for row in report["campaigns"]
            if row["campaign_digest"] == failed.spec.campaign_digest
        )
        self.assertEqual(child["state"], "campaign_terminal_failure")
        self.assertEqual(child["action_kinds_in_order"], ["total-coloring-candidate"])
        self.assertEqual(child["completed_steps"], 1)
        self.assertEqual(child["failed_steps"], 1)

    def test_operator_and_wall_stops_emit_bounded_authority_inert_partials(self) -> None:
        for failure_kind in (
            TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND,
            TOTAL_COLORING_WALL_TIME_FAILURE_KIND,
        ):
            with self.subTest(failure_kind=failure_kind):
                payload = _partial_failure_report(
                    self.bootstrap,
                    (),
                    self.broker,
                    self.journal,
                    coordinator_epoch=1,
                    started_ns=time.monotonic_ns(),
                    live_launch_permit_digest=PERMIT_DIGEST,
                    live_readiness_report_digest=READINESS_DIGEST,
                    operational_failure_kind=failure_kind,
                )
                self.assertIsNotNone(payload)
                assert payload is not None
                report = json.loads(payload)
                self.assertEqual(report["outcome"], "partial_failure")
                self.assertFalse(report["mathematical_authority"])
                self.assertEqual(report["authority_effect"], "none")
                self.assertEqual(len(report["failures"]), 1)
                self.assertEqual(
                    report["failures"][0]["failure_kind"], failure_kind
                )
                selected = next(
                    row
                    for row in report["campaigns"]
                    if row["state"] == failure_kind
                )
                self.assertEqual(
                    selected["campaign_digest"],
                    report["failures"][0]["campaign_digest"],
                )

        with self.assertRaises(TotalColoringDistributedCampaignError):
            _partial_failure_report(
                self.bootstrap,
                (),
                self.broker,
                self.journal,
                coordinator_epoch=1,
                started_ns=time.monotonic_ns(),
                live_launch_permit_digest=PERMIT_DIGEST,
                live_readiness_report_digest=READINESS_DIGEST,
                operational_failure_kind="unbounded-unknown-stop",
            )


if __name__ == "__main__":
    unittest.main()
