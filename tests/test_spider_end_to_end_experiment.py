from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.journal import ResearchJournal
from proofgraph_spider_research.end_to_end_experiment import (
    FALSIFICATION_ARTIFACT_KIND,
    FALSIFICATION_TERMINAL_STAGE,
    RECONSTRUCTION_ARTIFACT_KIND,
    SYSTEMS_REHEARSAL,
    PreparedSpiderEndToEndExperiment,
    SpiderEndToEndExperimentConfig,
    SpiderEndToEndExperimentError,
    deterministic_front_half_backend_manifest_digest,
    prepare_spider_end_to_end_experiment,
)
from proofgraph_spider_research.end_to_end_wire import (
    CAMPAIGN_PHASE_ARCHITECTURE,
    CAMPAIGN_PHASE_BOUNDED_SEARCH,
    CAMPAIGN_PHASE_FALSIFICATION,
    CAMPAIGN_PHASE_RECONSTRUCTION,
    CAMPAIGN_PHASE_STOPPED,
    CAMPAIGN_PHASE_SYNTHESIS,
    SPIDER_CAMPAIGN_STATE_TYPE,
    SpiderCampaignState,
)
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.sweep import exact_six_arm_edge_layer


ROOT = Path(__file__).resolve().parents[1]


class _FailIfExecuted:
    def execute(self, action, resolved_inputs):  # pragma: no cover - must not run
        raise AssertionError("a sealed campaign must not execute another action")


class SpiderEndToEndExperimentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.e2e-front-test/1",
            classification="systems-rehearsal-front-half",
            targets=(exact_six_arm_edge_layer(16)[0],),
            node_limit=20_000,
        )
        self.config = SpiderEndToEndExperimentConfig(
            experiment_id=self.plan.experiment_id,
            classification=self.plan.classification,
            mode=SYSTEMS_REHEARSAL,
            plan_payload_digest=self.plan.payload_digest,
            repository_snapshot_digest=sha256_digest(b"test-source-snapshot"),
            backend_manifest_digest=(
                deterministic_front_half_backend_manifest_digest(self.plan)
            ),
            terminal_stage=FALSIFICATION_TERMINAL_STAGE,
        )

    def _prepare(
        self, root: Path, store: FilesystemContentAddressedStore
    ) -> PreparedSpiderEndToEndExperiment:
        return prepare_spider_end_to_end_experiment(
            ROOT, store, self.config, self.plan
        )

    def test_config_is_canonical_and_backend_manifest_is_fail_closed(self) -> None:
        payload = self.config.to_bytes()
        self.assertEqual(SpiderEndToEndExperimentConfig.from_bytes(payload), self.config)
        with self.assertRaises(SpiderEndToEndExperimentError):
            SpiderEndToEndExperimentConfig.from_bytes(payload + b"\n")
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-e2e-config-test-"
        ) as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            with self.assertRaisesRegex(
                SpiderEndToEndExperimentError, "backend manifest"
            ):
                prepare_spider_end_to_end_experiment(
                    ROOT,
                    store,
                    replace(
                        self.config,
                        backend_manifest_digest=sha256_digest(b"another-backend"),
                    ),
                    self.plan,
                )

    def test_one_durable_campaign_reaches_checked_falsification_boundary(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-e2e-front-run-"
        ) as temporary:
            runtime = Path(temporary)
            store = FilesystemContentAddressedStore(runtime / "store")
            prepared = self._prepare(runtime, store)
            ledger_path = runtime / "ledger.sqlite3"
            with SQLiteLedger(ledger_path) as ledger:
                journal = ResearchJournal(ledger, store)
                result = ResearchCampaignRunner(
                    journal, InProcessResearchExecutor(prepared.registry)
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)

            self.assertEqual(result.terminal.stop_reason.value, "no_actions")
            self.assertEqual(result.state.completed_steps, 5)
            self.assertEqual(result.state.failed_steps, 0)
            self.assertTrue(
                any(
                    item.kind == RECONSTRUCTION_ARTIFACT_KIND
                    for item in result.state.artifacts
                )
            )
            self.assertTrue(
                any(
                    item.kind == FALSIFICATION_ARTIFACT_KIND
                    for item in result.state.artifacts
                )
            )
            self.assertTrue(all(not item.closure_created for item in result.state.assessments))
            self.assertTrue(
                all(
                    not item.authoritative_status_created
                    for item in result.state.assessments
                )
            )

            marker = f'"type":"{SPIDER_CAMPAIGN_STATE_TYPE}"'.encode("ascii")
            cursors = []
            for digest_value in result.state.opaque_observation_digests:
                payload = store.get(digest_value)
                if marker in payload:
                    cursor = SpiderCampaignState.from_bytes(payload)
                    self.assertEqual(cursor.payload_digest, digest_value)
                    cursors.append(cursor)
            cursors.sort(key=lambda item: item.ordinal)
            self.assertEqual(
                tuple(item.ordinal for item in cursors), tuple(range(6))
            )
            self.assertEqual(
                tuple(item.phase for item in cursors),
                (
                    CAMPAIGN_PHASE_BOUNDED_SEARCH,
                    CAMPAIGN_PHASE_SYNTHESIS,
                    CAMPAIGN_PHASE_ARCHITECTURE,
                    CAMPAIGN_PHASE_RECONSTRUCTION,
                    CAMPAIGN_PHASE_FALSIFICATION,
                    CAMPAIGN_PHASE_STOPPED,
                ),
            )
            self.assertEqual(cursors[-1].blocker, "configured-stage-boundary")
            for parent, child in zip(cursors, cursors[1:]):
                self.assertEqual(child.parent_state_digest, parent.payload_digest)

            # Reopening the same result-free preparation must use the retained
            # CAS inventory rather than require a still-present checkout, and
            # replay the sealed journal without touching any worker backend.
            missing_checkout = runtime / "checkout-was-removed"
            self.assertFalse(missing_checkout.exists())
            reopened = prepare_spider_end_to_end_experiment(
                missing_checkout,
                store,
                self.config,
                self.plan,
            )
            with SQLiteLedger(ledger_path) as ledger:
                replay = ResearchCampaignRunner(
                    ResearchJournal(ledger, store), _FailIfExecuted()
                ).run(reopened.spec, reopened.initial_graph, reopened.adapter)
            self.assertEqual(replay.terminal, result.terminal)
            self.assertEqual(replay.state, result.state)


if __name__ == "__main__":
    unittest.main()
