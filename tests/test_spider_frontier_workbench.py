from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.journal import ResearchStopReason
from proofgraph_research.models import ResearchAssessmentKind
from proofgraph_spider_research.experiment import RUNTIME_STORE_NAME
from proofgraph_spider_research.frontier_workbench import (
    SINGLE_EXPERIMENT_HELPER_PROFILE,
    SINGLE_EXPERIMENT_SOURCE_DIGEST,
    SPIDER_FRONTIER_SELECTION_PROFILE,
    SpiderFrontierPlan,
    SpiderFrontierWorkbenchError,
    build_spider_frontier_workbench_report,
    prepare_spider_frontier_workbench,
    render_spider_frontier_workbench_report,
    run_spider_frontier_workbench,
)
from proofgraph_spiders.discovery_domain import GRACEFUL_LABELING_ARTIFACT_KIND
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate, SixArmSpiderInstance
from proofgraph_spiders.search import enumerate_six_arm_profiles


ROOT = Path(__file__).resolve().parents[1]
EXACT17 = tuple(
    instance
    for instance in enumerate_six_arm_profiles(17)
    if instance.edge_count == 17
)


def _plan(
    targets: tuple[SixArmSpiderInstance, ...],
    node_limit: int,
    *,
    suffix: str,
) -> SpiderFrontierPlan:
    return SpiderFrontierPlan(
        experiment_id=f"proofgraph.spiders.research.frontier-{suffix}/1",
        classification="known-non-blind-calibration",
        targets=tuple(sorted(targets, key=lambda item: item.arm_lengths)),
        node_limit=node_limit,
    )


class SpiderFrontierWorkbenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-frontier-workbench-"
        )
        parent = Path(cls._temporary.name)
        cls.exact_runtime = parent / "exact17"
        cls.low_runtime = parent / "low"
        cls.exact_plan = _plan(EXACT17, 2_000, suffix="exact17")
        cls.low_plan = _plan(EXACT17[:2], 16, suffix="low-known")
        cls.exact_run = run_spider_frontier_workbench(
            cls.exact_runtime,
            cls.exact_plan,
        )
        cls.low_run = run_spider_frontier_workbench(
            cls.low_runtime,
            cls.low_plan,
        )
        cls.exact_report = build_spider_frontier_workbench_report(
            cls.exact_run,
            cls.exact_runtime,
        )
        cls.low_report = build_spider_frontier_workbench_report(
            cls.low_run,
            cls.low_runtime,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def test_exact17_runs_every_known_non_blind_profile(self) -> None:
        self.assertEqual(len(EXACT17), 7)
        self.assertEqual(self.exact_run.worker_call_count, 7)
        self.assertIs(
            self.exact_run.campaign.terminal.stop_reason,
            ResearchStopReason.NO_ACTIONS,
        )
        self.assertEqual(self.exact_run.campaign.state.completed_steps, 7)
        self.assertEqual(len(self.exact_run.campaign.state.claims), 8)
        self.assertEqual(len(self.exact_run.campaign.state.edges), 7)
        self.assertTrue(
            all(edge.kind == "tests" for edge in self.exact_run.campaign.state.edges)
        )
        self.assertTrue(
            all(
                not edge.child_claim_digests
                and len(edge.evidence_artifact_digests) == 1
                for edge in self.exact_run.campaign.state.edges
            )
        )
        self.assertTrue(self.exact_report["protocol_completed"])
        self.assertEqual(self.exact_report["checked_instance_count"], 7)
        self.assertEqual(self.exact_report["inconclusive_count"], 0)
        self.assertEqual(
            tuple(tuple(item["arm_lengths"]) for item in self.exact_report["profiles"]),
            tuple(instance.arm_lengths for instance in EXACT17),
        )

    def test_found_certificates_replay_through_both_existing_verifiers(self) -> None:
        store = FilesystemContentAddressedStore(
            self.exact_runtime / RUNTIME_STORE_NAME
        )
        target_by_scope = {
            instance.payload_digest: instance for instance in self.exact_plan.targets
        }
        evidence = tuple(
            artifact
            for artifact in self.exact_run.campaign.state.artifacts
            if artifact.kind == GRACEFUL_LABELING_ARTIFACT_KIND
        )
        self.assertEqual(len(evidence), 7)
        for artifact in evidence:
            certificate = GracefulLabelingCertificate.from_bytes(
                store.get(artifact.payload_digest)
            )
            instance = target_by_scope[certificate.instance_payload_digest]
            self.assertTrue(verify_graceful_labeling(instance, certificate))
            self.assertTrue(
                verify_graceful_labeling_independent(instance, certificate)
            )

    def test_report_rejects_a_found_result_with_its_tests_edge_removed(self) -> None:
        spliced_state = replace(
            self.exact_run.campaign.state,
            edges=self.exact_run.campaign.state.edges[1:],
        )
        spliced_campaign = replace(
            self.exact_run.campaign,
            state=spliced_state,
        )
        spliced_run = replace(self.exact_run, campaign=spliced_campaign)
        with self.assertRaisesRegex(
            SpiderFrontierWorkbenchError, "exact checked route"
        ):
            build_spider_frontier_workbench_report(
                spliced_run,
                self.exact_runtime,
            )

    def test_node_limits_stay_inconclusive_without_negative_evidence(self) -> None:
        state = self.low_run.campaign.state
        self.assertEqual(self.low_run.worker_call_count, 2)
        self.assertEqual(state.completed_steps, 2)
        self.assertEqual(state.failed_steps, 2)
        self.assertEqual(state.edges, ())
        self.assertEqual(
            tuple(assessment.kind for assessment in state.assessments),
            (
                ResearchAssessmentKind.INCONCLUSIVE,
                ResearchAssessmentKind.INCONCLUSIVE,
            ),
        )
        self.assertEqual(
            {item["outcome"] for item in self.low_report["profiles"]},
            {"node_limit"},
        )
        self.assertEqual(self.low_report["checked_instance_count"], 0)
        self.assertEqual(self.low_report["inconclusive_count"], 2)
        self.assertFalse(self.low_report["negative_evidence_created"])
        self.assertFalse(self.low_report["measured_solver_hardness_used"])
        self.assertTrue(self.low_report["protocol_completed"])

    def test_plan_and_proposals_have_distinct_canonical_orders(self) -> None:
        mixed = _plan(
            (
                SixArmSpiderInstance((2, 2, 2, 2, 2, 2)),
                SixArmSpiderInstance((2, 2, 2, 2, 2, 3)),
                SixArmSpiderInstance((2, 2, 2, 2, 4, 5)),
                SixArmSpiderInstance((2, 2, 2, 3, 3, 5)),
                SixArmSpiderInstance((2, 3, 3, 3, 3, 3)),
            ),
            16,
            suffix="ordering",
        )
        self.assertEqual(
            tuple(item.arm_lengths for item in mixed.targets),
            tuple(sorted(item.arm_lengths for item in mixed.targets)),
        )
        expected = (
            (2, 2, 2, 2, 4, 5),
            (2, 2, 2, 3, 3, 5),
            (2, 3, 3, 3, 3, 3),
            (2, 2, 2, 2, 2, 3),
            (2, 2, 2, 2, 2, 2),
        )
        self.assertEqual(
            tuple(item.arm_lengths for item in mixed.ordered_targets),
            expected,
        )
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-frontier-order-"
        ) as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            spec, initial, adapter = prepare_spider_frontier_workbench(mixed, store)
            state = initial.materialize(
                campaign_digest=spec.campaign_digest,
                frontier_digest=spec.initial_frontier_digest,
            )
            actions = adapter.propose_actions(
                state,
                {mixed.payload_digest: mixed.to_bytes()},
            )
            self.assertEqual(
                tuple(
                    SixArmSpiderInstance.from_bytes(
                        next(
                            blob.payload
                            for blob in action.new_input_blobs
                            if blob.payload_digest == action.envelope.target_digest
                        )
                    ).arm_lengths
                    for action in actions
                ),
                expected,
            )

    def test_resume_replays_without_worker_calls(self) -> None:
        resumed = run_spider_frontier_workbench(
            self.exact_runtime,
            self.exact_plan,
        )
        self.assertEqual(resumed.worker_call_count, 0)
        self.assertEqual(resumed.campaign, self.exact_run.campaign)
        self.assertEqual(
            render_spider_frontier_workbench_report(
                resumed,
                self.exact_runtime,
            ),
            render_spider_frontier_workbench_report(
                self.exact_run,
                self.exact_runtime,
            ),
        )

    def test_seed_and_results_make_only_authority_inert_nonclaims(self) -> None:
        state = self.exact_run.campaign.state
        root = next(
            claim
            for claim in state.claims
            if claim.claim_digest == state.root_question_digest
        )
        self.assertEqual(root.kind, "research_question")
        target_claims = tuple(
            claim for claim in state.claims if claim.claim_digest != root.claim_digest
        )
        self.assertEqual(len(target_claims), 7)
        self.assertTrue(all(claim.kind == "existence" for claim in target_claims))
        self.assertNotIn(
            root.claim_digest,
            {edge.parent_claim_digest for edge in state.edges},
        )
        self.assertTrue(
            all(item.authority_effect == "none" for item in state.assessments)
        )
        self.assertFalse(self.exact_run.campaign.terminal.closure_created)
        self.assertFalse(
            self.exact_run.campaign.terminal.authoritative_status_created
        )
        for key in (
            "authoritative_status_created",
            "closure_created",
            "mathematical_novelty_claimed",
            "negative_evidence_created",
            "originality_claimed",
            "repository_contents_withheld",
            "universal_claim_created",
        ):
            self.assertFalse(self.exact_report[key])

    def test_plan_wire_is_strict_and_binds_private_helper_source(self) -> None:
        payload = self.exact_plan.to_bytes()
        self.assertEqual(SpiderFrontierPlan.from_bytes(payload), self.exact_plan)
        decoded = json.loads(payload)
        self.assertEqual(
            decoded["selection_profile"],
            SPIDER_FRONTIER_SELECTION_PROFILE,
        )
        self.assertEqual(
            decoded["single_experiment_helper_profile"],
            SINGLE_EXPERIMENT_HELPER_PROFILE,
        )
        self.assertEqual(
            decoded["single_experiment_source_digest"],
            SINGLE_EXPERIMENT_SOURCE_DIGEST,
        )
        mutations = (
            canonical_json_bytes({**decoded, "authority_effect": "activate"}),
            canonical_json_bytes({**decoded, "selection_profile": "lexicographic"}),
            canonical_json_bytes(
                {**decoded, "single_experiment_source_digest": "sha256:" + "0" * 64}
            ),
            canonical_json_bytes({**decoded, "node_limit": True}),
            canonical_json_bytes({**decoded, "targets": list(reversed(decoded["targets"]))}),
            canonical_json_bytes({**decoded, "unexpected": False}),
        )
        for mutation in mutations:
            with self.assertRaises(SpiderFrontierWorkbenchError):
                SpiderFrontierPlan.from_bytes(mutation)

    def test_preparation_rechecks_retained_search_and_checker_sources(self) -> None:
        plan = _plan((EXACT17[0],), 2_000, suffix="source-binding")
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-frontier-source-binding-"
        ) as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            for target in (
                "proofgraph_spider_research.single_experiment.search_graceful_spider",
                "proofgraph_spider_research.single_experiment.verify_graceful_labeling",
            ):
                with patch(target, lambda *_args, **_kwargs: False):
                    with self.assertRaisesRegex(
                        SpiderFrontierWorkbenchError, "source digest changed"
                    ):
                        prepare_spider_frontier_workbench(plan, store)

    def test_attempted_worker_failure_is_reported_as_failed(self) -> None:
        plan = _plan(
            (SixArmSpiderInstance((2, 2, 2, 2, 2, 2)),),
            256,
            suffix="worker-failure",
        )
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-frontier-worker-failure-"
        ) as temporary:
            runtime = Path(temporary) / "runtime"
            with patch(
                "proofgraph_spider_research.frontier_workbench."
                "InProcessSingleSpiderWorker.__call__",
                side_effect=RuntimeError("simulated worker failure"),
            ):
                run = run_spider_frontier_workbench(runtime, plan)
            report = build_spider_frontier_workbench_report(run, runtime)
            self.assertFalse(report["protocol_completed"])
            self.assertEqual(report["completed_steps"], 1)
            self.assertEqual(report["failed_steps"], 1)
            self.assertTrue(report["profiles"][0]["was_attempted"])
            self.assertEqual(report["profiles"][0]["outcome"], "failed")
            self.assertIsNone(report["profiles"][0]["evidence"])

    def test_workbench_has_no_production_lifecycle_or_blind_target_import(self) -> None:
        module = (
            ROOT
            / "src"
            / "proofgraph_spider_research"
            / "frontier_workbench.py"
        )
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        imported_modules = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module is not None
        }
        self.assertTrue(
            {
                "proofgraph.manifest",
                "proofgraph.observation",
                "proofgraph.onboarding",
                "proofgraph.runtime",
                "proofgraph_spider_research.blind35",
            }.isdisjoint(imported_modules)
        )
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        self.assertTrue(
            {
                "CampaignActivationRecord",
                "ClaimStatus",
                "ClosureRecord",
                "SemanticLockApproval",
                "search_graceful_spider",
                "verify_graceful_labeling",
                "verify_graceful_labeling_independent",
            }.isdisjoint(imported_names)
        )
        self.assertTrue(
            {
                "InProcessSingleSpiderWorker",
                "SingleSpiderChecker",
                "SingleSpiderExperimentConfig",
                "_certificate_is_valid",
                "_proposal",
                "_require_observation",
                "_seed_question",
                "_submission_observation",
            }.issubset(imported_names)
        )
        self.assertNotIn("blind-35", module.read_text(encoding="utf-8"))

    def test_thin_cli_accepts_a_canonical_plan(self) -> None:
        plan = _plan((EXACT17[-1],), 16, suffix="cli-known")
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-frontier-cli-"
        ) as temporary:
            root = Path(temporary)
            plan_path = root / "plan.json"
            plan_path.write_bytes(plan.to_bytes() + b"\n")
            completed = subprocess.run(
                (
                    sys.executable,
                    str(ROOT / "tools" / "run_spider_frontier_workbench.py"),
                    "--plan",
                    str(plan_path),
                    "--runtime-root",
                    str(root / "runtime"),
                ),
                cwd=ROOT,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            report = json.loads(completed.stdout)
            self.assertTrue(report["protocol_completed"])
            self.assertEqual(report["target_count"], 1)
            self.assertEqual(report["profiles"][0]["outcome"], "node_limit")


if __name__ == "__main__":
    unittest.main()
