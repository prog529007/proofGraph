from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.journal import ResearchStopReason
from proofgraph_research.models import (
    ResearchAssessmentKind,
    ResearchCheckVerdict,
)
from proofgraph_spider_research.experiment import (
    CERTIFICATE_MEDIA_TYPE,
    RUNTIME_STORE_NAME,
)
from proofgraph_spider_research.single_experiment import (
    InProcessSingleSpiderWorker,
    SingleSpiderChecker,
    SingleSpiderExperimentConfig,
    SingleSpiderExperimentError,
    SingleSpiderExperimentRun,
    build_single_spider_experiment_report,
    prepare_single_spider_experiment,
    render_single_spider_experiment_report,
    run_single_spider_experiment,
)
from proofgraph_spider_research.single_wire import (
    InProcessSpiderSearchObservation,
)
from proofgraph_spiders.discovery_domain import GRACEFUL_LABELING_ARTIFACT_KIND
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import (
    GracefulLabelingCertificate,
    SixArmSpiderInstance,
)


ROOT = Path(__file__).resolve().parents[1]
KNOWN_INSTANCE = SixArmSpiderInstance((2, 2, 2, 2, 2, 2))
EXPECTED_CERTIFICATE_PAYLOAD_DIGEST = (
    "sha256:59f6b7dff26aa6a4e046bb4f2f1b0434dd192bd548e321c24cf5ed0bdd360ac7"
)


def _config(node_limit: int) -> SingleSpiderExperimentConfig:
    return SingleSpiderExperimentConfig(
        experiment_id=f"proofgraph.spiders.research.single-known-{node_limit}/1",
        classification="known-calibration",
        instance=KNOWN_INSTANCE,
        node_limit=node_limit,
    )


class SingleSpiderExperimentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-single-spider-e2e-"
        )
        parent = Path(cls._temporary.name)
        cls.low_runtime = parent / "low-runtime"
        cls.high_runtime = parent / "high-runtime"
        cls.low_run = run_single_spider_experiment(cls.low_runtime, _config(16))
        cls.high_run = run_single_spider_experiment(cls.high_runtime, _config(256))
        cls.low_report = build_single_spider_experiment_report(
            cls.low_run,
            cls.low_runtime,
        )
        cls.high_report = build_single_spider_experiment_report(
            cls.high_run,
            cls.high_runtime,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def test_limit_16_is_inconclusive_and_creates_no_edge(self) -> None:
        result = self.low_run.campaign
        self.assertEqual(self.low_run.worker_call_count, 1)
        self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
        self.assertEqual(result.terminal.completed_steps, 1)
        self.assertEqual(result.terminal.failed_steps, 1)
        self.assertEqual(len(result.state.artifacts), 1)
        self.assertEqual(len(result.state.claims), 1)
        self.assertEqual(result.state.edges, ())
        self.assertEqual(
            tuple(item.kind for item in result.state.assessments),
            (ResearchAssessmentKind.INCONCLUSIVE,),
        )
        self.assertTrue(
            all(
                item.authority_effect == "none"
                for item in result.state.assessments
            )
        )
        self.assertEqual(len(result.state.opaque_observation_digests), 2)
        self.assertFalse(result.terminal.closure_created)
        self.assertFalse(result.terminal.authoritative_status_created)

        report = self.low_report
        self.assertTrue(report["protocol_completed"])
        self.assertEqual(report["outcome"], "node_limit")
        self.assertEqual(report["node_limit"], 16)
        self.assertEqual(report["nodes_visited"], 16)
        self.assertIsNone(report["evidence"])
        self.assertFalse(report["negative_evidence_created"])
        self.assertFalse(report["closure_created"])
        self.assertFalse(report["authoritative_status_created"])
        self.assertFalse(report["universal_claim_created"])
        self.assertFalse(report["originality_claimed"])
        self.assertFalse(report["mathematical_novelty_claimed"])
        self.assertEqual(report["verification_paths"], [])

    def test_limit_256_finds_node_57_dual_valid_singleton_evidence(self) -> None:
        result = self.high_run.campaign
        self.assertEqual(self.high_run.worker_call_count, 1)
        self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
        self.assertEqual(result.terminal.completed_steps, 1)
        self.assertEqual(result.terminal.failed_steps, 0)
        self.assertEqual(len(result.state.artifacts), 2)
        self.assertEqual(len(result.state.claims), 1)
        self.assertEqual(len(result.state.edges), 1)
        self.assertEqual(result.state.edges[0].kind, "tests")
        self.assertEqual(
            tuple(item.kind for item in result.state.assessments),
            (ResearchAssessmentKind.CHECKED_INSTANCE,),
        )
        self.assertTrue(
            all(
                item.authority_effect == "none"
                for item in result.state.assessments
            )
        )
        self.assertFalse(result.terminal.closure_created)
        self.assertFalse(result.terminal.authoritative_status_created)

        report = self.high_report
        self.assertTrue(report["protocol_completed"])
        self.assertEqual(report["outcome"], "found")
        self.assertEqual(report["node_limit"], 256)
        self.assertEqual(report["nodes_visited"], 57)
        self.assertEqual(
            report["evidence"]["certificate_payload_digest"],
            EXPECTED_CERTIFICATE_PAYLOAD_DIGEST,
        )
        self.assertFalse(report["negative_evidence_created"])
        self.assertFalse(report["closure_created"])
        self.assertFalse(report["authoritative_status_created"])
        self.assertFalse(report["universal_claim_created"])
        self.assertFalse(report["originality_claimed"])
        self.assertFalse(report["mathematical_novelty_claimed"])
        self.assertEqual(report["verification_paths"], ["independent", "primary"])

        store = FilesystemContentAddressedStore(
            self.high_runtime / RUNTIME_STORE_NAME
        )
        evidence = next(
            item
            for item in result.state.artifacts
            if item.kind == GRACEFUL_LABELING_ARTIFACT_KIND
        )
        payload = store.get(evidence.payload_digest)
        self.assertEqual(sha256_digest(payload), EXPECTED_CERTIFICATE_PAYLOAD_DIGEST)
        certificate = GracefulLabelingCertificate.from_bytes(payload)
        self.assertTrue(verify_graceful_labeling(KNOWN_INSTANCE, certificate))
        self.assertTrue(
            verify_graceful_labeling_independent(KNOWN_INSTANCE, certificate)
        )

    def test_resume_does_not_call_worker_and_renders_identical_report(self) -> None:
        resumed = run_single_spider_experiment(self.high_runtime, _config(256))
        self.assertEqual(resumed.worker_call_count, 0)
        self.assertEqual(resumed.campaign, self.high_run.campaign)
        self.assertEqual(
            render_single_spider_experiment_report(resumed, self.high_runtime),
            render_single_spider_experiment_report(
                self.high_run,
                self.high_runtime,
            ),
        )

    def test_report_rejects_config_or_plan_spliced_onto_another_campaign(self) -> None:
        foreign_config = SingleSpiderExperimentConfig(
            experiment_id="proofgraph.spiders.research.single-foreign/1",
            classification="known-calibration",
            instance=KNOWN_INSTANCE,
            node_limit=256,
        )
        forged_config = SingleSpiderExperimentRun(
            foreign_config,
            self.high_run.plan_payload_digest,
            self.high_run.campaign,
            0,
        )
        with self.assertRaisesRegex(
            SingleSpiderExperimentError,
            "config, campaign, seed, or action binding differs",
        ):
            build_single_spider_experiment_report(
                forged_config,
                self.high_runtime,
            )

        forged_plan = replace(
            self.high_run,
            plan_payload_digest=sha256_digest(b"another-plan"),
        )
        with self.assertRaises(SingleSpiderExperimentError):
            build_single_spider_experiment_report(
                forged_plan,
                self.high_runtime,
            )

    def test_external_plan_payload_is_an_exact_action_context(self) -> None:
        config = _config(256)
        external_plan = canonical_json_bytes(
            {
                "classification": "known-calibration",
                "registered_before_execution": True,
                "schema_version": 1,
            }
        )
        other_plan = canonical_json_bytes(
            {
                "classification": "known-calibration",
                "registered_before_execution": False,
                "schema_version": 1,
            }
        )
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-single-spider-plan-"
        ) as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            spec, initial, adapter = prepare_single_spider_experiment(
                config,
                store,
                plan_payload=external_plan,
            )
            state = initial.materialize(
                campaign_digest=spec.campaign_digest,
                frontier_digest=spec.initial_frontier_digest,
            )
            plan_digest = sha256_digest(external_plan)
            actions = adapter.propose_actions(
                state,
                {plan_digest: external_plan},
            )
            self.assertEqual(len(actions), 1)
            action = actions[0]
            self.assertEqual(initial.opaque_observation_digests, (plan_digest,))
            self.assertEqual(action.envelope.context_digests, (plan_digest,))
            self.assertEqual(store.get(plan_digest), external_plan)
            self.assertEqual(
                action.binding.worker_identity_digest,
                config.worker_identity_digest(plan_digest),
            )
            self.assertEqual(
                action.binding.checker_identity_digest,
                config.checker_identity_digest(plan_digest),
            )
            self.assertNotEqual(
                config.worker_identity_digest(plan_digest),
                config.worker_identity_digest(sha256_digest(other_plan)),
            )
            self.assertNotEqual(
                config.checker_identity_digest(plan_digest),
                config.checker_identity_digest(sha256_digest(other_plan)),
            )

    def test_config_round_trips_and_rejects_hostile_or_inexact_bytes(self) -> None:
        config = _config(256)
        payload = config.to_bytes()
        decoded = json.loads(payload)
        self.assertEqual(payload, canonical_json_bytes(config.to_dict()))
        self.assertEqual(SingleSpiderExperimentConfig.from_bytes(payload), config)

        mutations = (
            payload + b"\n",
            b" " + payload,
            payload.replace(
                b'"node_limit":256',
                b'"node_limit":256.0',
            ),
            payload.replace(
                b'"schema_version":1',
                b'"schema_version":1,"schema_version":1',
                1,
            ),
            canonical_json_bytes({**decoded, "unexpected": "field"}),
            canonical_json_bytes(
                {key: value for key, value in decoded.items() if key != "type"}
            ),
            canonical_json_bytes({**decoded, "authority_effect": "activate"}),
            canonical_json_bytes(
                {**decoded, "repository_contents_withheld": True}
            ),
            canonical_json_bytes({**decoded, "node_limit": True}),
            canonical_json_bytes({**decoded, "schema_version": True}),
            canonical_json_bytes({**decoded, "classification": "Known"}),
            b"[]",
            b"\xff",
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(SingleSpiderExperimentError):
                    SingleSpiderExperimentConfig.from_bytes(mutation)

    def test_checker_rejects_mutated_certificate_and_wrong_bindings(self) -> None:
        config = _config(256)
        plan_payload = canonical_json_bytes(
            {"kind": "known-calibration-plan", "schema_version": 1}
        )
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-single-spider-checker-"
        ) as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            spec, initial, adapter = prepare_single_spider_experiment(
                config,
                store,
                plan_payload=plan_payload,
            )
            state = initial.materialize(
                campaign_digest=spec.campaign_digest,
                frontier_digest=spec.initial_frontier_digest,
            )
            plan_digest = sha256_digest(plan_payload)
            action = adapter.propose_actions(
                state,
                {plan_digest: plan_payload},
            )[0]
            worker = InProcessSingleSpiderWorker(
                config,
                store,
                plan_payload_digest=plan_digest,
            )
            checker = SingleSpiderChecker(
                config,
                plan_payload_digest=plan_digest,
            )
            raw_outputs = worker(action.envelope)
            resolved_inputs = {
                config.instance.payload_digest: config.instance.to_bytes(),
                plan_digest: plan_payload,
            }
            valid_submission = wrap_worker_outputs(
                action.envelope,
                action.binding.worker_identity_digest,
                raw_outputs,
            )
            valid = checker.check(
                action.envelope,
                valid_submission,
                resolved_inputs,
            )
            self.assertIs(valid.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

            certificate = GracefulLabelingCertificate.from_bytes(raw_outputs[1][1])
            mutated_certificate = replace(
                certificate,
                vertex_labels=(0,) * len(certificate.vertex_labels),
            )
            mutated_payload = mutated_certificate.to_bytes()
            observation = InProcessSpiderSearchObservation.from_bytes(
                raw_outputs[0][1]
            )
            mutated_observation = replace(
                observation,
                certificate_payload_digest=sha256_digest(mutated_payload),
            )
            mutated_submission = wrap_worker_outputs(
                action.envelope,
                action.binding.worker_identity_digest,
                (
                    (raw_outputs[0][0], mutated_observation.to_bytes()),
                    (CERTIFICATE_MEDIA_TYPE, mutated_payload),
                ),
            )
            mutated = checker.check(
                action.envelope,
                mutated_submission,
                resolved_inputs,
            )
            self.assertIs(
                mutated.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )
            self.assertEqual(mutated.checked_output_digests, ())

            foreign_submission = wrap_worker_outputs(
                action.envelope,
                sha256_digest(b"foreign-single-spider-worker"),
                raw_outputs,
            )
            foreign = checker.check(
                action.envelope,
                foreign_submission,
                resolved_inputs,
            )
            self.assertIs(
                foreign.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )
            self.assertEqual(foreign.checked_output_digests, ())

            wrong_context = checker.check(
                action.envelope,
                valid_submission,
                {
                    config.instance.payload_digest: config.instance.to_bytes(),
                    plan_digest: b"changed-plan-bytes",
                },
            )
            self.assertIs(
                wrong_context.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )
            self.assertEqual(wrong_context.checked_output_digests, ())

    def test_module_reuses_search_and_has_no_production_authority_path(self) -> None:
        module = (
            ROOT
            / "src"
            / "proofgraph_spider_research"
            / "single_experiment.py"
        )
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        forbidden_names = {
            "CampaignActivationRecord",
            "CampaignActivationRecordV2",
            "ClaimStatus",
            "ClaimStatusView",
            "ClosureRecord",
            "ProducerIsolationReceipt",
            "ProducerIsolationReceiptV2",
            "SemanticLockApproval",
        }
        self.assertTrue(forbidden_names.isdisjoint(imported_names))

        forbidden_modules = {
            "proofgraph.manifest",
            "proofgraph.observation",
            "proofgraph.onboarding",
            "proofgraph.runtime",
        }
        imported_modules = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module is not None
        }
        self.assertTrue(forbidden_modules.isdisjoint(imported_modules))

        called_names = [
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        ]
        self.assertEqual(called_names.count("search_graceful_spider"), 1)
        self.assertEqual(called_names.count("verify_graceful_labeling"), 1)
        self.assertEqual(
            called_names.count("verify_graceful_labeling_independent"),
            1,
        )
        self.assertTrue(forbidden_names.isdisjoint(called_names))


if __name__ == "__main__":
    unittest.main()
