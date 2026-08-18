from __future__ import annotations

import ast
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.journal import ResearchStopReason
from proofgraph_research.models import (
    ResearchAssessmentKind,
    ResearchCheckVerdict,
)
from proofgraph_spider_research.experiment import (
    CERTIFICATE_MEDIA_TYPE,
    EXACT_16_EDGE_COUNT,
    EXACT_16_NODE_LIMIT,
    EXACT_16_PROFILES,
    RUNTIME_STORE_NAME,
    STATEMENT_ARTIFACT_KIND,
    SpiderCertificateChecker,
    SpiderDFSWorker,
    build_exact16_experiment_report,
    exact16_instances,
    prepare_exact16_experiment,
    render_exact16_experiment_report,
    run_exact16_experiment,
)
from proofgraph_spiders.discovery_domain import GRACEFUL_LABELING_ARTIFACT_KIND
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate
from proofgraph_spiders.search import enumerate_six_arm_profiles


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "run_spider_research_experiment.py"


class AlwaysFailingWorker:
    def __init__(self) -> None:
        self.call_count = 0

    def __call__(self, envelope):  # type: ignore[no-untyped-def]
        self.call_count += 1
        raise RuntimeError("deliberate bounded-search failure")


class SpiderResearchExperimentTests(unittest.TestCase):
    def test_exact16_workload_is_the_complete_next_local_layer(self) -> None:
        instances = exact16_instances()
        self.assertEqual(tuple(item.arm_lengths for item in instances), EXACT_16_PROFILES)
        self.assertTrue(all(item.edge_count == EXACT_16_EDGE_COUNT for item in instances))
        earlier = {
            item.arm_lengths for item in enumerate_six_arm_profiles(EXACT_16_EDGE_COUNT - 1)
        }
        self.assertTrue(earlier.isdisjoint(EXACT_16_PROFILES))
        self.assertEqual(len(instances), 5)

    def test_existing_worker_and_both_verifiers_form_the_check_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            spec, initial, adapter = prepare_exact16_experiment(store)
            state = initial.materialize(
                campaign_digest=spec.campaign_digest,
                frontier_digest=spec.initial_frontier_digest,
            )
            proposals = adapter.propose_actions(
                state,
                {adapter.seed_digest: adapter.seed_payload},
            )
            action = proposals[0]
            target = action.new_input_blobs[0]
            store.put(target.payload, expected_id=target.payload_digest)
            worker = SpiderDFSWorker(store)
            raw_outputs = worker(action.envelope)
            self.assertEqual(worker.call_count, 1)
            self.assertEqual(raw_outputs[0][0], CERTIFICATE_MEDIA_TYPE)
            certificate = GracefulLabelingCertificate.from_bytes(raw_outputs[0][1])
            instance = exact16_instances()[0]
            self.assertTrue(verify_graceful_labeling(instance, certificate))
            self.assertTrue(
                verify_graceful_labeling_independent(instance, certificate)
            )
            submission = wrap_worker_outputs(
                action.envelope,
                action.binding.worker_identity_digest,
                raw_outputs,
            )
            outcome = SpiderCertificateChecker().check(
                action.envelope,
                submission,
                {target.payload_digest: target.payload},
            )
            self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
            self.assertEqual(
                outcome.checked_output_digests,
                (submission.outputs[0].payload_digest,),
            )

    def test_checker_rejects_mutated_and_wrong_instance_certificates(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            spec, initial, adapter = prepare_exact16_experiment(store)
            state = initial.materialize(
                campaign_digest=spec.campaign_digest,
                frontier_digest=spec.initial_frontier_digest,
            )
            proposals = adapter.propose_actions(
                state,
                {adapter.seed_digest: adapter.seed_payload},
            )
            first, second = proposals[:2]
            first_blob = first.new_input_blobs[0]
            second_blob = second.new_input_blobs[0]
            store.put(first_blob.payload, expected_id=first_blob.payload_digest)
            store.put(second_blob.payload, expected_id=second_blob.payload_digest)
            raw = SpiderDFSWorker(store)(first.envelope)
            certificate = GracefulLabelingCertificate.from_bytes(raw[0][1])
            mutated = replace(
                certificate,
                vertex_labels=(certificate.vertex_labels[0],)
                * len(certificate.vertex_labels),
            )
            mutated_submission = wrap_worker_outputs(
                first.envelope,
                first.binding.worker_identity_digest,
                ((CERTIFICATE_MEDIA_TYPE, mutated.to_bytes()),),
            )
            mutated_outcome = SpiderCertificateChecker().check(
                first.envelope,
                mutated_submission,
                {first_blob.payload_digest: first_blob.payload},
            )
            self.assertIs(
                mutated_outcome.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )
            self.assertEqual(mutated_outcome.checked_output_digests, ())

            wrong_submission = wrap_worker_outputs(
                second.envelope,
                second.binding.worker_identity_digest,
                raw,
            )
            wrong_outcome = SpiderCertificateChecker().check(
                second.envelope,
                wrong_submission,
                {second_blob.payload_digest: second_blob.payload},
            )
            self.assertIs(
                wrong_outcome.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )
            self.assertEqual(wrong_outcome.checked_output_digests, ())

    def test_full_campaign_adds_only_checked_singleton_research_facts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Path(temporary) / "runtime"
            result = run_exact16_experiment(runtime)
            self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
            self.assertEqual(result.terminal.completed_steps, 5)
            self.assertEqual(result.terminal.failed_steps, 0)
            self.assertEqual(len(result.state.artifacts), 10)
            self.assertEqual(len(result.state.claims), 5)
            self.assertEqual(len(result.state.edges), 5)
            self.assertEqual(len(result.state.assessments), 5)
            self.assertEqual(
                {item.kind for item in result.state.edges},
                {"tests"},
            )
            self.assertEqual(
                {item.kind for item in result.state.assessments},
                {ResearchAssessmentKind.CHECKED_INSTANCE},
            )
            self.assertEqual(
                {
                    tuple(item.logical_scope.scope_payload["arm_lengths"])
                    for item in result.state.claims
                },
                set(EXACT_16_PROFILES),
            )
            self.assertEqual(
                sum(item.kind == STATEMENT_ARTIFACT_KIND for item in result.state.artifacts),
                5,
            )
            self.assertEqual(
                sum(
                    item.kind == GRACEFUL_LABELING_ARTIFACT_KIND
                    for item in result.state.artifacts
                ),
                5,
            )
            self.assertTrue(
                all(item.authority_effect == "none" for item in result.state.assessments)
            )
            self.assertFalse(result.terminal.closure_created)
            self.assertFalse(result.terminal.authoritative_status_created)

            store = FilesystemContentAddressedStore(runtime / RUNTIME_STORE_NAME)
            artifacts = {
                item.artifact_digest: item for item in result.state.artifacts
            }
            instances = {
                item.arm_lengths: item for item in exact16_instances()
            }
            for edge in result.state.edges:
                claim = next(
                    item
                    for item in result.state.claims
                    if item.claim_digest == edge.parent_claim_digest
                )
                statement = artifacts[claim.statement_artifact_digest]
                profile = tuple(claim.logical_scope.scope_payload["arm_lengths"])
                self.assertEqual(
                    store.get(statement.payload_digest),
                    (
                        f"The six-arm spider S({','.join(map(str, profile))}) "
                        "has a graceful labeling.\n"
                    ).encode("ascii"),
                )
                evidence = artifacts[edge.evidence_artifact_digests[0]]
                certificate_bytes = store.get(evidence.payload_digest)
                self.assertEqual(
                    store.get_quarantined(evidence.payload_digest),
                    certificate_bytes,
                )
                certificate = GracefulLabelingCertificate.from_bytes(
                    certificate_bytes
                )
                self.assertTrue(
                    verify_graceful_labeling(instances[profile], certificate)
                )
                self.assertTrue(
                    verify_graceful_labeling_independent(
                        instances[profile],
                        certificate,
                    )
                )

    def test_sealed_resume_is_idempotent_and_does_not_call_worker_again(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Path(temporary) / "runtime"
            store = FilesystemContentAddressedStore(runtime / RUNTIME_STORE_NAME)
            worker = SpiderDFSWorker(store)
            first = run_exact16_experiment(runtime, worker=worker)
            self.assertEqual(worker.call_count, 5)
            second = run_exact16_experiment(runtime, worker=worker)
            self.assertEqual(worker.call_count, 5)
            self.assertEqual(second, first)
            self.assertEqual(
                render_exact16_experiment_report(second),
                render_exact16_experiment_report(first),
            )

    def test_worker_failures_create_no_negative_or_authority_records(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            worker = AlwaysFailingWorker()
            result = run_exact16_experiment(
                Path(temporary) / "runtime",
                worker=worker,
            )
            self.assertEqual(worker.call_count, 5)
            self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
            self.assertEqual(result.terminal.completed_steps, 5)
            self.assertEqual(result.terminal.failed_steps, 5)
            self.assertEqual(result.state.artifacts, ())
            self.assertEqual(result.state.claims, ())
            self.assertEqual(result.state.edges, ())
            self.assertEqual(result.state.assessments, ())
            report = build_exact16_experiment_report(result)
            self.assertFalse(report["all_instances_checked"])
            self.assertEqual(report["incomplete_profiles"], [list(x) for x in EXACT_16_PROFILES])

    def test_cli_is_canonical_explicitly_nonclaiming_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            runtime = parent / "runtime"
            environment = dict(os.environ)
            environment["PYTHONDONTWRITEBYTECODE"] = "1"
            environment["PYTHONPATH"] = f"{ROOT / 'src'}:{ROOT}"
            command = (
                sys.executable,
                "-B",
                str(TOOL),
                "--runtime-root",
                str(runtime),
            )
            first = subprocess.run(
                command,
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
            )
            second = subprocess.run(
                command,
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
            )
            self.assertEqual(first.returncode, 0, first.stderr.decode("utf-8"))
            self.assertEqual(second.returncode, 0, second.stderr.decode("utf-8"))
            self.assertEqual(first.stderr, b"")
            self.assertEqual(second.stderr, b"")
            self.assertEqual(second.stdout, first.stdout)
            report = json.loads(first.stdout)
            self.assertEqual(first.stdout, canonical_json_bytes(report) + b"\n")
            self.assertTrue(report["all_instances_checked"])
            self.assertEqual(report["authority_effect"], "none")
            self.assertEqual(report["execution_boundary"], "in_process_poc")
            self.assertFalse(report["repository_withheld"])
            self.assertFalse(report["originality_claimed"])
            self.assertFalse(report["mathematical_novelty_claimed"])
            self.assertFalse(report["universal_claim_created"])
            self.assertFalse(report["closure_created"])
            self.assertFalse(report["authoritative_status_created"])
            self.assertEqual(report["node_limit_per_instance"], EXACT_16_NODE_LIMIT)
            self.assertEqual(
                report["verification_paths"],
                ["independent", "primary"],
            )
            self.assertEqual({item.name for item in parent.iterdir()}, {"runtime"})

    def test_spider_layer_does_not_import_production_authority_surfaces(self) -> None:
        forbidden_modules = {
            "proofgraph.campaign",
            "proofgraph.closure",
            "proofgraph.manifest",
            "proofgraph.onboarding",
            "proofgraph.policy",
            "proofgraph.runtime",
        }
        forbidden_names = {
            "CampaignActivationRecord",
            "ClaimStatus",
            "ClosureRecord",
            "SemanticLockApproval",
        }
        for path in (
            ROOT / "src" / "proofgraph_spider_research" / "experiment.py",
            TOOL,
        ):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            imported_modules: set[str] = set()
            imported_names: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    if node.module is not None:
                        imported_modules.add(node.module)
                    imported_names.update(item.name for item in node.names)
                elif isinstance(node, ast.Import):
                    imported_modules.update(item.name for item in node.names)
            self.assertTrue(forbidden_modules.isdisjoint(imported_modules))
            self.assertTrue(forbidden_names.isdisjoint(imported_names))


if __name__ == "__main__":
    unittest.main()
