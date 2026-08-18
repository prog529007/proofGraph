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

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.interfaces import ExecutionRequest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import (
    ResearchJournal,
    ResearchStopReason,
)
from proofgraph_research.models import (
    ResearchAssessmentKind,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
)
from proofgraph_spider_research.adaptive_rediscovery import (
    CHECKER_CAPABILITY,
    EXPECTED_FOUND_NODES,
    EXPECTED_PRODUCER_SOURCE_DIGEST,
    HIGH_NODE_LIMIT,
    LOW_NODE_LIMIT,
    NODE_LIMITS,
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    AdaptiveSpiderChecker,
    AdaptiveSpiderExperimentError,
    RepositoryWithheldSpiderWorker,
    TARGET_INSTANCE,
    TARGET_PROFILE,
    build_adaptive_rediscovery_report,
    prepare_adaptive_rediscovery,
    render_adaptive_rediscovery_report,
    run_adaptive_rediscovery,
)
from proofgraph_spider_research.adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SpiderSearchObservation,
)
from proofgraph_spider_research.experiment import CERTIFICATE_MEDIA_TYPE
from proofgraph_spiders.discovery_domain import (
    GRACEFUL_LABELING_ARTIFACT_KIND,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "run_spider_adaptive_rediscovery.py"
EXPECTED_CERTIFICATE_PAYLOAD_DIGEST = (
    "sha256:59f6b7dff26aa6a4e046bb4f2f1b0434dd192bd548e321c24cf5ed0bdd360ac7"
)


class SpiderAdaptiveRediscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-adaptive-e2e-"
        )
        cls.runtime = Path(cls._temporary.name) / "runtime"
        cls.first_run = run_adaptive_rediscovery(cls.runtime)
        cls.first_report = build_adaptive_rediscovery_report(
            cls.first_run,
            cls.runtime,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def test_full_campaign_is_observation_driven_and_authority_inert(self) -> None:
        result = self.first_run.campaign
        self.assertEqual(self.first_run.worker_call_counts, ((16, 1), (256, 1)))
        self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
        self.assertEqual(result.terminal.completed_steps, 2)
        self.assertEqual(result.terminal.failed_steps, 1)
        self.assertEqual(len(result.state.artifacts), 2)
        self.assertEqual(len(result.state.claims), 1)
        self.assertEqual(len(result.state.edges), 1)
        self.assertEqual(len(result.state.assessments), 2)
        self.assertEqual(len(result.state.opaque_observation_digests), 3)
        self.assertEqual(result.state.edges[0].kind, "tests")
        self.assertEqual(
            {item.kind for item in result.state.assessments},
            {
                ResearchAssessmentKind.CHECKED_INSTANCE,
                ResearchAssessmentKind.INCONCLUSIVE,
            },
        )
        self.assertTrue(
            all(item.authority_effect == "none" for item in result.state.assessments)
        )
        self.assertFalse(result.terminal.closure_created)
        self.assertFalse(result.terminal.authoritative_status_created)

        report = self.first_report
        self.assertTrue(report["adaptive_sequence_completed"])
        self.assertEqual(report["node_limits"], [16, 256])
        self.assertEqual(
            [(item["node_limit"], item["status"], item["nodes_visited"])
             for item in report["observations"]],
            [(16, "node_limit", 16), (256, "found", EXPECTED_FOUND_NODES)],
        )
        self.assertEqual(
            report["certificate"]["payload_digest"],
            EXPECTED_CERTIFICATE_PAYLOAD_DIGEST,
        )
        self.assertTrue(report["repository_contents_withheld_from_worker"])
        self.assertEqual(report["execution_boundary"], "linux_landlock_seccomp_subprocess")
        self.assertFalse(report["ambient_runtime_content_frozen"])
        self.assertFalse(report["production_isolation_receipt_created"])
        self.assertFalse(report["negative_evidence_created"])
        self.assertFalse(report["originality_claimed"])
        self.assertFalse(report["mathematical_novelty_claimed"])
        self.assertFalse(report["universal_claim_created"])
        self.assertFalse(report["closure_created"])
        self.assertFalse(report["authoritative_status_created"])

    def test_certificate_bytes_replay_through_both_existing_verifiers(self) -> None:
        result = self.first_run.campaign
        store = FilesystemContentAddressedStore(
            self.runtime / RUNTIME_STORE_NAME
        )
        evidence = next(
            item
            for item in result.state.artifacts
            if item.kind == GRACEFUL_LABELING_ARTIFACT_KIND
        )
        payload = store.get(evidence.payload_digest)
        self.assertEqual(sha256_digest(payload), EXPECTED_CERTIFICATE_PAYLOAD_DIGEST)
        self.assertEqual(store.get_quarantined(evidence.payload_digest), payload)
        certificate = GracefulLabelingCertificate.from_bytes(payload)
        self.assertTrue(verify_graceful_labeling(TARGET_INSTANCE, certificate))
        self.assertTrue(
            verify_graceful_labeling_independent(TARGET_INSTANCE, certificate)
        )
        self.assertEqual(tuple(TARGET_PROFILE), TARGET_INSTANCE.arm_lengths)

    def test_sealed_resume_does_not_execute_either_worker_again(self) -> None:
        resumed = run_adaptive_rediscovery(self.runtime)
        self.assertEqual(resumed.worker_call_counts, ((16, 0), (256, 0)))
        self.assertEqual(resumed.campaign, self.first_run.campaign)
        self.assertEqual(
            render_adaptive_rediscovery_report(resumed, self.runtime),
            render_adaptive_rediscovery_report(self.first_run, self.runtime),
        )

    def test_only_checked_low_node_limit_observation_unlocks_retry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-low-") as temporary:
            runtime = Path(temporary) / "runtime"
            runtime.mkdir()
            store = FilesystemContentAddressedStore(runtime / RUNTIME_STORE_NAME)
            spec, initial, adapter, configuration = prepare_adaptive_rediscovery(
                runtime,
                store,
            )
            low_worker = RepositoryWithheldSpiderWorker(
                configuration,
                store,
                node_limit=LOW_NODE_LIMIT,
            )
            high_worker = RepositoryWithheldSpiderWorker(
                configuration,
                store,
                node_limit=HIGH_NODE_LIMIT,
            )
            checker = AdaptiveSpiderChecker(configuration)
            registry = ResearchComponentRegistry(
                workers={
                    low_worker.worker_identity_digest: low_worker,
                    high_worker.worker_identity_digest: high_worker,
                },
                checkers={configuration.checker_identity_digest: checker},
            )
            one_step_spec = replace(
                spec,
                campaign_digest="",
                limits=ResearchCampaignLimits(
                    max_steps=1,
                    max_failures=1,
                    max_wall_time_ms=20_000,
                    max_total_output_bytes=32_768,
                ),
            ).with_digest()
            with SQLiteLedger(runtime / RUNTIME_LEDGER_NAME) as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store),
                    InProcessResearchExecutor(registry),
                ).run(one_step_spec, initial, adapter)
            self.assertIs(result.terminal.stop_reason, ResearchStopReason.STEP_LIMIT)
            self.assertEqual(low_worker.call_count, 1)
            self.assertEqual(high_worker.call_count, 0)
            self.assertEqual(len(result.state.artifacts), 1)
            self.assertEqual(result.state.edges, ())
            self.assertEqual(
                tuple(item.kind for item in result.state.assessments),
                (ResearchAssessmentKind.INCONCLUSIVE,),
            )
            observations = {
                digest_value: store.get(digest_value)
                for digest_value in result.state.opaque_observation_digests
            }
            high_proposals = adapter.propose_actions(result.state, observations)
            self.assertEqual(len(high_proposals), 1)
            self.assertEqual(
                high_proposals[0].binding.worker_identity_digest,
                high_worker.worker_identity_digest,
            )

            # The high checker still independently rejects a mutated witness.
            high_action = high_proposals[0]
            raw_outputs = high_worker(high_action.envelope)
            valid_submission = wrap_worker_outputs(
                high_action.envelope,
                high_action.binding.worker_identity_digest,
                raw_outputs,
            )
            valid = checker.check(
                high_action.envelope,
                valid_submission,
                {TARGET_INSTANCE.payload_digest: TARGET_INSTANCE.to_bytes()},
            )
            self.assertIs(valid.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
            certificate = GracefulLabelingCertificate.from_bytes(raw_outputs[1][1])
            mutated = replace(
                certificate,
                vertex_labels=(certificate.vertex_labels[0],)
                * len(certificate.vertex_labels),
            )
            invalid_submission = wrap_worker_outputs(
                high_action.envelope,
                high_action.binding.worker_identity_digest,
                (raw_outputs[0], (CERTIFICATE_MEDIA_TYPE, mutated.to_bytes())),
            )
            invalid = checker.check(
                high_action.envelope,
                invalid_submission,
                {TARGET_INSTANCE.payload_digest: TARGET_INSTANCE.to_bytes()},
            )
            self.assertIs(
                invalid.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )
            self.assertEqual(invalid.checked_output_digests, ())

            low_payload = next(
                payload
                for digest_value, payload in observations.items()
                if digest_value != adapter.descriptor_digest
            )
            low_observation = SpiderSearchObservation.from_bytes(low_payload)
            low_assessment = result.state.assessments[0]

            # Merely completing the low action without its checked assessment
            # cannot unlock the retry.
            no_assessment = replace(result.state, assessments=())
            self.assertEqual(
                adapter.propose_actions(no_assessment, observations),
                (),
            )

            exhausted = replace(
                low_observation,
                status=SPIDER_SEARCH_EXHAUSTED,
                nodes_visited=15,
            )
            exhausted_payload = exhausted.to_bytes()
            exhausted_assessment = replace(
                low_assessment,
                assessment_digest="",
                observation_payload_digests=(exhausted.payload_digest,),
            ).with_digest()
            exhausted_state = replace(
                result.state,
                assessments=(exhausted_assessment,),
                opaque_observation_digests=tuple(
                    sorted((adapter.descriptor_digest, exhausted.payload_digest))
                ),
            )
            self.assertEqual(
                adapter.propose_actions(
                    exhausted_state,
                    {
                        adapter.descriptor_digest: adapter.descriptor_payload,
                        exhausted.payload_digest: exhausted_payload,
                    },
                ),
                (),
            )

            foreign = replace(
                low_observation,
                worker_identity_digest=sha256_digest(b"foreign-worker"),
            )
            foreign_assessment = replace(
                low_assessment,
                assessment_digest="",
                observation_payload_digests=(foreign.payload_digest,),
            ).with_digest()
            foreign_state = replace(
                result.state,
                assessments=(foreign_assessment,),
                opaque_observation_digests=tuple(
                    sorted((adapter.descriptor_digest, foreign.payload_digest))
                ),
            )
            with self.assertRaisesRegex(
                AdaptiveSpiderExperimentError,
                "another boundary",
            ):
                adapter.propose_actions(
                    foreign_state,
                    {
                        adapter.descriptor_digest: adapter.descriptor_payload,
                        foreign.payload_digest: foreign.to_bytes(),
                    },
                )

            malformed = b'{"status":"node_limit"}'
            malformed_digest = sha256_digest(malformed)
            malformed_state = replace(
                result.state,
                assessments=(),
                opaque_observation_digests=tuple(
                    sorted((adapter.descriptor_digest, malformed_digest))
                ),
            )
            with self.assertRaises(ValueError):
                adapter.propose_actions(
                    malformed_state,
                    {
                        adapter.descriptor_digest: adapter.descriptor_payload,
                        malformed_digest: malformed,
                    },
                )

    def test_bounded_subprocess_cannot_read_the_repository_producer_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-denial-") as temporary:
            runtime = Path(temporary) / "runtime"
            runtime.mkdir()
            store = FilesystemContentAddressedStore(runtime / RUNTIME_STORE_NAME)
            _spec, _initial, _adapter, configuration = prepare_adaptive_rediscovery(
                runtime,
                store,
            )
            working = runtime / "denial-work"
            output = runtime / "denial-output"
            working.mkdir()
            output.mkdir()
            result = configuration.executor.execute(
                ExecutionRequest(
                    attempt_id="adaptive-repository-denial",
                    node_spec_digest=TARGET_INSTANCE.payload_digest,
                    command=(
                        "sealed-python",
                        "-I",
                        "-S",
                        "-c",
                        (
                            "from pathlib import Path; "
                            f"Path({str(configuration.producer_path)!r}).read_bytes()"
                        ),
                    ),
                    input_paths=(),
                    output_directory=output,
                    working_directory=working,
                    environment={},
                    timeout_seconds=5,
                    memory_bytes=1 << 30,
                    process_limit=1,
                    network_policy="disabled",
                )
            )
            self.assertEqual(result.isolation_backend, "linux-landlock-seccomp/1")
            self.assertEqual(result.exit_status, "failed")
            self.assertNotEqual(result.exit_code, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.output_paths, ())

    def test_runtime_inside_repository_is_rejected_before_execution(self) -> None:
        with self.assertRaisesRegex(
            AdaptiveSpiderExperimentError,
            "outside the repository",
        ):
            run_adaptive_rediscovery(ROOT)

    def test_cli_is_canonical_nonclaiming_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-cli-") as temporary:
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
            self.assertTrue(report["adaptive_sequence_completed"])
            self.assertEqual(report["authority_effect"], "none")
            self.assertTrue(report["calibration_target_known"])
            self.assertTrue(report["repository_contents_withheld_from_worker"])
            self.assertFalse(report["originality_claimed"])
            self.assertFalse(report["mathematical_novelty_claimed"])
            self.assertEqual({item.name for item in parent.iterdir()}, {"runtime"})

    def test_reuses_reviewed_producer_and_issues_no_production_authority(self) -> None:
        producer = ROOT / "problems" / "spider_s2x6_discovery_calibration" / "discover.py"
        source = producer.read_bytes()
        self.assertEqual(sha256_digest(source), EXPECTED_PRODUCER_SOURCE_DIGEST)
        producer_tree = ast.parse(source.decode("utf-8"), filename=str(producer))
        imported_modules = {
            node.module
            for node in ast.walk(producer_tree)
            if isinstance(node, ast.ImportFrom) and node.module is not None
        }
        imported_modules.update(
            alias.name
            for node in ast.walk(producer_tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        )
        self.assertFalse(any(name.startswith("proofgraph") for name in imported_modules))

        module = ROOT / "src" / "proofgraph_spider_research" / "adaptive_rediscovery.py"
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        forbidden_names = {
            "CampaignActivationRecord",
            "ClaimStatus",
            "ClosureRecord",
            "ProducerIsolationReceipt",
            "SemanticLockApproval",
        }
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        self.assertTrue(forbidden_names.isdisjoint(imported_names))
        bounded_imports = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            and node.module == "proofgraph.campaign"
        ]
        self.assertEqual(len(bounded_imports), 1)
        self.assertEqual(
            {alias.name for alias in bounded_imports[0].names},
            {"BoundedLocalCampaignExecutor"},
        )
        self.assertEqual(CHECKER_CAPABILITY, "spider-search-observation-double-check")
        self.assertEqual(tuple(NODE_LIMITS), (16, 256))


if __name__ == "__main__":
    unittest.main()
