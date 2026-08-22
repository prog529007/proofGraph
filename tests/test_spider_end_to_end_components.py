from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.research import ResearchOutputBlob, wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_spider_research.end_to_end_components import (
    ARCHITECTURE_MEDIA_TYPE,
    FALSIFICATION_LENGTHS,
    FALSIFICATION_MEDIA_TYPE,
    FALSIFY_FOUR_TWOS,
    MAP_PROOF_ARCHITECTURE,
    RECONSTRUCTION_MEDIA_TYPE,
    RECONSTRUCT_FOUR_TWOS,
    SYNTHESIS_MEDIA_TYPE,
    SYNTHESIZE_PATTERNS,
    DeterministicSpiderStageChecker,
    DeterministicSpiderStageWorker,
    FourTwosFalsificationReport,
    build_deterministic_stage_action,
    build_four_twos_falsification,
    deterministic_stage_worker_identity,
)
from proofgraph_spider_research.four_twos import build_four_twos_reconstruction
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.patterns import synthesize_spider_patterns
from proofgraph_spider_research.proof_architecture import build_spider_proof_architecture
from proofgraph_spider_research.sweep import SpiderSweepCorpus, SpiderSweepSource


ROOT = Path(__file__).resolve().parents[1]
EXACT18 = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"
EXACT19 = ROOT / "benchmarks" / "poc" / "spider_pattern_challenge_exact19"
EXACT20 = ROOT / "benchmarks" / "poc" / "spider_discovery_iteration_exact20"
RETRY20 = ROOT / "benchmarks" / "poc" / "spider_discovery_retry_exact20"
ADAPTER = "proofgraph.spiders.research.end-to-end-test.v1"
FRONTIER = sha256_digest(b"end-to-end-component-frontier")


def _source(plan_path: Path, report_path: Path) -> SpiderSweepSource:
    plan_payload = plan_path.read_bytes()
    if not plan_payload.endswith(b"\n"):
        raise AssertionError("retained plan lacks presentation LF")
    plan = SpiderFrontierPlan.from_bytes(plan_payload[:-1])
    return SpiderSweepSource.from_report_bytes(plan, report_path.read_bytes())


def _synthesis():
    sources = (
        _source(EXACT19 / "sources" / "exact16-plan.json", EXACT19 / "sources" / "exact16-result.json"),
        _source(EXACT19 / "sources" / "exact17-plan.json", EXACT19 / "sources" / "exact17-result.json"),
        _source(EXACT18 / "plan.json", EXACT18 / "result.json"),
        _source(EXACT19 / "plan.json", EXACT19 / "result.json"),
        _source(EXACT20 / "plan.json", EXACT20 / "result.json"),
        _source(RETRY20 / "plan.json", RETRY20 / "result.json"),
    )
    return synthesize_spider_patterns(SpiderSweepCorpus.from_sources(sources))


class SpiderEndToEndComponentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.synthesis = _synthesis()
        cls.architecture = build_spider_proof_architecture(cls.synthesis)
        cls.reconstruction = build_four_twos_reconstruction(cls.architecture)

    def _run_stage(
        self,
        stage: str,
        target: bytes,
        contexts: tuple[bytes, ...] = (),
    ):
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            target_blob = ResearchOutputBlob.capture("application/octet-stream", target)
            context_blobs = tuple(
                ResearchOutputBlob.capture("application/octet-stream", payload)
                for payload in contexts
            )
            for blob in (target_blob, *context_blobs):
                store.put(blob.payload, expected_id=blob.payload_digest)
            action = build_deterministic_stage_action(
                adapter_id=ADAPTER,
                stage=stage,
                frontier_digest=FRONTIER,
                target_digest=target_blob.payload_digest,
                context_digests=tuple(sorted(blob.payload_digest for blob in context_blobs)),
            )
            worker = DeterministicSpiderStageWorker(stage, store)
            outputs = worker(action.envelope)
            submission = wrap_worker_outputs(
                action.envelope,
                deterministic_stage_worker_identity(stage),
                outputs,
            )
            resolved = {
                blob.payload_digest: blob.payload for blob in (target_blob, *context_blobs)
            }
            outcome = DeterministicSpiderStageChecker(stage).check(
                action.envelope, submission, resolved
            )
            self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
            return submission.outputs[0]

    def test_deterministic_chain_reaches_exact_four_twos_reconstruction(self) -> None:
        corpus = SpiderSweepCorpus.from_report_bytes(
            SpiderSweepCorpus.from_sources(
                (
                    _source(EXACT19 / "sources" / "exact16-plan.json", EXACT19 / "sources" / "exact16-result.json"),
                    _source(EXACT19 / "sources" / "exact17-plan.json", EXACT19 / "sources" / "exact17-result.json"),
                    _source(EXACT18 / "plan.json", EXACT18 / "result.json"),
                    _source(EXACT19 / "plan.json", EXACT19 / "result.json"),
                    _source(EXACT20 / "plan.json", EXACT20 / "result.json"),
                    _source(RETRY20 / "plan.json", RETRY20 / "result.json"),
                )
            ).payload
        )
        synthesis = self._run_stage(SYNTHESIZE_PATTERNS, corpus.payload)
        self.assertEqual(synthesis.media_type, SYNTHESIS_MEDIA_TYPE)
        self.assertEqual(synthesis.payload, self.synthesis.to_bytes())
        architecture = self._run_stage(MAP_PROOF_ARCHITECTURE, synthesis.payload)
        self.assertEqual(architecture.media_type, ARCHITECTURE_MEDIA_TYPE)
        self.assertEqual(architecture.payload, self.architecture.to_bytes())
        reconstruction = self._run_stage(
            RECONSTRUCT_FOUR_TWOS,
            synthesis.payload,
            (architecture.payload,),
        )
        self.assertEqual(reconstruction.media_type, RECONSTRUCTION_MEDIA_TYPE)
        self.assertEqual(reconstruction.payload, self.reconstruction.to_bytes())

    def test_falsification_is_exact_finite_evidence_not_a_family_proof(self) -> None:
        output = self._run_stage(
            FALSIFY_FOUR_TWOS,
            self.reconstruction.to_bytes(),
            (self.synthesis.to_bytes(),),
        )
        self.assertEqual(output.media_type, FALSIFICATION_MEDIA_TYPE)
        report = FourTwosFalsificationReport.from_bytes(output.payload)
        self.assertEqual(report.tested_lengths, FALSIFICATION_LENGTHS)
        self.assertEqual(report.counterexample_lengths, ())
        self.assertEqual(report.result, "no-counterexample")
        value = report.to_dict()
        self.assertIs(value["universal_claim_created"], False)
        self.assertIs(value["authoritative_status_created"], False)
        self.assertEqual(
            build_four_twos_falsification(self.reconstruction), report
        )

    def test_checker_rejects_mutated_transform_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            payload = self.synthesis.to_bytes()
            store.put(payload, expected_id=sha256_digest(payload))
            action = build_deterministic_stage_action(
                adapter_id=ADAPTER,
                stage=MAP_PROOF_ARCHITECTURE,
                frontier_digest=FRONTIER,
                target_digest=sha256_digest(payload),
            )
            submission = wrap_worker_outputs(
                action.envelope,
                deterministic_stage_worker_identity(MAP_PROOF_ARCHITECTURE),
                ((ARCHITECTURE_MEDIA_TYPE, b"{}"),),
            )
            outcome = DeterministicSpiderStageChecker(
                MAP_PROOF_ARCHITECTURE
            ).check(action.envelope, submission, {sha256_digest(payload): payload})
            self.assertIs(outcome.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)


if __name__ == "__main__":
    unittest.main()
