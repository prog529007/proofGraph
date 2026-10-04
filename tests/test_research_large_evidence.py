from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive_codex import (
    AdaptiveCheckpointCapacityError, AdaptiveCheckpointLimits, AdaptiveWorkspaceCheckpoint,
)
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CodexCliResearchWorker, CodexOutputRoleSpec, CodexWorkerConfig, _ProcessCapture,
)
from proofgraph_research.experiment_adapters import validate_options
from proofgraph_research.experiment_process import harvest_large_evidence
from proofgraph_research.experiment_spec import ExperimentError, inventory
from proofgraph_research.large_evidence import (
    CHUNK_BYTES, INDEX_PATH, LargeEvidenceError, capture_large_evidence, decode_index,
    reconstruct_file, validate_limits,
)
from tests.test_research_codex_executor import (
    CHECKER_ID, WORKER_ID, ObservationAwareChecker, action,
)


class _EvidenceWorker(CodexCliResearchWorker):
    """Run real materialization, retention and cleanup without a model call."""

    def _execute_process(self, argv, *, scratch, prompt, timeout_ms, progress):
        self.observed_scratch = scratch
        evidence = scratch / "work/evidence"
        evidence.mkdir(parents=True)
        (evidence / "proof.lrat").write_bytes(self.proof)
        (scratch / "outputs/certificate").write_bytes(self.certificate)
        request = json.loads((scratch / "control/request.json").read_bytes())
        (scratch / "raw/last-message.json").write_bytes(canonical_json_bytes({
            "execution_metadata_digest": request["execution_metadata_digest"],
            "schema_version": request["schema_version"], "status": "completed", "summary": "fixture",
            "outputs": [{"path": "certificate", "role": "proof_memo", "media_type": "text/plain",
                         "size_bytes": len(self.certificate), "sha256": sha256_digest(self.certificate)}],
        }))
        return _ProcessCapture(0, b'{"type":"turn.completed"}\n', b"", 1, False, (), "",
                               peak_memory_bytes=1)


class LargeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="large-evidence-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.output = self.root / "artifacts/000"
        self.store = FilesystemContentAddressedStore(self.output / "campaign/objects")
        self.scratch = self.root / "scratch"
        (self.scratch / "work/evidence").mkdir(parents=True)
        self.node = sha256_digest(b"node")

    def capture(self, *, file_bytes=2 * CHUNK_BYTES, total_bytes=3 * CHUNK_BYTES):
        payload = capture_large_evidence(self.scratch, node_envelope_digest=self.node,
                                         file_bytes=file_bytes, total_bytes=total_bytes, store=self.store)
        self.store.put_quarantined(payload)
        return decode_index(payload)

    def harvest(self, **changes):
        limits = {"remaining_bytes": 8 * CHUNK_BYTES, "remaining_files": 128,
                  "remaining_entries": 1024, "file_limit": 2 * CHUNK_BYTES}
        limits.update(changes)
        return harvest_large_evidence(self.output, self.output / "large-evidence", **limits)

    def run_worker(self, proof, certificate):
        config = CodexWorkerConfig(codex_executable=Path("/usr/bin/true").resolve(strict=True),
            model="fixture", scratch_root=self.root,
            output_role_specs=(CodexOutputRoleSpec(role="proof_memo", min_count=1, max_count=1,
                                                 media_types=("text/plain",)),),
            large_evidence_file_bytes=2 * CHUNK_BYTES, large_evidence_total_bytes=3 * CHUNK_BYTES)
        worker = _EvidenceWorker(config, environment={})
        worker.proof, worker.certificate = proof, certificate
        selected = action()
        checker = ObservationAwareChecker()
        executor = CodexCliResearchExecutor(worker, worker_identity_digest=WORKER_ID,
                                            store=self.store, checkers={CHECKER_ID: checker},
                                            peak_memory_resolver=lambda result: 1)
        attempt = executor.execute(selected, {selected.envelope.target_digest: b"target"})
        self.assertIsNotNone(attempt.submission, str(attempt))
        self.assertFalse(worker.observed_scratch.exists())
        observation = checker.observations[0]
        index_binding = next(item for item in observation.retained_artifacts if item.path == INDEX_PATH)
        index = decode_index(self.store.get_quarantined(index_binding.payload_digest))
        self.assertEqual(index["node_envelope_digest"], selected.envelope.payload_digest)
        self.assertEqual(index["authority_effect"], "none")
        self.assertEqual(len(attempt.submission.outputs), 2)  # Small report + observation, never large chunks.
        return index

    def test_limits_and_adapter_options_require_explicit_paired_bounded_opt_in(self):
        validate_limits(0, 0)
        validate_limits(512 * CHUNK_BYTES, 2048 * CHUNK_BYTES)
        for values in ((1, 0), (0, 1), (2, 1), (True, 1), (513 * CHUNK_BYTES, 2048 * CHUNK_BYTES),
                       (1, 2049 * CHUNK_BYTES)):
            with self.subTest(values=values), self.assertRaises(LargeEvidenceError):
                validate_limits(*values)
        arm = {"adapter": "adaptive", "command": {"argv": ["runner"]},
               "options": ["--large-evidence-file-bytes", "1048576", "--large-evidence-total-bytes", "2097152"]}
        validate_options(arm)
        for options in (["--large-evidence-file-bytes", "1048576"],
                        ["--large-evidence-file-bytes", "01", "--large-evidence-total-bytes", "2"]):
            with self.assertRaises(ExperimentError):
                validate_options({**arm, "options": options})

    def test_completed_worker_large_file_survives_scratch_cleanup_and_harvest(self):
        payload = b"x" * (CHUNK_BYTES + 73)
        index = self.run_worker(payload, b"bounded certificate report")
        self.assertEqual([chunk["size_bytes"] for chunk in index["files"][0]["chunks"]], [CHUNK_BYTES, 73])
        receipt = self.harvest()
        self.assertEqual(receipt["files"], 1)
        self.assertEqual(receipt["bytes"], len(payload))
        files = list((self.output / "large-evidence").rglob("proof.lrat"))
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].read_bytes(), payload)
        self.assertEqual(files[0].stat().st_mode & 0o222, 0)

    def test_single_file_and_aggregate_rejections_are_explicit(self):
        evidence = self.scratch / "work/evidence"
        (evidence / "a").write_bytes(b"a" * 9)
        (evidence / "b").write_bytes(b"b" * 9)
        (evidence / "c").write_bytes(b"c" * 11)
        index = self.capture(file_bytes=10, total_bytes=15)
        self.assertEqual(index["status"], "partial")
        self.assertEqual(index["retained_bytes"], 9)
        self.assertEqual([item["reason"] for item in index["files"]],
                         [None, "aggregate-byte-limit", "file-byte-limit"])
        receipt = self.harvest()
        self.assertEqual(receipt["files"], 1)
        self.assertEqual(receipt["skipped"]["rejected"], 2)

    def test_short_regular_file_reads_fill_one_bounded_chunk(self):
        (self.scratch / "work/evidence/proof.lrat").write_bytes(b"proof")
        original_read = os.read
        with patch("proofgraph_research.large_evidence.os.read",
                   side_effect=lambda fd, maximum: original_read(fd, min(maximum, 2))):
            index = self.capture(file_bytes=10, total_bytes=10)
        self.assertEqual(index["files"][0]["status"], "retained")
        self.assertEqual([chunk["size_bytes"] for chunk in index["files"][0]["chunks"]], [5])

    def test_symlinks_hardlinks_fifo_and_evidence_parent_link_are_not_read(self):
        evidence = self.scratch / "work/evidence"
        outside = self.root / "outside"
        outside.write_bytes(b"private")
        (evidence / "symlink").symlink_to(outside)
        os.link(outside, evidence / "hardlink")
        os.mkfifo(evidence / "fifo")
        index = self.capture()
        self.assertEqual(index["retained_bytes"], 0)
        self.assertTrue(all(item["status"] == "rejected" for item in index["files"]))
        shutil.rmtree(evidence)
        evidence.symlink_to(self.root, target_is_directory=True)
        index = self.capture()
        self.assertTrue(index["errors"])
        self.assertFalse(index["files"])

    def test_same_envelope_different_attempt_certificates_have_distinct_paths(self):
        path = self.scratch / "work/evidence/proof.lrat"
        for payload in (b"bad proof", b"better proof"):
            path.write_bytes(payload)
            self.capture()
        receipt = self.harvest()
        self.assertEqual(receipt["files"], 2)
        self.assertEqual({path.read_bytes() for path in (self.output / "large-evidence").rglob("proof.lrat")},
                         {b"bad proof", b"better proof"})

    def test_corrupt_missing_and_wrong_whole_identity_never_leave_candidate_prefix(self):
        (self.scratch / "work/evidence/proof.lrat").write_bytes(b"proof")
        index = self.capture()
        item = index["files"][0]
        for getter, receipt in ((lambda digest: b"wrong", item),
                                (self.store.get_quarantined, {**item, "payload_digest": sha256_digest(b"other")})):
            destination = self.root / "reconstructed"
            with self.assertRaises(LargeEvidenceError):
                reconstruct_file(receipt, getter, destination)
            self.assertFalse(destination.exists())
        digest = item["chunks"][0]["payload_digest"].removeprefix("sha256:")
        chunk = self.store.layout.quarantine / digest[:2] / digest[2:]
        chunk.unlink()
        receipt = self.harvest()
        self.assertEqual(receipt["files"], 0)
        self.assertEqual(receipt["skipped"]["invalid"], 1)
        self.assertFalse(list((self.output / "large-evidence").rglob("proof.lrat")))

    def test_file_changed_during_streaming_is_only_forensic_rejected_chunks(self):
        path = self.scratch / "work/evidence/proof.lrat"
        path.write_bytes(b"x" * (CHUNK_BYTES + 13))
        store = self.store

        class MutatingSink:
            changed = False

            def put_quarantined(self, payload, *, expected_id):
                result = store.put_quarantined(payload, expected_id=expected_id)
                if not self.changed:
                    self.changed = True
                    with path.open("ab") as stream:
                        stream.write(b"changed")
                return result

        receipt = capture_large_evidence(self.scratch, node_envelope_digest=self.node,
            file_bytes=2 * CHUNK_BYTES, total_bytes=3 * CHUNK_BYTES, store=MutatingSink())
        index = decode_index(receipt)
        self.assertEqual(index["files"][0]["status"], "rejected")
        self.assertTrue(index["files"][0]["chunks"])
        self.assertIsNone(index["files"][0]["payload_digest"])
        self.assertEqual(index["retained_bytes"], sum(item["size_bytes"] for item in index["files"][0]["chunks"]))

    def test_reconstruction_short_write_rejects_without_prefix(self):
        (self.scratch / "work/evidence/proof.lrat").write_bytes(b"proof")
        item = self.capture()["files"][0]

        class ShortWriter(io.BytesIO):
            def write(self, data):
                return len(data) - 1

        destination = self.root / "short-write"
        with patch.object(Path, "open", return_value=ShortWriter()):
            with self.assertRaisesRegex(LargeEvidenceError, "short write"):
                reconstruct_file(item, lambda digest: b"proof", destination)
        self.assertFalse(destination.exists())

    def test_harvest_obeys_independent_retained_budget(self):
        (self.scratch / "work/evidence/proof.lrat").write_bytes(b"proof")
        self.capture()
        receipt = self.harvest(remaining_bytes=4)
        self.assertEqual(receipt["files"], 0)
        self.assertEqual(receipt["skipped"]["byte_limit"], 1)
        self.assertFalse((self.output / "large-evidence").exists())

    def test_final_inventory_path_cap_includes_retained_prefixes_before_mkdir(self):
        evidence = self.scratch / "work/evidence"
        for third_component_bytes in (96, 120):
            directory = evidence / ("a" * 120) / ("b" * 120) / ("c" * third_component_bytes)
            directory.mkdir(parents=True)
            (directory / "proof.lrat").write_bytes(b"proof")
        index = self.capture()
        self.assertTrue(all(item["status"] == "retained" for item in index["files"]))
        receipt = self.harvest()
        self.assertEqual(receipt["files"], 1)
        self.assertEqual(receipt["skipped"]["path_limit"], 1)
        files = list((self.output / "large-evidence").rglob("proof.lrat"))
        self.assertEqual(len(files), 1)
        self.assertEqual(len(files[0].relative_to(self.root / "artifacts").as_posix()), 512)
        self.assertFalse(list((self.output / "large-evidence").rglob("c" * 120)))
        frozen = inventory(self.root / "artifacts", limit=8 * CHUNK_BYTES,
                           max_entries=1024, file_limit=2 * CHUNK_BYTES)
        self.assertIn(files[0].relative_to(self.root / "artifacts").as_posix(), frozen)

    def test_index_rejects_changed_totals_authority_unsafe_paths_and_deep_json(self):
        (self.scratch / "work/evidence/proof.lrat").write_bytes(b"proof")
        index = self.capture()
        for field, value in (("retained_bytes", 0), ("authority_effect", "proof"), ("status", "empty")):
            with self.assertRaises(LargeEvidenceError):
                decode_index(canonical_json_bytes({**index, field: value}))
        changed = json.loads(canonical_json_bytes(index))
        changed["files"][0]["path"] = "work/evidence/../outside"
        with self.assertRaises(LargeEvidenceError):
            decode_index(canonical_json_bytes(changed))
        with self.assertRaises(LargeEvidenceError):
            decode_index(b'{"x":' + b'[' * 4000 + b'0' + b']' * 4000 + b'}')

    def test_network_transport_opt_in_fails_before_qualification_or_model_launch(self):
        from proofgraph_research.network_cli import _live_components
        with patch("proofgraph_research.network_cli._read", return_value=json.dumps([
            "--workers", "1", "--large-evidence-file-bytes", "1048576",
            "--large-evidence-total-bytes", "2097152"])), patch(
                "proofgraph_research.network_cli.default_live_component_builder") as builder:
            with self.assertRaisesRegex(ValueError, "local-only"):
                with _live_components(self.root, self.root / "options.json", deadline_unix_ms=1):
                    self.fail("unsupported network evidence transport admitted")
            builder.assert_not_called()

    def test_large_evidence_is_excluded_only_from_explicit_small_checkpoint(self):
        (self.scratch / "work/notes.md").write_bytes(b"useful research notes")
        (self.scratch / "work/evidence/proof.lrat").write_bytes(b"x" * 1024)
        limits = AdaptiveCheckpointLimits(max_file_bytes=128, max_total_bytes=256)
        with self.assertRaises(AdaptiveCheckpointCapacityError):
            AdaptiveWorkspaceCheckpoint.capture(self.scratch / "work", source_node_digest=self.node, limits=limits)
        checkpoint = AdaptiveWorkspaceCheckpoint.capture(self.scratch / "work", source_node_digest=self.node,
                                                         limits=limits, excluded_directories=("evidence",))
        self.assertEqual([file.path for file in checkpoint.manifest.files], ["notes.md"])

    @unittest.skipUnless(sys.platform == "linux" and sys.maxsize >= 2**63 - 1
                         and Path("/usr/bin/gcc").is_file(), "native LRAT fixture requires Linux64/GCC")
    def test_capture_cleanup_cas_harvest_frozen_inventory_and_independent_root_grade(self):
        from proofgraph_research.experiment_stahl_checker import evaluate
        from proofgraph_research.stahl_problem import ENCODING_PROFILE, UNSAT_PROFILE, StahlInstance, write_cnf
        profile_path = Path(__file__).resolve().parents[1] / "benchmarks/stahl_k4_2026_10_03/lrat_profile.py"
        spec = importlib.util.spec_from_file_location("large_evidence_lrat_profile", profile_path)
        profile = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(profile)
        binary = self.root / "qualified-checker"
        profile.build_checker(binary)
        instance = StahlInstance(2, 1, 1, 1)
        formula = io.BytesIO()
        facts = write_cnf(instance, formula)
        self.assertEqual(formula.getvalue(), b"p cnf 2 3\n-1 -2 0\n1 0\n2 0\n")
        # >1MiB of actual conforming RUP additions, then the full-CNF contradiction.
        proof = b"".join(f"{index} 1 0 2 0\n".encode() for index in range(4, 100004)) + b"100004 0 2 3 1 0\n"
        self.assertGreater(len(proof), CHUNK_BYTES)
        certificate = {"profile": UNSAT_PROFILE, "obligation": "lower", **instance.to_dict(),
                       "encoding_profile": ENCODING_PROFILE, "formula_digest": facts["formula_digest"],
                       "proof_file": "work/evidence/proof.lrat", "proof_digest": sha256_digest(proof)}
        self.run_worker(proof, canonical_json_bytes(certificate))
        self.assertEqual(self.harvest()["files"], 1)
        inputs = self.root / "inputs"
        inputs.mkdir()
        (inputs / "stahl-obligations.json").write_bytes(canonical_json_bytes({
            "lower": {**instance.to_dict(), "kind": "uncolorable"}}))
        artifacts = self.root / "artifacts"
        frozen = inventory(artifacts, limit=8 * CHUNK_BYTES, max_entries=1024, file_limit=2 * CHUNK_BYTES)
        request = {"inputs": str(inputs), "artifacts": str(artifacts), "artifact_inventory": frozen,
                   "obligations": ["lower"], "result": str(self.root / "result.json")}
        with patch.dict(os.environ, {"PROOFGRAPH_STAHL_LRAT_CHECK": str(binary),
                                     "PROOFGRAPH_STAHL_CHECK_SECONDS": "30"}, clear=True):
            result = evaluate(request)
        self.assertEqual(result["obligations"]["lower"]["status"], "proved")
        scored = result["obligations"]["lower"]["artifacts"]
        self.assertTrue(any("/large-evidence/" in name and name.endswith("/work/evidence/proof.lrat") for name in scored))
        self.assertEqual(frozen, inventory(artifacts, limit=8 * CHUNK_BYTES, max_entries=1024,
                                           file_limit=2 * CHUNK_BYTES))


if __name__ == "__main__":
    unittest.main()
