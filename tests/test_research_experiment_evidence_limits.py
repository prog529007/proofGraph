"""Evidence accounting scales independently of bounded public task inputs."""

from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph_research.experiment_process import harvest_native_candidates, supervise, tree_usage
from proofgraph_research.experiment_metrics import retained_usage
from proofgraph_research.experiment_runner import copy_inventory, replay, run
from proofgraph_research.experiment_spec import (
    MAX_BYTES, MAX_FILES, ExperimentError, freeze, inventory, regular_bytes,
    retained_entry_limit, retained_file_limit, snapshot_file, validate,
)
from tests import test_research_experiment as fixtures
from tests import test_research_experiment_storage as storage_fixtures


class NativeTelemetryEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name)
        self.cas = self.output / "campaign/objects/v1/objects/sha256/00"
        self.cas.mkdir(parents=True)

    def test_large_opaque_cas_blobs_are_skipped_without_losing_valid_telemetry(self):
        from proofgraph_research.codex_executor import CodexRunObservation, _MAX_OBSERVATION_BYTES
        from tests.test_research_codex_executor import action, worker_result

        observation = CodexRunObservation.capture(action(), worker_result(),
                                                  submission_mode="declared_outputs_and_observation")
        telemetry = self.cas / "observation"
        telemetry.write_bytes(observation.to_bytes())
        for size in (_MAX_OBSERVATION_BYTES + 1, MAX_BYTES + 1, 512 * 1024**2):
            with (self.cas / f"opaque-{size}").open("wb") as stream:
                stream.truncate(size)
        with patch("proofgraph_research.experiment_metrics.regular_bytes", wraps=regular_bytes) as read:
            measured = retained_usage({"adapter": "adaptive"}, self.output)
        read.assert_called_once_with(telemetry, limit=_MAX_OBSERVATION_BYTES)
        self.assertEqual(measured["records"], 1)
        self.assertEqual(measured["measurements"]["input_tokens"]["total"], 19)
        self.assertEqual(measured["coverage"], "retained_records_only")

    def test_large_file_skip_does_not_follow_symlinks(self):
        target = self.output / "outside"
        with target.open("wb") as stream:
            stream.truncate(MAX_BYTES + 1)
        (self.cas / "link").symlink_to(target)
        with self.assertRaisesRegex(ExperimentError, "not a regular file"):
            retained_usage({"adapter": "adaptive"}, self.output)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO safety requires Unix")
    def test_special_cas_files_fail_without_blocking(self):
        os.mkfifo(self.cas / "fifo")
        with self.assertRaisesRegex(ExperimentError, "not a regular file"):
            retained_usage({"adapter": "adaptive"}, self.output)


class EvidenceEntryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "output"
        self.output.mkdir()

    def job(self, output=None):
        return {"argv": [sys.executable, "-c", "pass"], "cwd": self.root,
                "env": dict(os.environ), "output": output or self.output}

    def test_directory_entries_are_counted_but_not_fabricated_as_files(self):
        (self.output / "empty").mkdir()
        (self.output / "nested").mkdir()
        (self.output / "nested" / "data").write_bytes(b"data")
        with self.assertRaisesRegex(ExperimentError, "entry limit"):
            inventory(self.output, max_entries=2)
        self.assertEqual(set(inventory(self.output, max_entries=3)), {"nested/data"})

    def test_aggregate_entry_overrun_is_measured_and_cleanup_is_retained(self):
        other = self.root / "other"
        other.mkdir()
        for output in (self.output, other):
            for index in range(4):
                (output / str(index)).mkdir()
        result = supervise([self.job(), self.job(other)], 1000, 4096,
                           output_entries=10, output_root_entries=2)
        self.assertEqual(result["status"], "output_limit")
        self.assertEqual(result["limit_kind"], "retained_entries")
        self.assertEqual(result["storage"]["retained_entry_limit"], 10)
        self.assertEqual(result["storage"]["peak_retained_entries"], 11)
        self.assertEqual(result["storage"]["retained_root_entries"], 2)
        self.assertTrue(result["events"])

    def test_final_cleanup_entry_overshoot_is_not_an_invalid_exception(self):
        def cleanup(pid):
            for index in range(8):
                (self.output / str(index)).mkdir()
            return []
        result = supervise([{**self.job(), "cleanup": cleanup}], 1000, 4096,
                           output_entries=5)
        self.assertEqual(result["status"], "output_limit")
        self.assertEqual(result["limit_kind"], "retained_entries")
        self.assertTrue(result["managed_scope_cleanup"])

    def test_cutoff_reserves_all_new_directories_and_reuses_existing_ones(self):
        scratch = self.root / "scratch"
        outputs = scratch / "proofgraph-codex-fixture" / "outputs" / "nested"
        outputs.mkdir(parents=True)
        (outputs / "a").write_bytes(b"a")
        (outputs / "b").write_bytes(b"b")
        (outputs / "c").write_bytes(b"c")
        destination = self.output / "cutoff"
        result = harvest_native_candidates(scratch, destination, remaining_bytes=100,
                                           remaining_files=100, remaining_entries=6)
        self.assertEqual(result["entries"], 6)  # cutoff/attempt/outputs/nested + two files
        self.assertEqual(result["files"], 2)
        self.assertEqual(result["skipped"]["entry_limit"], 1)
        self.assertEqual(tree_usage(self.output, max_entries=6)["entries"], 6)

    def test_cutoff_no_space_does_not_create_uninventoried_directories(self):
        scratch = self.root / "scratch"
        outputs = scratch / "proofgraph-codex-fixture" / "outputs"
        outputs.mkdir(parents=True)
        (outputs / "proof").write_bytes(b"proof")
        result = harvest_native_candidates(scratch, self.output / "cutoff", remaining_bytes=100,
                                           remaining_files=100, remaining_entries=3)
        self.assertEqual(result["entries"], 0)
        self.assertEqual(result["files"], 0)
        self.assertFalse((self.output / "cutoff").exists())

    def test_larger_evidence_still_rejects_symlinks_and_special_files(self):
        (self.output / "outside").symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ExperimentError, "symlink"):
            inventory(self.output, max_entries=100_000, file_limit=2 * MAX_BYTES)
        (self.output / "outside").unlink()
        os.mkfifo(self.output / "fifo")
        with self.assertRaisesRegex(ExperimentError, "bounded regular file"):
            inventory(self.output, max_entries=100_000, file_limit=2 * MAX_BYTES)

    def test_large_opaque_file_is_streamed_but_json_and_inputs_stay_bounded(self):
        path = self.output / "state.sqlite3"
        with path.open("wb") as stream:
            stream.truncate(MAX_BYTES + 1)
        with self.assertRaisesRegex(ExperimentError, "bounded regular file"):
            regular_bytes(path)
        with self.assertRaisesRegex(ExperimentError, "bounded regular file"):
            inventory(self.output)
        expected = inventory(self.output, limit=2 * MAX_BYTES, max_entries=100,
                             file_limit=2 * MAX_BYTES)
        destination = self.root / "copied"
        copy_inventory(self.output, expected, destination, limit=2 * MAX_BYTES,
                       max_entries=100, file_limit=2 * MAX_BYTES)
        self.assertEqual(snapshot_file(destination / path.name, limit=2 * MAX_BYTES), expected[path.name])

    def test_oversized_single_evidence_file_is_a_declared_output_limit(self):
        (self.output / "state").write_bytes(b"x" * 2048)
        result = supervise([self.job()], 1000, 8192, output_file_bytes=1024)
        self.assertEqual(result["status"], "output_limit")
        self.assertEqual(result["limit_kind"], "retained_file")
        self.assertEqual(result["storage"]["retained_file_byte_limit"], 1024)


class EvidenceInventoryExperimentTests(unittest.TestCase):
    command = fixtures.ExperimentTests.command

    def setUp(self):
        storage_fixtures.NativeStorageExperimentTests.setUp(self)

    def test_optional_frozen_fields_and_legacy_defaults(self):
        self.assertEqual(retained_entry_limit(self.spec), MAX_FILES)
        self.assertEqual(retained_file_limit(self.spec), MAX_BYTES)
        storage = self.spec["controls"]["native_storage"]
        storage.update(retained_entries=100_000, retained_bytes=2 * 1024**3,
                       retained_file_bytes=512 * 1024**2)
        record = freeze(self.spec, self.root)
        self.assertEqual(record["spec"]["controls"]["native_storage"], storage)
        for field, values in (("retained_entries", (0, True, "10000", 100_001)),
                              ("retained_file_bytes", (0, True, "1024", 512 * 1024**2 + 1)),
                              ("retained_bytes", (64 * 1024**3 + 1,))):
            old = storage[field]
            for value in values:
                storage[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ExperimentError):
                    validate(self.spec)
            storage[field] = old

    def test_more_than_8192_files_and_directories_survive_check_copy_report_and_replay(self):
        self.spec["controls"]["native_storage"]["retained_entries"] = 20_000
        self.spec["budget"].update(wall_time_ms=20_000, worker_time_ms=20_000,
                                   checker_time_ms=20_000)
        self.producer.write_text(fixtures.PRODUCER.replace(
            '    output.mkdir()\n',
            '    output.mkdir()\n'
            '    for i in range(8250):\n'
            '        directory = output / "state" / str(i // 100)\n'
            '        directory.mkdir(parents=True, exist_ok=True)\n'
            '        (directory / str(i)).write_bytes(b"x")\n'))
        freeze(self.spec, self.root)
        with patch("proofgraph_research.experiment_runner.cleanup_native_scopes", return_value=[]):
            result = run(self.root)["trials"][0]
        self.assertTrue(result["success"], result.get("error"))
        self.assertGreater(len(result["artifact_inventory"]), MAX_FILES)
        self.assertGreater(result["producer"]["storage"]["peak_retained_entries"], MAX_FILES)
        self.assertEqual(result["producer"]["storage"]["retained_entry_limit"], 20_000)
        self.assertTrue(replay(self.root, result["id"])["agrees"])
        # The same files still cannot be frozen as public inputs by accident.
        with self.assertRaisesRegex(ExperimentError, "snapshot exceeds"):
            inventory(self.root / "trials" / result["id"] / "artifacts")

    def test_evidence_entry_failure_retains_producer_reason_in_trial(self):
        self.spec["controls"]["native_storage"]["retained_entries"] = 10
        self.producer.write_text(fixtures.PRODUCER.replace(
            '    output.mkdir()\n',
            '    output.mkdir()\n'
            '    for i in range(20): (output / str(i)).mkdir()\n'))
        freeze(self.spec, self.root)
        with patch("proofgraph_research.experiment_runner.cleanup_native_scopes", return_value=[]):
            result = run(self.root)["trials"][0]
        self.assertEqual(result["status"], "output_limit")
        self.assertEqual(result["producer"]["limit_kind"], "retained_entries")
        self.assertNotIn("error", result)


if __name__ == "__main__":
    unittest.main()
