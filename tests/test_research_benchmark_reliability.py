"""Regression coverage for long-run failures, without models or cloud calls."""

from contextlib import closing
from pathlib import Path
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph_research.adaptive_codex_worker import node_finalization_reserve_ms
from proofgraph_research.adaptive_packet_emitter import PacketEmitterError, validate_output_tree
from proofgraph_research.experiment_evidence import (disk_requirement, evidence_inventory,
    inventory_difference, native_storage_policy, preflight_disk, seal_native_evidence)
from proofgraph_research.experiment_process import supervise
from proofgraph_research.experiment_spec import ExperimentError, MAX_BYTES, MAX_RETAINED_BYTES, regular_bytes
from proofgraph_research.native_resources import DEFAULT_NODE_TASKS, tool_environment, tool_thread_budget


class BenchmarkReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        self.spec = {"budget": {"output_bytes": MAX_BYTES},
                     "controls": {"native_storage": native_storage_policy()}}

    def test_emitter_checks_effective_limits_before_final_submission(self):
        limits = {"max_entries": 3, "max_file_bytes": 5, "max_total_bytes": 8}
        (self.artifacts / "a.txt").write_bytes(b"12345")
        validate_output_tree(self.artifacts, limits)
        (self.artifacts / "b.txt").write_bytes(b"1234")
        with self.assertRaisesRegex(PacketEmitterError, "total 9 bytes exceeds 8"):
            validate_output_tree(self.artifacts, limits)
        (self.artifacts / "b.txt").write_bytes(b"123")
        validate_output_tree(self.artifacts, limits)
        (self.artifacts / "one").mkdir()
        (self.artifacts / "two").mkdir()
        with self.assertRaisesRegex(PacketEmitterError, "including directories"):
            validate_output_tree(self.artifacts, limits)
        with self.assertRaisesRegex(PacketEmitterError, "missing or invalid"):
            validate_output_tree(self.artifacts, None)

    def test_emitter_rejects_symlinks_and_accepts_only_bounded_cache_files(self):
        limits = {"max_entries": 8, "max_file_bytes": 5, "max_total_bytes": 8}
        cache = self.artifacts / "__pycache__"
        cache.mkdir()
        (cache / "a.cpython-314.pyc").write_bytes(b"pyc")
        validate_output_tree(self.artifacts, limits)
        (self.artifacts / "link.txt").symlink_to(cache / "a.cpython-314.pyc")
        with self.assertRaisesRegex(PacketEmitterError, "not a regular file"):
            validate_output_tree(self.artifacts, limits)

    def test_retention_is_not_a_json_size_limit(self):
        self.assertEqual(MAX_BYTES, 64 * 1024**2)
        self.assertEqual(MAX_RETAINED_BYTES, 64 * 1024**3)
        self.assertEqual(native_storage_policy()["retained_bytes"], 32 * 1024**3)
        for invalid in (True, 0, 65, 1.5):
            with self.assertRaises(ExperimentError):
                native_storage_policy(invalid)
        large_json = self.root / "large.json"
        with large_json.open("wb") as stream:
            stream.truncate(MAX_BYTES + 1)
        with self.assertRaisesRegex(ExperimentError, "bounded regular file"):
            regular_bytes(large_json)

    def test_disk_preflight_accounts_for_both_arms_and_all_copies(self):
        needed = disk_requirement(self.spec, 2)
        self.assertEqual(needed["required_free_bytes"], (2 * (64 + 3 * 32) + 16) * 1024**3)
        with patch("proofgraph_research.experiment_evidence.shutil.disk_usage") as usage:
            usage.return_value.free = 250 * 1024**3
            with self.assertRaisesRegex(ExperimentError, "insufficient benchmark disk"):
                preflight_disk(self.root, self.spec, 2)
            usage.return_value.free = needed["required_free_bytes"]
            self.assertEqual(preflight_disk(self.root, self.spec, 2)["trial_count"], 2)

    def test_sqlite_wal_export_preserves_rows_and_does_not_change_on_read(self):
        path = self.artifacts / "000/campaign/authority.sqlite3"
        path.parent.mkdir(parents=True)
        # Keep the source connection open to exercise outstanding committed WAL
        # bytes. Only the detached copy is checkpointed/normalized by export.
        with closing(sqlite3.connect(path)) as live:
            live.execute("PRAGMA journal_mode=WAL")
            live.execute("CREATE TABLE findings (claim TEXT)")
            live.execute("INSERT INTO findings VALUES ('unbounded structural lemma')")
            live.commit()
            self.assertTrue(Path(str(path) + "-wal").exists())
            receipt = seal_native_evidence(self.artifacts, self.spec)
            expected = evidence_inventory(self.artifacts, self.spec)
            self.assertEqual(receipt["normalized_sqlite"], ["000/campaign/authority.sqlite3"])
            for _ in range(3):
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as snapshot:
                    self.assertEqual(snapshot.execute("SELECT claim FROM findings").fetchone()[0],
                                     "unbounded structural lemma")
            self.assertEqual(evidence_inventory(self.artifacts, self.spec), expected)
            self.assertTrue((self.root / "producer-artifacts/000/campaign/authority.sqlite3").exists())
            self.assertFalse(Path(str(path) + "-wal").exists())
        # A byte change is still detected, with a useful pathname diagnostic.
        path.chmod(0o600)
        with path.open("ab") as stream:
            stream.write(b"tamper")
        self.assertIn("authority.sqlite3", inventory_difference(expected, evidence_inventory(self.artifacts, self.spec)))

    def test_native_trial_exports_then_survives_analysis_report_and_replay(self):
        from tests.test_research_experiment import ExperimentTests
        from proofgraph_research.experiment_runner import report, replay
        fixture = ExperimentTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.spec["arms"][0].update(
            adapter="adaptive-single", model="gpt-6.1-sol",
            command=fixture.command([str(fixture.producer), "native"]))
        # No model: the existing native-CLI fixture emits a small checked spider
        # certificate. Add a real launcher-path WAL database to exercise export.
        fixture.producer.write_text(fixture.producer.read_text().replace(
            "    output.mkdir()", """    output.mkdir()
    import sqlite3
    db = sqlite3.connect(output / 'authority.sqlite3')
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('CREATE TABLE findings (claim TEXT)')
    db.execute("INSERT INTO findings VALUES ('retained')")
    db.commit()
    db.close()"""))
        original = fixture.execute()
        trial = original["trials"][0]
        self.assertTrue(trial["success"], trial)
        self.assertEqual(trial["evidence_export"]["normalized_sqlite"],
                         ["000/campaign/authority.sqlite3"])
        root = fixture.root / "trials" / trial["id"]
        db_path = root / "artifacts/000/campaign/authority.sqlite3"
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT claim FROM findings").fetchone(), ("retained",))
        (root / "producer-artifacts/later-observation.txt").write_text("not sealed evidence")
        self.assertEqual(report(fixture.root), original)
        self.assertTrue(replay(fixture.root, trial["id"])["agrees"])
        self.assertEqual(report(fixture.root), original)

    def test_detached_export_is_independent_and_rejects_symlinks(self):
        (self.artifacts / "proof.txt").write_text("lemma")
        seal_native_evidence(self.artifacts, self.spec)
        (self.root / "producer-artifacts/proof.txt").write_text("later live observation")
        self.assertEqual((self.artifacts / "proof.txt").read_text(), "lemma")
        other = self.root / "other"
        other.mkdir()
        (other / "escape").symlink_to(self.root / "producer-artifacts/proof.txt")
        with self.assertRaisesRegex(ExperimentError, "symlink"):
            seal_native_evidence(other, self.spec)

    def test_storage_warning_allows_final_packet_before_hard_limit(self):
        pressure = self.root / "pressure.json"
        script = (
            "import time; from pathlib import Path; "
            f"p=Path({str(pressure)!r}); out=Path({str(self.artifacts)!r}); "
            "(out/'evidence').write_bytes(b'x'*78000)\n"
            "while not p.exists(): time.sleep(.01)\n"
            "(out/'final.txt').write_text('partial results, not a proof')\n"
        )
        job = {"argv": [sys.executable, "-c", script], "cwd": self.root,
               "env": {}, "output": self.artifacts, "pressure_file": pressure}
        result = supervise([job], 2000, 100_000)
        self.assertEqual(result["status"], "completed")
        self.assertEqual((self.artifacts / "final.txt").read_text(), "partial results, not a proof")
        self.assertEqual(sum(e["kind"] == "resource_pressure_handoff" for e in result["events"]), 1)
        self.assertEqual(json.loads(pressure.read_bytes())["reason"], "storage_pressure")

    def test_more_than_four_gib_of_certificates_is_not_automatically_a_violation(self):
        # Sparse files: exercise real filesystem accounting without allocating
        # gigabytes of test data or reading/hashing pretend certificates.
        for index in range(10):
            with (self.artifacts / str(index)).open("wb") as stream:
                stream.truncate(450 * 1024**2)
        job = {"argv": [sys.executable, "-c", "pass"], "cwd": self.root,
               "env": {}, "output": self.artifacts}
        result = supervise([job], 2000, 8 * 1024**3, output_file_bytes=512 * 1024**2)
        self.assertEqual(result["status"], "completed")
        self.assertGreater(result["storage"]["peak_retained_bytes"], 4 * 1024**3)

    def test_thread_defaults_and_reporting_reserve_are_bounded(self):
        self.assertEqual(DEFAULT_NODE_TASKS, 2048)
        with patch("proofgraph_research.native_resources.os.sched_getaffinity", return_value=set(range(14)), create=True):
            self.assertEqual(tool_thread_budget(4), 3)
        self.assertEqual(set(tool_environment(3).values()), {"3"})
        for invalid in (True, 0, 257):
            with self.assertRaises(ValueError):
                tool_environment(invalid)
        self.assertEqual(node_finalization_reserve_ms(5_400_000), 900_000)
        self.assertEqual(node_finalization_reserve_ms(600_000), 120_000)
        self.assertEqual(node_finalization_reserve_ms(60_000), 0)


if __name__ == "__main__":
    unittest.main()
