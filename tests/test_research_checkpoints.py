from __future__ import annotations

from dataclasses import replace
import fcntl
import datetime as dt
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph.canonical import sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive_local import AdaptiveLocalLaunchError, _parser
from proofgraph_research.research_checkpoints import (
    CaptureLimitReached, CaptureLimits, CheckpointCollector, CheckpointProcess,
    DEFAULT_INTERVAL_SECONDS, _safe_read, _watch,
)


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-checkpoints-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.store = FilesystemContentAddressedStore(self.root / "objects")
        self.limits = replace(CaptureLimits(), read_bytes_per_second=64 * 1024 * 1024,
                              free_space_reserve_bytes=1, max_cpu_seconds=5)
        self.db = sqlite3.connect(self.root / "authority.sqlite3", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE canonical_records(record_id TEXT PRIMARY KEY,record_kind TEXT,canonical_bytes BLOB)")
        self.exploration = sha256_digest(b"exploration")
        self.node = sha256_digest(b"node")
        self.started = time.time_ns() // 1_000_000 - 3_600_000
        self.write_json(self.root / "launch.json", {"created_at_unix_ms": self.started,
                                                   "exploration_digest": self.exploration})
        self.write_json(self.root / "status.json", {"status": "running", "usage": {"available": False}})

    def write_json(self, path, value):
        path.write_text(json.dumps(value))

    def record(self, kind, value):
        payload = json.dumps(value, sort_keys=True).encode()
        digest = sha256_digest(payload)
        self.db.execute("INSERT INTO canonical_records VALUES(?,?,?)", (digest, kind, payload))
        return digest

    def result(self):
        packet = {"summary": "A conditional bound.",
                  "progress_claims": [{"statement": "The bound is eleven under hypothesis H."}],
                  "blockers": [{"description": "Remove hypothesis H."}]}
        digest = self.store.put(json.dumps(packet).encode())
        self.record("AdaptiveNodeSpec", {"exploration_digest": self.exploration, "node_digest": self.node,
            "kind": "root", "objective": "Improve the bound", "dependency_node_digests": []})
        self.record("AdaptiveNodeTerminal", {"exploration_digest": self.exploration, "node_digest": self.node,
            "disposition": "progress", "checked_packet_digest": digest,
            "output_digests": [digest], "check_result_digests": [sha256_digest(b"schema check")],
            "actual_wall_time_ms": 100, "actual_tool_calls": 3})
        return digest

    def collector(self, **changes):
        return CheckpointCollector(self.root, limits=replace(self.limits, **changes))

    def snapshot(self, collector, **kwargs):
        directory = collector.capture(**kwargs)
        return directory, json.loads((directory / "manifest.json").read_bytes())

    def test_preserves_exact_result_at_elapsed_checkpoint_without_copying_submitted_bytes(self):
        digest = self.result()
        before = list(self.db.iterdump())
        directory, record = self.snapshot(self.collector(), scheduled_at_unix_ms=self.started + 3_600_000)
        self.assertGreaterEqual(record["elapsed_ms"], 3_600_000)
        self.assertEqual(record["nodes"][0]["packet_digest"], digest)
        self.assertIn("The bound is eleven", (directory / "report.md").read_text())
        self.assertIn("Remove hypothesis H", (directory / "report.md").read_text())
        self.assertFalse(record["mathematical_correctness_certified"])
        self.assertEqual(before, list(self.db.iterdump()))
        self.assertFalse((self.root / "checkpoints" / "blobs").exists())

    def test_hourly_snapshot_keeps_native_response_counts_for_active_failed_work(self):
        directory = self.root / 'accounting'
        directory.mkdir()
        self.write_json(directory / 'native-tokens.json', {
            'profile': 'proofgraph.native-token-accounting/1',
            'updated_utc': dt.datetime.now(dt.timezone.utc).isoformat(),
            'known_subtotal': {'input_tokens': 1234, 'output_tokens': 50},
            'total': None, 'coverage': {'complete': False, 'active_turns': 1,
                'turns_with_unreported_usage': 1, 'gaps': []},
            'collector': {'pending_bytes': 0}})
        self.write_json(directory / 'health.json', {'status': 'captured'})
        output, record = self.snapshot(self.collector())
        self.assertEqual(record['native_usage']['known_subtotal']['input_tokens'], 1234)
        self.assertIsNone(record['native_usage']['total'])
        report = (output / 'report.md').read_text()
        self.assertIn('1234 reported', report)
        self.assertIn('Unreported usage is not zero', report)
        self.assertNotIn('native_usage_stale', record['omissions'])

    def test_stale_or_failed_native_reader_is_visible_without_losing_other_results(self):
        self.result()
        directory = self.root / 'accounting'
        directory.mkdir()
        self.write_json(directory / 'native-tokens.json', {
            'profile': 'proofgraph.native-token-accounting/1',
            'updated_utc': '2020-01-01T00:00:00+00:00', 'known_subtotal': {},
            'total': None, 'coverage': {'complete': False, 'active_turns': 0,
                'turns_with_unreported_usage': 1, 'gaps': []},
            'collector': {'pending_bytes': 0}})
        self.write_json(directory / 'health.json', {'status': 'capture_failed'})
        _, record = self.snapshot(self.collector())
        self.assertIn('native_usage_stale', record['omissions'])
        self.assertIn('native_usage_reader_failed', record['omissions'])
        self.assertEqual(len(record['nodes']), 1)

    def test_old_versions_survive_and_unchanged_files_are_deduplicated(self):
        path = self.workspace / "proof.lean"
        path.write_bytes(b"first proof")
        collector = self.collector()
        first_dir, first = self.snapshot(collector)
        _, second = self.snapshot(collector)
        self.assertEqual(second["collector"]["new_blob_bytes"], 0)
        self.assertEqual(second["collector"]["artifact_bytes_read"], 0)
        self.assertEqual(first["drafts"][0]["digest"], second["drafts"][0]["digest"])
        path.write_bytes(b"repaired proof")
        _, third = self.snapshot(collector)
        self.assertNotEqual(first["drafts"][0]["digest"], third["drafts"][0]["digest"])
        blob = self.root / "checkpoints" / "blobs" / first["drafts"][0]["digest"][7:]
        self.assertEqual(blob.read_bytes(), b"first proof")
        self.assertEqual(json.loads((first_dir / "manifest.json").read_bytes()), first)
        reopened = self.collector()
        _, fourth = self.snapshot(reopened)
        self.assertEqual(fourth["collector"]["new_blob_bytes"], 0)

    def test_records_running_worker_objectives_and_captures_its_saved_draft(self):
        self.record("AdaptiveNodeSpec", {"exploration_digest": self.exploration, "node_digest": self.node,
            "kind": "verify", "objective": "Check the missing premise"})
        self.record("AdaptiveNodeActivation", {"exploration_digest": self.exploration, "node_digest": self.node})
        draft = self.root / "scratch" / "proofgraph-codex-example" / "work" / "notes.md"
        draft.parent.mkdir(parents=True)
        draft.write_text("An unfinished argument")
        _, record = self.snapshot(self.collector())
        self.assertEqual(record["nodes"][0]["status"], "running")
        self.assertEqual(record["nodes"][0]["objective"], "Check the missing premise")
        self.assertEqual(record["drafts"][0]["status"], "unsubmitted_draft")

    def test_shared_team_captures_private_workspaces_with_one_bounded_store(self):
        (self.workspace / 'team.md').write_text('shared result')
        for index in range(8):
            workspace = self.root / 'workers' / f'researcher-{index:02d}' / 'workspace'
            workspace.mkdir(parents=True)
            (workspace / 'progress.md').write_text(f'private result {index}')
            (workspace / 'auth.json').write_text('must not capture')
            (workspace / '.codex').mkdir()
            (workspace / '.codex/auth.json').write_text('must not capture')
        collector = self.collector()
        _, first = self.snapshot(collector)
        paths = {row['path'] for row in first['drafts']}
        self.assertEqual(paths, {'workspace/team.md'} | {
            f'workers/researcher-{index:02d}/workspace/progress.md' for index in range(8)})
        _, second = self.snapshot(collector)
        self.assertEqual(second['collector']['new_blob_bytes'], 0)
        self.assertEqual(second['limits']['max_storage_bytes'], self.limits.max_storage_bytes)

    def test_shared_team_does_not_follow_worker_workspace_symlinks(self):
        outside = self.root / 'private-runtime'
        outside.mkdir()
        (outside / 'secret').write_text('must not capture')
        worker = self.root / 'workers/researcher-00'
        worker.mkdir(parents=True)
        (worker / 'workspace').symlink_to(outside, target_is_directory=True)
        _, record = self.snapshot(self.collector())
        self.assertEqual(record['drafts'], [])

    def test_excludes_builds_credentials_symlinks_special_files_and_logs(self):
        for name in ("build", ".lake", ".codex", "node_modules"):
            directory = self.workspace / name
            directory.mkdir()
            (directory / "ignored").write_bytes(b"do not retain")
        secret = self.root / "operator.token"
        secret.write_bytes(b"private")
        (self.workspace / "link").symlink_to(secret)
        (self.workspace / "directory-link").symlink_to(self.root, target_is_directory=True)
        os.mkfifo(self.workspace / "fifo")
        (self.workspace / "events.jsonl").write_bytes(b"event\n")
        logs = self.root / "logs"
        logs.mkdir()
        (logs / "resources.jsonl").write_bytes(b"resource\n")
        _, record = self.snapshot(self.collector())
        self.assertEqual(record["drafts"][0]["status"], "log_position_only")
        self.assertEqual(record["drafts"][0]["byte_offset"], 6)
        self.assertEqual(record["log_positions"][0]["byte_offset"], 9)
        self.assertFalse((self.root / "checkpoints" / "blobs").exists())

    def test_symlink_in_parent_cannot_escape_capture(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "secret").write_text("private")
        (self.workspace / "swapped").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(OSError):
            _safe_read(self.workspace / "swapped" / "secret", 1024)

    def test_changed_file_is_omitted_without_modifying_it(self):
        path = self.workspace / "proof.txt"
        path.write_text("first")
        original = _safe_read

        def change_before_read(source, maximum, **kwargs):
            if source == path:
                source.write_text("second")
            return original(source, maximum, **kwargs)

        with patch("proofgraph_research.research_checkpoints._safe_read", change_before_read):
            _, record = self.snapshot(self.collector())
        self.assertIn("omitted", record["drafts"][0])
        self.assertEqual(path.read_text(), "second")

    def test_byte_entry_and_file_limits_are_explicit(self):
        (self.workspace / "large").write_bytes(b"x" * 128)
        (self.workspace / "small-a").write_bytes(b"a" * 32)
        (self.workspace / "small-b").write_bytes(b"b" * 32)
        _, record = self.snapshot(self.collector(max_file_bytes=64, max_new_bytes=32))
        self.assertIn("file_size_limit", record["omissions"])
        self.assertIn("new_bytes_limit", record["omissions"])
        self.assertLessEqual(record["collector"]["new_blob_bytes"], 32)
        _, bounded = self.snapshot(self.collector(max_entries=1))
        self.assertIn("scan_entry_limit", bounded["omissions"])

    def test_storage_and_low_disk_limits_leave_research_unchanged(self):
        before = list(self.db.iterdump())
        collector = self.collector(max_storage_bytes=8192)
        collector._storage_bytes = 8192
        with self.assertRaisesRegex(CaptureLimitReached, "storage_limit"):
            collector.capture()
        with patch("proofgraph_research.research_checkpoints.shutil.disk_usage", return_value=SimpleNamespace(free=0)):
            with self.assertRaisesRegex(CaptureLimitReached, "free_space_reserve"):
                self.collector().capture()
        self.assertEqual(list(self.db.iterdump()), before)

    def test_total_retained_storage_never_exceeds_cap_across_restart(self):
        collector = self.collector(max_storage_bytes=32 * 1024)
        for index in range(20):
            (self.workspace / "proof").write_bytes(bytes([index]) * 4096)
            try:
                collector.capture()
            except CaptureLimitReached:
                break
        total = collector._storage_size()
        self.assertLessEqual(total, 32 * 1024)
        reopened = self.collector(max_storage_bytes=32 * 1024)
        self.assertEqual(reopened._storage_bytes, total)

    def test_cpu_and_time_limits_retain_partial_inventory(self):
        self.result()
        collector = self.collector()
        with patch.object(collector, "_drafts", side_effect=CaptureLimitReached("cpu_time_limit")):
            _, record = self.snapshot(collector)
        self.assertFalse(record["complete"])
        self.assertIn("cpu_time_limit", record["omissions"])
        self.assertEqual(record["nodes"][0]["node_digest"], self.node)

    def test_read_limit_is_enforced_and_capture_does_not_repair_or_execute_proofs(self):
        (self.workspace / "proof.py").write_text("raise RuntimeError('must never execute')")
        _, record = self.snapshot(self.collector(max_read_bytes=8))
        self.assertIn("read_bytes_limit", record["omissions"])
        self.assertFalse((self.root / "checkpoints" / "blobs").exists())

    def test_read_only_inventory_does_not_block_writer_and_pins_cutoff(self):
        self.result()
        collector = self.collector()
        collector._started = time.monotonic()
        collector._cpu_started = time.process_time()
        original = collector._check
        appended = []

        def write_during_read():
            original()
            if not appended:
                appended.append(self.record("AdaptiveNodeSpec", {"node_digest": sha256_digest(b"late")}))

        with patch.object(collector, "_check", write_during_read):
            journal = collector._journal()
        self.assertNotIn(appended[0], [row["record_id"] for row in journal["records"]])
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def test_usage_retains_native_counters_and_labels_incomplete_coverage(self):
        telemetry = {"input_tokens": 100, "cached_input_tokens": 20, "output_tokens": 7,
                     "peak_memory_bytes": 1024}
        observation = self.store.put(json.dumps({"telemetry": telemetry, "retained_artifacts": []}).encode())
        self.record("ResearchSubmission", {"outputs": [{"media_type": "application/vnd.proofgraph.codex-run-observation+json",
                                                        "payload_digest": observation}]})
        _, record = self.snapshot(self.collector())
        self.assertEqual(record["usage"]["records"][0]["telemetry"], telemetry)
        self.assertFalse(record["usage"]["complete_per_call_ledger"])

    def test_missing_ledger_and_malformed_status_are_explicit(self):
        self.db.close()
        (self.root / "authority.sqlite3").unlink()
        (self.root / "status.json").write_text("[]")
        _, record = self.snapshot(self.collector())
        self.assertFalse(record["journal"]["available"])
        self.assertIn("status_unavailable", record["omissions"])

    def test_corrupted_packet_is_not_accepted_as_a_result(self):
        digest = self.result()
        path = self.root / "objects" / "v1" / "objects" / "sha256" / digest[7:9] / digest[9:]
        path.write_text("corrupted")
        _, record = self.snapshot(self.collector())
        self.assertIn("packet_unavailable", record["omissions"])
        self.assertNotIn("summary", record["nodes"][0])

    def test_defaults_and_interval_configuration(self):
        args = _parser().parse_args(["--run-root", str(self.root)])
        self.assertEqual(args.checkpoint_interval_seconds, DEFAULT_INTERVAL_SECONDS)
        self.assertEqual(args.checkpoint_max_storage_mib, 64)
        args = _parser().parse_args(["--run-root", str(self.root), "--checkpoint-interval-seconds", "7200"])
        self.assertEqual(args.checkpoint_interval_seconds, 7200)
        from tests.test_research_adaptive_local import AdaptiveLocalLauncherTests
        base = AdaptiveLocalLauncherTests.config(SimpleNamespace(run_root=self.root, problem=self.root / "problem"), resume=False)
        for value in (-1, float("inf"), float("nan"), True):
            with self.assertRaises(AdaptiveLocalLaunchError):
                replace(base, checkpoint_interval_seconds=value)

    def test_failed_start_and_disabled_collection_never_raise_or_spawn(self):
        with patch("proofgraph_research.research_checkpoints.subprocess.Popen", side_effect=OSError("process limit")) as popen:
            disabled = CheckpointProcess(self.root, interval_seconds=0)
            disabled.start()
            popen.assert_not_called()
            failed = CheckpointProcess(self.root)
            failed.start()
            failed.close()

    def test_closing_parent_pipe_returns_without_waiting_for_slow_collector(self):
        process = subprocess.Popen([os.sys.executable, "-c", "import sys,time; sys.stdin.buffer.read(); time.sleep(0.4)"],
                                   stdin=subprocess.PIPE)
        self.addCleanup(lambda: process.wait(timeout=5))
        controller = CheckpointProcess(self.root)
        controller.process = process
        started = time.monotonic()
        controller.close()
        self.assertLess(time.monotonic() - started, 0.2)
        self.assertIsNone(process.poll())

    def test_real_child_final_capture_requires_no_worker_signals(self):
        (self.workspace / "proof.md").write_text("Saved proof draft")
        controller = CheckpointProcess(self.root, interval_seconds=3600)
        controller.start()
        self.assertIsNotNone(controller.process)
        controller.close()
        controller.process.wait(timeout=10)
        self.assertEqual(controller.process.returncode, 0)
        pointer = json.loads((self.root / "checkpoints" / "latest.json").read_bytes())
        self.assertEqual(pointer["reason"], "final")
        record = json.loads((self.root / "checkpoints" / pointer["checkpoint"] / "manifest.json").read_bytes())
        self.assertEqual(record["drafts"][0]["path"], "workspace/proof.md")

    def test_hourly_deadlines_are_anchored_to_original_start_on_resume(self):
        collector = self.collector()
        collector.capture = unittest.mock.Mock()
        # Attaching at 1h+10s waits until 2h, rather than inventing a 1h snapshot.
        start = self.started / 1000
        now = [start + 3610]
        selections = []

        def select_next(*args):
            selections.append(1)
            now[0] = start + 7200
            return ([], [], []) if len(selections) == 1 else ([True], [], [])

        with patch("proofgraph_research.research_checkpoints.time.time", side_effect=lambda: now[0]), \
             patch("proofgraph_research.research_checkpoints.select.select", side_effect=select_next), \
             patch("proofgraph_research.research_checkpoints.os.read", return_value=b""):
            _watch(collector, 3600, parent_stdin=True)
        self.assertEqual(collector.capture.call_args_list[0].kwargs["scheduled_at_unix_ms"], int((start + 7200) * 1000))
        self.assertEqual(collector.capture.call_args_list[1].kwargs["reason"], "final")

    def test_supervised_baseline_keeps_checkpoints_through_transient_interruption(self):
        self.write_json(self.root / 'status.json', {'status': 'interrupted'})
        collector = self.collector()
        collector.capture = unittest.mock.Mock()
        sleeps = []
        with patch('proofgraph_research.research_checkpoints.time.sleep', side_effect=lambda _: sleeps.append(1)), \
             patch('proofgraph_research.research_checkpoints.subprocess.run', side_effect=[
                 SimpleNamespace(stdout='active\n'), SimpleNamespace(stdout='deactivating\n'),
                 SimpleNamespace(stdout='inactive\n')]):
            _watch(collector, 3600, until_unit='fixture.service')
        self.assertEqual(len(sleeps), 3)
        collector.capture.assert_called_once()
        self.assertEqual(collector.capture.call_args.kwargs['reason'], 'final')

    def test_collectors_do_not_wait_for_each_other(self):
        collector = self.collector()
        lock = os.open(collector.directory / "collector.lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            started = time.monotonic()
            with self.assertRaisesRegex(CaptureLimitReached, "collector_busy"):
                collector.capture()
            self.assertLess(time.monotonic() - started, 0.2)
        finally:
            os.close(lock)

    def test_real_runner_finishes_and_final_snapshot_reads_its_actual_packets(self):
        from tests.test_research_adaptive_local import AdaptiveLocalLauncherTests, _FakeComponentBuilder
        from proofgraph_research.adaptive_local import open_adaptive_local_runtime

        fixture = AdaptiveLocalLauncherTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        config = replace(fixture.config(resume=False), checkpoint_interval_seconds=3600)
        builder = _FakeComponentBuilder(fixture.toolchain)
        runtime = open_adaptive_local_runtime(config, builder)
        result = runtime.run(install_signal_handlers=False)
        self.assertEqual(result.status, "settled")
        process = runtime._checkpoint_process.process
        self.assertIsNotNone(process)
        process.wait(timeout=10)
        self.assertEqual(process.returncode, 0)
        pointer = json.loads((config.run_root / "checkpoints" / "latest.json").read_bytes())
        directory = config.run_root / "checkpoints" / pointer["checkpoint"]
        manifest = json.loads((directory / "manifest.json").read_bytes())
        self.assertEqual(pointer["reason"], "final")
        self.assertEqual(len(manifest["nodes"]), result.materialized_nodes)
        self.assertTrue(all(row.get("summary") for row in manifest["nodes"]))
        self.assertEqual(len(builder.boundaries[-1].executed), result.terminal_nodes)

    def test_collector_launch_failure_cannot_fail_the_actual_runner(self):
        from tests.test_research_adaptive_local import AdaptiveLocalLauncherTests, _FakeComponentBuilder
        from proofgraph_research.adaptive_local import open_adaptive_local_runtime

        fixture = AdaptiveLocalLauncherTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        config = replace(fixture.config(resume=False), checkpoint_interval_seconds=3600)
        builder = _FakeComponentBuilder(fixture.toolchain)
        runtime = open_adaptive_local_runtime(config, builder)
        with patch("proofgraph_research.research_checkpoints.subprocess.Popen", side_effect=OSError("process limit")):
            result = runtime.run(install_signal_handlers=False)
        self.assertEqual(result.status, "settled")
        status = json.loads((config.run_root / "status.json").read_bytes())
        self.assertEqual(status["checkpoints"]["start_error"], "OSError")

    def test_capture_paces_reading_without_busy_waiting(self):
        collector = self.collector(read_bytes_per_second=1024)
        collector._started = 1
        collector._cpu_started = time.process_time()
        now = [1.0]
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        with patch("proofgraph_research.research_checkpoints.time.monotonic", side_effect=lambda: now[0]), \
             patch("proofgraph_research.research_checkpoints.time.sleep", side_effect=sleep):
            collector._pace(1024)
        self.assertEqual(sum(sleeps), 1)
        self.assertTrue(all(value <= 0.25 for value in sleeps))

    def test_unchanged_submitted_packets_are_not_reread(self):
        self.result()
        collector = self.collector()
        _, first = self.snapshot(collector)
        self.assertGreater(first["collector"]["artifact_bytes_read"], 0)
        _, second = self.snapshot(collector)
        self.assertEqual(second["collector"]["artifact_bytes_read"], 0)
        self.assertEqual(first["nodes"], second["nodes"])

    def test_draft_budget_leaves_room_for_later_metadata_snapshots(self):
        collector = self.collector(max_storage_bytes=128 * 1024)
        records = []
        for index in range(3):
            (self.workspace / "proof").write_bytes(bytes([index]) * (32 * 1024))
            _, record = self.snapshot(collector)
            records.append(record)
        self.assertLessEqual(collector._blob_bytes, 64 * 1024)
        self.assertIn("draft_storage_limit", records[-1]["omissions"])
        self.assertEqual(len(list(collector.directory.glob("*/manifest.json"))), 3)

    def test_low_disk_can_still_record_a_small_skip_receipt(self):
        collector = self.collector(free_space_reserve_bytes=1024 * 1024)
        with patch("proofgraph_research.research_checkpoints.shutil.disk_usage", return_value=SimpleNamespace(free=4096)):
            with self.assertRaisesRegex(CaptureLimitReached, "free_space_reserve"):
                collector.capture()
            collector.write_health("capture_skipped", reason="free_space_reserve")
        health = json.loads((collector.directory / "health.json").read_bytes())
        self.assertEqual(health["reason"], "free_space_reserve")


if __name__ == "__main__":
    unittest.main()
