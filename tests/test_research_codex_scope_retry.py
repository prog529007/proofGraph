from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

from tests import test_research_adaptive_codex_worker as adaptive_fixtures
from tests import test_research_codex_worker as worker_fixtures
from proofgraph_research.codex_worker import (
    CodexCliResearchWorker,
    CodexSystemdScopeConfig,
    CodexWorkerConfigurationError,
)


class CodexScopeRetryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = worker_fixtures.CodexWorkerTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)

    def fake_scope(self):
        return CodexSystemdScopeConfig(
            systemd_run_executable=self.fixture.fake_codex,
            systemctl_executable=self.fixture.fake_codex,
            memory_high_bytes=128 * 1024**2,
            memory_max_bytes=192 * 1024**2,
            memory_swap_max_bytes=0,
            tasks_max=64,
        )

    def test_each_invocation_uses_a_fresh_owned_scope_in_the_same_workspace(self):
        scope = self.fake_scope()
        worker = CodexCliResearchWorker(self.fixture.config(process_scope=scope), environment={})
        scratch = self.fixture.scratch_root / "same-workspace"
        scratch.mkdir()
        invocations = [worker.build_argv(scratch, max_runtime_ms=1000) for _ in range(4)]
        units = [scope.invocation_unit(argv) for argv in invocations]
        self.assertEqual(len(set(units)), 4)
        for unit, argv in zip(units, invocations):
            self.assertRegex(unit, rf"^proofgraph-codex-{os.getpid()}-[0-9a-f]{{24}}\.scope$")
            self.assertIn(f"--unit={unit}", argv)
            self.assertIn("--property=RuntimeMaxSec=1000ms", argv)
        self.assertEqual(len({tuple(x for x in argv if not x.startswith("--unit="))
                              for argv in invocations}), 1)

    def test_cleanup_unit_comes_only_from_owned_outer_scope_options(self):
        scope = self.fake_scope()
        argv = scope.wrap_argv((str(self.fixture.fake_codex), "--unit=child-option"),
                               self.fixture.scratch_root, invocation_id="1" * 24)
        expected = scope.unit_name(self.fixture.scratch_root, invocation_id="1" * 24)
        self.assertEqual(scope.invocation_unit(argv), expected)
        unit_arg = f"--unit={expected}"
        invalid = (
            tuple(x for x in argv if x != unit_arg),
            tuple("--unit=unrelated.service" if x == unit_arg else x for x in argv),
            tuple("--unit=proofgraph-codex-0-" + "0" * 24 + ".scope" if x == unit_arg else x for x in argv),
            (argv[0], unit_arg, *argv[1:]),
        )
        for changed in invalid:
            with self.subTest(argv=changed), self.assertRaises(CodexWorkerConfigurationError):
                scope.invocation_unit(changed)

    def test_soft_timeout_finalizer_changes_scope_without_changing_budget_or_workspace(self):
        fixture = adaptive_fixtures.AdaptiveCodexWorkerBoundaryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        boundary, envelope = fixture.finalization_fixture()
        scope = self.fake_scope()
        boundary.config = replace(boundary.config, process_scope=scope)
        result = boundary.run(envelope, fixture.inputs)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(len(boundary.observed_argv), 2)
        units = [scope.invocation_unit(argv) for argv in boundary.observed_argv]
        self.assertNotEqual(units[0], units[1])
        self.assertEqual(len(set(boundary.observed_scratch)), 1)
        self.assertLessEqual(sum(boundary.observed_timeouts), 120_000)
        self.assertEqual(result.invocation_argv, boundary.observed_argv[-1])

    def test_live_final_invocation_survives_retained_failed_research_scope(self):
        scope = self.fixture.live_scope()
        worker = CodexCliResearchWorker(self.fixture.config(process_scope=scope), environment={})
        scratch = self.fixture.scratch_root / "retained-scope"
        scratch.mkdir()
        progress = SimpleNamespace(enabled=False, emit=lambda *args, **kwargs: None)
        research = worker._scope_argv(
            (str(Path(sys.executable).resolve()), "-c", "import time; time.sleep(10)"),
            scratch, max_runtime_ms=100,
        )
        research_unit = scope.invocation_unit(research)
        self.addCleanup(worker._reset_scope, research_unit)
        # Retain exactly the systemd failure state that raced the old finalizer.
        with mock.patch.object(worker, "_reset_scope"):
            first = worker._execute_process(research, scratch=scratch, prompt=b"", timeout_ms=2000,
                                            progress=progress)
        self.assertTrue(first.timed_out)
        state = subprocess.run((str(scope.systemctl_executable), "show", "--property=LoadState",
                                "--value", research_unit), capture_output=True, text=True, check=True)
        self.assertEqual(state.stdout.strip(), "loaded")
        final = worker._scope_argv(
            (str(Path(sys.executable).resolve()), "-c", "print('handoff written')"),
            scratch, max_runtime_ms=2000,
        )
        final_unit = scope.invocation_unit(final)
        self.addCleanup(worker._reset_scope, final_unit)
        with mock.patch.object(worker, "_reset_scope", wraps=worker._reset_scope) as reset:
            second = worker._execute_process(final, scratch=scratch, prompt=b"", timeout_ms=2000,
                                             progress=progress)
        self.assertNotEqual(research_unit, final_unit)
        self.assertEqual(second.exit_code, 0, second.stderr)
        self.assertEqual(second.stdout.strip(), b"handoff written")
        reset.assert_called_once_with(final_unit)


if __name__ == "__main__":
    unittest.main()
