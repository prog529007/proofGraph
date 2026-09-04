from __future__ import annotations

from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph_research import adaptive_compiler_runtime as compiler_runtime
from proofgraph_research.adaptive_attempt_guard import (
    ADAPTIVE_COMPILER_RUNTIME_ATTEMPT_GUARD_PROFILE,
    AdaptiveCompilerRuntimeGuardedAttemptExecutor,
)
from proofgraph_research.adaptive_compiler_runtime import (
    AdaptiveCompilerRuntimeError,
    AdaptiveStandardCCxxRuntime,
)


class _RecordingAttemptExecutor:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del action, resolved_inputs
        self.events.append("delegate")
        return object()


class AdaptiveCompilerRuntimeAttemptGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-adaptive-runtime-guard-"
        )
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        c_compiler = root / "gcc"
        cxx_compiler = root / "g++"
        for compiler in (c_compiler, cxx_compiler):
            compiler.write_bytes(b"synthetic-compiler")
            compiler.chmod(compiler.stat().st_mode | stat.S_IXUSR)
        self.runtime = AdaptiveStandardCCxxRuntime(
            c_compiler=c_compiler,
            cxx_compiler=cxx_compiler,
            model_read_only_roots=(root,),
            identity_digest=sha256_digest(b"captured-runtime"),
        )

    def test_exact_runtime_recheck_precedes_delegate(self) -> None:
        events: list[str] = []
        delegate = _RecordingAttemptExecutor(events)
        executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
            delegate=delegate,
            runtime=self.runtime,
        )

        def capture(_c_compiler: Path, _cxx_compiler: Path):
            events.append("identity")
            return (
                self.runtime.model_read_only_roots,
                self.runtime.identity_digest,
            )

        with mock.patch.object(compiler_runtime, "_capture", new=capture):
            result = executor.execute(object(), {})  # type: ignore[arg-type]

        self.assertIs(type(result), object)
        self.assertEqual(events, ["identity", "delegate", "identity"])
        self.assertEqual(
            executor.interface_version,
            ADAPTIVE_COMPILER_RUNTIME_ATTEMPT_GUARD_PROFILE,
        )

    def test_runtime_drift_propagates_without_invoking_delegate(self) -> None:
        events: list[str] = []
        executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
            delegate=_RecordingAttemptExecutor(events),
            runtime=self.runtime,
        )
        changed = sha256_digest(b"changed-runtime")

        with mock.patch.object(
            compiler_runtime,
            "_capture",
            return_value=(self.runtime.model_read_only_roots, changed),
        ):
            with self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                "changed after discovery",
            ):
                executor.execute(object(), {})  # type: ignore[arg-type]

        self.assertEqual(events, [])

    def test_runtime_drift_during_node_rejects_attempt_before_return(self) -> None:
        events: list[str] = []
        executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
            delegate=_RecordingAttemptExecutor(events),
            runtime=self.runtime,
        )
        captures = iter(
            (
                (
                    self.runtime.model_read_only_roots,
                    self.runtime.identity_digest,
                ),
                (
                    self.runtime.model_read_only_roots,
                    sha256_digest(b"runtime-changed-during-node"),
                ),
            )
        )

        with mock.patch.object(
            compiler_runtime,
            "_capture",
            side_effect=lambda *_arguments: next(captures),
        ):
            with self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                "changed after discovery",
            ):
                executor.execute(object(), {})  # type: ignore[arg-type]

        self.assertEqual(events, ["delegate"])


if __name__ == "__main__":
    unittest.main()
