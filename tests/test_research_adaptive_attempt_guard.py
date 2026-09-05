from __future__ import annotations

from dataclasses import replace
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
from proofgraph_research.adaptive_linux_platform import (
    AdaptiveLinuxPlatformError,
    AdaptiveLinuxPlatformProfile,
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
        native_host = mock.patch.object(
            AdaptiveLinuxPlatformProfile,
            "require_current_host",
        )
        native_executable = mock.patch.object(
            AdaptiveLinuxPlatformProfile,
            "require_executable",
        )
        native_host.start()
        native_executable.start()
        self.addCleanup(native_executable.stop)
        self.addCleanup(native_host.stop)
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

    def test_native_profile_is_rechecked_after_attempt_before_return(self) -> None:
        events: list[str] = []
        executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
            delegate=_RecordingAttemptExecutor(events),
            runtime=self.runtime,
            linux_profile="linux-x86_64",
        )
        with (
            mock.patch.object(compiler_runtime, "_capture", return_value=(self.runtime.model_read_only_roots, self.runtime.identity_digest)),
            mock.patch.object(AdaptiveLinuxPlatformProfile, "require_current_host", side_effect=(None, AdaptiveLinuxPlatformError("native profile drift"))) as native,
        ):
            with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "native profile drift"):
                executor.execute(object(), {})
        self.assertEqual(native.call_count, 2)
        self.assertEqual(events, ["delegate"])

    def test_cross_architecture_profile_is_rejected_before_delegate(self) -> None:
        events: list[str] = []
        with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "architectures differ"):
            AdaptiveCompilerRuntimeGuardedAttemptExecutor(
                delegate=_RecordingAttemptExecutor(events),
                runtime=self.runtime,
                linux_profile="linux-arm64",
            )
        self.assertEqual(events, [])

    def test_unprofiled_arm_runtime_is_rejected_as_cross_architecture(self) -> None:
        events: list[str] = []
        arm_runtime = replace(self.runtime, architecture="aarch64")
        with self.assertRaisesRegex(
            AdaptiveLinuxPlatformError,
            "compiler and worker architectures differ",
        ):
            AdaptiveCompilerRuntimeGuardedAttemptExecutor(
                delegate=_RecordingAttemptExecutor(events),
                runtime=arm_runtime,
            )
        self.assertEqual(events, [])

    def test_arm_profile_rechecks_every_native_executable_around_attempt(self) -> None:
        events: list[str] = []
        arm_runtime = replace(self.runtime, architecture="aarch64")
        native_executables = (arm_runtime.c_compiler, arm_runtime.cxx_compiler)
        executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
            delegate=_RecordingAttemptExecutor(events),
            runtime=arm_runtime,
            linux_profile="linux-arm64",
            native_executables=native_executables,
        )
        with (
            mock.patch.object(compiler_runtime, "_capture", return_value=(arm_runtime.model_read_only_roots, arm_runtime.identity_digest)),
            mock.patch.object(AdaptiveLinuxPlatformProfile, "require_current_host") as host,
            mock.patch.object(AdaptiveLinuxPlatformProfile, "require_executable") as native,
        ):
            executor.execute(object(), {})
        self.assertEqual(events, ["delegate"])
        self.assertEqual(host.call_count, 2)
        self.assertEqual(
            [item.args[0] for item in native.call_args_list],
            [*native_executables, *native_executables],
        )

    def test_native_architecture_rejection_precedes_runtime_and_delegate(self) -> None:
        events: list[str] = []
        arm_runtime = replace(self.runtime, architecture="aarch64")
        executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
            delegate=_RecordingAttemptExecutor(events),
            runtime=arm_runtime,
            linux_profile="linux-arm64",
            native_executables=(arm_runtime.c_compiler,),
        )
        with (
            mock.patch.object(AdaptiveLinuxPlatformProfile, "require_current_host"),
            mock.patch.object(
                AdaptiveLinuxPlatformProfile,
                "require_executable",
                side_effect=AdaptiveLinuxPlatformError("foreign executable"),
            ),
            mock.patch.object(compiler_runtime, "_capture") as capture,
        ):
            with self.assertRaisesRegex(
                AdaptiveLinuxPlatformError,
                "foreign executable",
            ):
                executor.execute(object(), {})
        capture.assert_not_called()
        self.assertEqual(events, [])

    def test_unprofiled_guard_rejects_an_arm_host_before_delegate(self) -> None:
        events: list[str] = []
        executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
            delegate=_RecordingAttemptExecutor(events),
            runtime=self.runtime,
        )
        with (
            mock.patch.object(
                AdaptiveLinuxPlatformProfile,
                "require_current_host",
                side_effect=AdaptiveLinuxPlatformError(
                    "Linux kernel architecture differs from the x86 profile"
                ),
            ),
            mock.patch.object(compiler_runtime, "_capture") as capture,
        ):
            with self.assertRaisesRegex(
                AdaptiveLinuxPlatformError,
                "kernel architecture differs",
            ):
                executor.execute(object(), {})
        capture.assert_not_called()
        self.assertEqual(events, [])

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

    def test_worker_helper_shadow_created_during_node_is_rejected(self) -> None:
        events: list[str] = []
        runtime_bin = self.runtime.c_compiler.parent
        shadow_bin = runtime_bin / "shadow-bin"
        shadow_bin.mkdir()
        captured_assembler = runtime_bin / "as"
        captured_assembler.write_bytes(b"captured-assembler")
        captured_assembler.chmod(0o755)

        class _ShadowingAttemptExecutor:
            def execute(inner_self, action, resolved_inputs):  # type: ignore[no-untyped-def]
                del inner_self, action, resolved_inputs
                events.append("delegate")
                shadow = shadow_bin / "as"
                shadow.write_bytes(b"shadow-assembler")
                shadow.chmod(0o755)
                return object()

        reports = {
            "-print-prog-name=as": ("as", captured_assembler),
            "-print-prog-name=cc1": ("/gcc/cc1", Path("/gcc/cc1")),
            "-print-prog-name=cc1plus": (
                "/gcc/cc1plus",
                Path("/gcc/cc1plus"),
            ),
            "-print-prog-name=ld": ("/usr/bin/ld", Path("/usr/bin/ld")),
        }

        with (
            mock.patch.object(
                compiler_runtime,
                "_capture",
                return_value=(
                    self.runtime.model_read_only_roots,
                    self.runtime.identity_digest,
                ),
            ),
            mock.patch.object(
                compiler_runtime,
                "_reported_path",
                side_effect=lambda _compiler, option, **_kwargs: reports[option],
            ),
        ):
            executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
                delegate=_ShadowingAttemptExecutor(),
                runtime=self.runtime,
                command_search_paths=(shadow_bin, runtime_bin),
            )
            with self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                "shadows bound GCC program 'as'",
            ):
                executor.execute(object(), {})  # type: ignore[arg-type]

        self.assertEqual(events, ["delegate"])


if __name__ == "__main__":
    unittest.main()
