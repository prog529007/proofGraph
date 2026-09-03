from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.verification_native_darwin_deployment_v2 import (
    NativeDarwinDeploymentV2Error,
    read_native_darwin_executor_deployment_configuration_v2,
    write_native_darwin_executor_deployment_configuration_v2,
)
from tests import test_verification_native_darwin_deployment_v2 as fixtures
from tools import build_generated_gf2_native_darwin_configuration_v2 as authoring


class NativeDarwinExecutorConfigurationPublicationV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fixtures.NativeDarwinDeploymentV2Tests.setUpClass()
        cls.configuration = fixtures.NativeDarwinDeploymentV2Tests.configuration

    def test_configuration_publication_is_exclusive_mode_gated_and_reopenable(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-config-v2-") as raw:
            parent = Path(raw).resolve(strict=True)
            parent.chmod(0o700)
            target = parent / "deployment-configuration.json"

            published = write_native_darwin_executor_deployment_configuration_v2(
                target,
                self.configuration,
            )

            self.assertEqual(published, target)
            self.assertEqual(
                stat.S_IMODE(target.stat(follow_symlinks=False).st_mode),
                0o400,
            )
            self.assertEqual(
                read_native_darwin_executor_deployment_configuration_v2(target),
                self.configuration,
            )
            with self.assertRaisesRegex(
                NativeDarwinDeploymentV2Error,
                "target already exists",
            ):
                write_native_darwin_executor_deployment_configuration_v2(
                    target,
                    self.configuration,
                )

    def test_configuration_reader_rejects_uncommitted_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-config-v2-") as raw:
            parent = Path(raw).resolve(strict=True)
            parent.chmod(0o700)
            target = parent / "deployment-configuration.json"
            target.write_bytes(b"{}")
            os.chmod(target, 0o600)

            with self.assertRaisesRegex(
                NativeDarwinDeploymentV2Error,
                "mode-0400",
            ):
                read_native_darwin_executor_deployment_configuration_v2(target)


class GeneratedGF2NativeDarwinConfigurationAuthoringV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fixtures.NativeDarwinDeploymentV2Tests.setUpClass()
        cls.configuration = fixtures.NativeDarwinDeploymentV2Tests.configuration

    def test_declared_coordinator_runtime_is_explicit_sorted_and_role_bound(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-author-v2-") as raw:
            root = Path(raw).resolve(strict=True)
            python = root / "python"
            first = root / "a-runtime"
            second = root / "z-runtime"
            for path in (python, first, second):
                path.write_bytes(path.name.encode("ascii"))
            first.chmod(0o444)
            second.chmod(0o444)

            observed = authoring._declared_coordinator_runtime_files(
                python_executable=python,
                runtime_files=(second, first),
            )

            self.assertEqual(
                observed,
                (
                    ("coordinator.runner-executable", python),
                    ("coordinator.runtime.0001", first),
                    ("coordinator.runtime.0002", second),
                ),
            )
            with self.assertRaisesRegex(
                authoring.GeneratedGF2NativeDarwinConfigurationV2Error,
                "omit the separately bound",
            ):
                authoring._declared_coordinator_runtime_files(
                    python_executable=python,
                    runtime_files=(python,),
                )
            first.chmod(0o644)
            with self.assertRaisesRegex(
                authoring.GeneratedGF2NativeDarwinConfigurationV2Error,
                "must not be writable",
            ):
                authoring._declared_coordinator_runtime_files(
                    python_executable=python,
                    runtime_files=(first,),
                )

    def test_prepare_binds_exact_installed_paths_and_captures_toolchain(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-author-v2-") as raw:
            root = Path(raw).resolve(strict=True)
            python = root / "python3.14"
            runner = root / "gf2-runner"
            launcher_python = root / "launcher-python"
            python_runtime = root / "python-runtime"
            launcher_runtime = root / "launcher-runtime"
            coordinator_runtime = root / "coordinator-runtime"
            execution_root = root / "execution"
            for directory in (python_runtime, launcher_runtime, execution_root):
                directory.mkdir()
            python.write_bytes(b"exact-python")
            runner.write_bytes(b"exact-runner")
            launcher_python.write_bytes(b"exact-launcher-python")
            coordinator_runtime.write_bytes(b"exact-coordinator-runtime")
            coordinator_runtime.chmod(0o444)
            fake_executor = SimpleNamespace(
                configuration_digest=self.configuration.executor_configuration_digest
            )
            fake_reconstructed = SimpleNamespace(
                configuration_digest=self.configuration.executor_configuration_digest
            )
            fake_environment = SimpleNamespace(
                environment_manifest_digest=sha256_digest(b"environment"),
                toolchain_manifest_digest=sha256_digest(b"toolchain"),
            )
            with (
                mock.patch.object(authoring.sys, "executable", python.as_posix()),
                mock.patch.object(
                    authoring,
                    "generated_gf2_reproduction_v3_launcher_bytes",
                    return_value=b"exact-runner",
                ),
                mock.patch.object(
                    authoring,
                    "NativeDarwinExecutorV2Arm64",
                    return_value=fake_executor,
                ) as constructor,
                mock.patch.object(
                    authoring,
                    "native_darwin_executor_deployment_configuration_v2",
                    return_value=self.configuration,
                ),
                mock.patch.object(
                    authoring,
                    "reconstruct_native_darwin_executor_v2",
                    return_value=fake_reconstructed,
                ),
                mock.patch.object(
                    authoring,
                    "_prospective_environment",
                    return_value=fake_environment,
                ) as capture,
            ):
                prepared = (
                    authoring.prepare_generated_gf2_native_darwin_configuration_v2(
                        python_executable=python,
                        reproduction_launcher=runner,
                        launcher_python=launcher_python,
                        execution_roots=(execution_root,),
                        python_runtime_read_paths=(python_runtime,),
                        launcher_runtime_read_paths=(launcher_runtime,),
                        coordinator_runtime_files=(coordinator_runtime,),
                    )
                )

            self.assertEqual(prepared.configuration, self.configuration)
            self.assertIs(prepared.prospective_environment, fake_environment)
            self.assertFalse(prepared.closure_completeness_asserted)
            self.assertEqual(
                prepared.coordinator_runtime_files,
                (
                    ("coordinator.runner-executable", python),
                    ("coordinator.runtime.0001", coordinator_runtime),
                ),
            )
            call = constructor.call_args.kwargs
            self.assertEqual(call["execution_roots"], (execution_root,))
            self.assertEqual(call["launcher_python"], launcher_python)
            self.assertEqual(
                call["executable_bindings"]["python3"].digest,
                sha256_digest(b"exact-python"),
            )
            self.assertEqual(
                call["executable_bindings"][
                    authoring.RUNNER_EXECUTABLE_ALIAS
                ].runtime_execute_paths,
                (python,),
            )
            capture.assert_called_once_with(
                executor=fake_reconstructed,
                coordinator_runtime_files=prepared.coordinator_runtime_files,
            )

    def test_prepare_rejects_a_substituted_installed_launcher(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-author-v2-") as raw:
            root = Path(raw).resolve(strict=True)
            python = root / "python3.14"
            runner = root / "gf2-runner"
            launcher_python = root / "launcher-python"
            runtime = root / "runtime"
            coordinator_runtime = root / "coordinator-runtime"
            execution_root = root / "execution"
            runtime.mkdir()
            execution_root.mkdir()
            python.write_bytes(b"exact-python")
            runner.write_bytes(b"substituted-runner")
            launcher_python.write_bytes(b"exact-launcher-python")
            coordinator_runtime.write_bytes(b"exact-coordinator-runtime")
            coordinator_runtime.chmod(0o444)

            with (
                mock.patch.object(authoring.sys, "executable", python.as_posix()),
                mock.patch.object(
                    authoring,
                    "generated_gf2_reproduction_v3_launcher_bytes",
                    return_value=b"expected-runner",
                ),
                self.assertRaisesRegex(
                    authoring.GeneratedGF2NativeDarwinConfigurationV2Error,
                    "differs from the exact current source",
                ),
            ):
                authoring.prepare_generated_gf2_native_darwin_configuration_v2(
                    python_executable=python,
                    reproduction_launcher=runner,
                    launcher_python=launcher_python,
                    execution_roots=(execution_root,),
                    python_runtime_read_paths=(runtime,),
                    launcher_runtime_read_paths=(runtime,),
                    coordinator_runtime_files=(coordinator_runtime,),
                )

    def test_publication_reopens_configuration_and_recaptures_environment(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-author-v2-") as raw:
            root = Path(raw).resolve(strict=True)
            root.chmod(0o700)
            output = root / "deployment-configuration.json"
            environment = SimpleNamespace(
                environment_manifest_digest=sha256_digest(b"environment"),
                toolchain_manifest_digest=sha256_digest(b"toolchain"),
            )
            coordinator = (
                ("coordinator.runner-executable", root / "python"),
                ("coordinator.runtime.0001", root / "runtime"),
            )
            prepared = authoring.PreparedGeneratedGF2NativeDarwinConfigurationV2(
                configuration=self.configuration,
                prospective_environment=environment,
                coordinator_runtime_files=coordinator,
            )
            reconstructed = mock.sentinel.reconstructed_executor
            with (
                mock.patch.object(
                    authoring,
                    "prepare_generated_gf2_native_darwin_configuration_v2",
                    return_value=prepared,
                ),
                mock.patch.object(
                    authoring,
                    "reconstruct_native_darwin_executor_v2",
                    return_value=reconstructed,
                ),
                mock.patch.object(
                    authoring,
                    "_prospective_environment",
                    return_value=environment,
                ) as recapture,
            ):
                published = (
                    authoring.build_and_publish_generated_gf2_native_darwin_configuration_v2(
                        output_path=output,
                        python_executable=root / "unused-python",
                        reproduction_launcher=root / "unused-runner",
                        launcher_python=root / "unused-launcher",
                        execution_roots=(root,),
                        python_runtime_read_paths=(root / "unused-runtime",),
                        launcher_runtime_read_paths=(root / "unused-runtime",),
                        coordinator_runtime_files=(root / "unused-runtime",),
                    )
                )

            self.assertEqual(published.published_path, output)
            self.assertEqual(published.prepared, prepared)
            self.assertEqual(
                read_native_darwin_executor_deployment_configuration_v2(output),
                self.configuration,
            )
            recapture.assert_called_once_with(
                executor=reconstructed,
                coordinator_runtime_files=coordinator,
            )

    def test_postpublication_environment_drift_fails_closed_and_preserves_record(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-author-v2-") as raw:
            root = Path(raw).resolve(strict=True)
            root.chmod(0o700)
            output = root / "deployment-configuration.json"
            expected_environment = SimpleNamespace(
                environment_manifest_digest=sha256_digest(b"environment"),
                toolchain_manifest_digest=sha256_digest(b"toolchain"),
            )
            drifted_environment = SimpleNamespace(
                environment_manifest_digest=sha256_digest(b"drifted-environment"),
                toolchain_manifest_digest=sha256_digest(b"drifted-toolchain"),
            )
            prepared = authoring.PreparedGeneratedGF2NativeDarwinConfigurationV2(
                configuration=self.configuration,
                prospective_environment=expected_environment,
                coordinator_runtime_files=(
                    ("coordinator.runner-executable", root / "python"),
                    ("coordinator.runtime.0001", root / "runtime"),
                ),
            )
            with (
                mock.patch.object(
                    authoring,
                    "prepare_generated_gf2_native_darwin_configuration_v2",
                    return_value=prepared,
                ),
                mock.patch.object(
                    authoring,
                    "reconstruct_native_darwin_executor_v2",
                    return_value=mock.sentinel.reconstructed_executor,
                ),
                mock.patch.object(
                    authoring,
                    "_prospective_environment",
                    return_value=drifted_environment,
                ),
                self.assertRaisesRegex(
                    authoring.GeneratedGF2NativeDarwinConfigurationV2Error,
                    "runtime drifted after configuration publication",
                ),
            ):
                authoring.build_and_publish_generated_gf2_native_darwin_configuration_v2(
                    output_path=output,
                    python_executable=root / "unused-python",
                    reproduction_launcher=root / "unused-runner",
                    launcher_python=root / "unused-launcher",
                    execution_roots=(root,),
                    python_runtime_read_paths=(root / "unused-runtime",),
                    launcher_runtime_read_paths=(root / "unused-runtime",),
                    coordinator_runtime_files=(root / "unused-runtime",),
                )

            self.assertTrue(output.is_file())
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o400)
            self.assertEqual(
                read_native_darwin_executor_deployment_configuration_v2(output),
                self.configuration,
            )


if __name__ == "__main__":
    unittest.main()
