from __future__ import annotations

import ast
from dataclasses import replace
import os
from pathlib import Path
import shutil
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import proofgraph.verification_runtime_v2 as verification_runtime_v2
from proofgraph.canonical import sha256_digest
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Arm64CapabilityReport,
    LocalExecutorV2CapabilityReport,
    LocalExecutorV2Policy,
)
from proofgraph.executor_darwin_v2 import (
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2Policy,
)
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.verification_authority import (
    ActiveVerifierV2,
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierAuthorityError,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
    VerifierProfileV2,
    require_resolver_issued_active_verifier,
)
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
)
from proofgraph.verification_environment_v2 import (
    VerificationEnvironmentManifestV2,
    capture_verification_environment_v2,
)
from proofgraph.verification_execution_v2 import (
    verification_execution_v2_implementation_digest,
)
from proofgraph.verification_native_darwin_qualification_v2 import (
    native_darwin_qualification_source_closure_v2,
)
from proofgraph.verification_runtime_v2 import (
    ExecutorCapabilitySnapshotV2,
    NativeDarwinExecutorCapabilitySnapshotV2,
    ProductionVerifierRuntimeV2,
    RawVerifierExecutionV2,
    VerifierRunConfigurationV2,
    VerifierRuntimeV2Error,
    local_executor_v2_capability_report_digest,
    local_executor_v2_interface_digest,
    local_linux_v2_isolation_policy_digest,
    local_linux_v2_network_policy_digest,
    local_linux_v2_required_profile_component_digests,
    local_linux_v2_resource_policy_digest,
    require_runtime_issued_raw_execution,
    verification_runtime_v2_implementation_digest,
)
from tests.verification_deployment_review_v2_fixtures import (
    compose_review_candidate_for_native_deployment_v2,
    fixture_operational_contract_v2,
    make_reviewed_native_deployment_v2,
    seal_native_test_executor_configuration_v2,
)
from tests.verification_authority_state_v2_fixtures import (
    ExternalAuthorityStateWriterV3,
)


def digest(label: str | bytes) -> str:
    payload = label.encode("utf-8") if isinstance(label, str) else label
    return sha256_digest(payload)


def capability_report(
    executor_type: type[LocalExecutorV2] = LocalExecutorV2,
) -> LocalExecutorV2CapabilityReport | LocalExecutorV2Arm64CapabilityReport:
    report_type = executor_type.capability_report_type
    return report_type(
        machine=executor_type.native_machine,
        kernel_release="6.8.0-qualified",
        landlock_abi=6,
        libseccomp_argument_filtering=True,
        seccomp_filter_probe_passed=True,
        descriptor_execve=True,
        known_qemu_user_indicators_absent=True,
        stable_unprivileged_identity=True,
        capability_sets_empty=True,
    )


class VerificationRuntimeV2ImplementationIdentityTests(unittest.TestCase):
    def test_native_darwin_authority_root_rejects_unprovable_acl_custody(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-runtime-darwin-acl-") as raw:
            root = Path(raw).resolve(strict=True)
            os.chmod(root, 0o700)
            with (
                patch.object(
                    verification_runtime_v2,
                    "require_no_extended_darwin_acl_v2",
                    side_effect=OSError("unsafe ACL"),
                ),
                self.assertRaisesRegex(
                    VerifierRuntimeV2Error,
                    "extended-ACL custody",
                ),
            ):
                verification_runtime_v2._native_darwin_acl_free_directory_identity(
                    root,
                    label="native Darwin production authority root",
                )

    def test_digest_changes_for_every_declared_source(self) -> None:
        expected = {
            "verification_runtime_v2.py",
            "_verification_filesystem_safety_v2.py",
            "verification_environment_v2.py",
            "verification_native_darwin_environment_v2.py",
            "verification_native_darwin_deployment_v2.py",
            "executor_v2.py",
            "_executor_v2_worker.py",
            "executor_darwin_v2.py",
            "_executor_darwin_v2_worker.py",
            "verification_authority.py",
            "verification_authority_state_v2.py",
            "verification_deployment_review_v2.py",
            "canonical.py",
            "errors.py",
            "interfaces.py",
            "models.py",
        }
        expected.update(native_darwin_qualification_source_closure_v2())
        original_read_bytes = Path.read_bytes
        observed: set[str] = set()

        def observe(path: Path) -> bytes:
            observed.add(path.name)
            return original_read_bytes(path)

        with patch.object(Path, "read_bytes", new=observe):
            baseline = verification_runtime_v2_implementation_digest()
        self.assertEqual(observed, expected)
        for target in expected:
            def altered(path: Path, selected: str = target) -> bytes:
                payload = original_read_bytes(path)
                return payload + b"\n# identity mutation\n" if path.name == selected else payload

            with self.subTest(source=target), patch.object(
                Path,
                "read_bytes",
                new=altered,
            ):
                self.assertNotEqual(
                    verification_runtime_v2_implementation_digest(),
                    baseline,
                )

    def test_source_closure_covers_linux_executor_import_dependencies(self) -> None:
        module_root = Path(verification_runtime_v2.__file__).resolve().parent

        def direct_local_dependencies(name: str) -> set[str]:
            tree = ast.parse((module_root / name).read_bytes())
            return {
                f"{node.module}.py"
                for node in ast.walk(tree)
                if isinstance(node, ast.ImportFrom)
                and node.level == 1
                and node.module is not None
                and (module_root / f"{node.module}.py").is_file()
            }

        declared = set(
            verification_runtime_v2._VERIFICATION_RUNTIME_V2_IMPLEMENTATION_SOURCES
        )
        self.assertIn(
            "executor_v2.py",
            direct_local_dependencies("verification_runtime_v2.py"),
        )
        self.assertIn(
            "_executor_v2_worker.py",
            direct_local_dependencies("executor_v2.py"),
        )
        self.assertTrue(
            {"executor_v2.py", "_executor_v2_worker.py"}.issubset(declared)
        )

    def test_linux_policy_helpers_reject_native_darwin_executors(self) -> None:
        executor = object.__new__(NativeDarwinExecutorV2Arm64)
        executor.policy = NativeDarwinExecutorV2Policy()
        for helper in (
            local_linux_v2_isolation_policy_digest,
            local_linux_v2_resource_policy_digest,
            local_linux_v2_network_policy_digest,
            local_linux_v2_required_profile_component_digests,
            local_executor_v2_capability_report_digest,
        ):
            with self.subTest(helper=helper.__name__), self.assertRaisesRegex(
                VerifierRuntimeV2Error, "requires a Linux executor"
            ):
                if helper is local_executor_v2_capability_report_digest:
                    helper(executor, object())
                else:
                    helper(executor)

    def test_darwin_capability_snapshot_requires_exact_scalar_types(self) -> None:
        from tests.test_executor_darwin_v2 import _capability_report

        before = _capability_report()
        after = replace(before, probe_run_nonce="b" * 64)
        snapshot = NativeDarwinExecutorCapabilitySnapshotV2.from_reports(
            before,
            after,
        )
        with self.assertRaisesRegex(
            VerifierRuntimeV2Error, "exit successfully"
        ):
            replace(snapshot, probe_exit_code_before=False)
        with self.assertRaisesRegex(
            VerifierRuntimeV2Error, "inexact types"
        ):
            replace(
                snapshot,
                observations=tuple(
                    (name, 1) for name, _value in snapshot.observations
                ),
            )
        with self.assertRaisesRegex(
            VerifierRuntimeV2Error, "equal nonzero"
        ):
            replace(snapshot, real_uid=0, effective_uid=0)
        with self.assertRaisesRegex(
            VerifierRuntimeV2Error, "untainted credential history"
        ):
            replace(snapshot, credential_taint_absent=False)


class PortableRuntimeFixture:
    """Portable exact-instance harness; only ``execute`` is behavior-mocked."""

    def __init__(
        self,
        root: Path,
        executor_type: type[LocalExecutorV2] = LocalExecutorV2,
    ) -> None:
        self.base_root = root.resolve(strict=True)
        self.executor_type = executor_type
        self.root = self.base_root / f"authority-{executor_type.native_machine}"
        self.root.mkdir(mode=0o700, exist_ok=False)
        toolchain_root = self.base_root / f"toolchain-{executor_type.native_machine}"
        toolchain_root.mkdir(mode=0o700, exist_ok=False)
        self.checker_path = toolchain_root / "checker"
        self.checker_path.write_bytes(b"qualified-checker-executable")
        self.checker_path.chmod(0o500)
        self.runtime_path = toolchain_root / "checker-runtime.dat"
        self.runtime_path.write_bytes(b"qualified-runtime-bytes")
        self.runtime_path.chmod(0o400)
        self.policy = LocalExecutorV2Policy(
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
            max_output_file_bytes=4096,
            max_aggregate_output_bytes=8192,
            max_output_entries=16,
            max_output_depth=8,
            max_timeout_seconds=60,
            min_memory_bytes=64 * 1024 * 1024,
            max_memory_bytes=1024 * 1024 * 1024,
            open_files=64,
            max_input_paths=16,
        )
        self.executor = object.__new__(executor_type)
        self.executor.policy = self.policy
        self.executor._configuration_digest = digest("executor-configuration")
        self.executor._execution_roots = (SimpleNamespace(path=self.root),)
        self.executor._system_read_paths = ()
        self.checker_digest = digest(self.checker_path.read_bytes())
        (
            self.acceptance_policy,
            self.validator_registry,
            self.operational_corpus_bundle,
        ) = fixture_operational_contract_v2(
            executable_digest=self.checker_digest,
        )
        checker_identity = SimpleNamespace(
            path=self.checker_path,
            digest=self.checker_digest,
            mode=self.checker_path.stat().st_mode,
        )
        runtime_identity = SimpleNamespace(
            path=self.runtime_path,
            digest=digest(self.runtime_path.read_bytes()),
            mode=self.runtime_path.stat().st_mode,
        )
        self.executor._worker_identity = checker_identity
        self.executor._python_identity = checker_identity
        binding = ExecutableBindingV2(
            path=self.checker_path,
            digest=self.checker_digest,
            runtime_read_paths=(self.runtime_path,),
        )
        self.executor._bindings = {
            "checker": (
                binding,
                checker_identity,
                (runtime_identity,),
                (),
            )
        }
        self.requests: list[ExecutionRequest] = []
        self.observed_input_modes: list[tuple[int, ...]] = []
        self.observed_input_symlinks: list[tuple[bool, ...]] = []
        self.environment_manifest = capture_verification_environment_v2(
            critical_files=(
                ("checker.primary", self.checker_path),
                ("runtime.primary", self.runtime_path),
            ),
            isolation_backend=self.executor_type.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=(
                self.executor_type.implementation_digest()
            ),
            executor_configuration_digest=self.executor.configuration_digest,
            coordinator_runtime_implementation_digest=(
                verification_runtime_v2_implementation_digest()
            ),
        )
        self.environment_manifest = seal_native_test_executor_configuration_v2(
            self.executor, self.environment_manifest
        )

    def run_configuration(
        self,
        *,
        command: tuple[str, ...] = ("checker", "input.bin"),
        timeout_seconds: int = 30,
        memory_bytes: int = 128 * 1024 * 1024,
    ) -> VerifierRunConfigurationV2:
        return VerifierRunConfigurationV2.for_executor(
            self.executor,
            command=command,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
        )

    def active(
        self,
        *,
        run_configuration: VerifierRunConfigurationV2 | None = None,
        checker_identity_digests: tuple[str, ...] | None = None,
        executor_implementation_digest: str | None = None,
        capability_report_digest: str | None = None,
        toolchain_manifest_digest: str | None = None,
        environment_manifest_digest: str | None = None,
        operating_system: VerifierOperatingSystem = VerifierOperatingSystem.LINUX,
        architecture: str | None = None,
        isolation_backend: str | None = None,
        isolation_policy_digest: str | None = None,
        resource_policy_digest: str | None = None,
        network_policy_digest: str | None = None,
        omit_required_runtime_component: bool = False,
    ) -> ActiveVerifierV2:
        run = self.run_configuration() if run_configuration is None else run_configuration
        selected_architecture = (
            self.executor_type.native_machine
            if architecture is None
            else architecture
        )
        selected_backend = (
            self.executor_type.isolation_backend
            if isolation_backend is None
            else isolation_backend
        )
        profile = VerifierProfileV2(
            profile_id=f"linux-local-verifier-{self.executor_type.native_machine}",
            profile_version=1,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=operating_system,
            architecture=selected_architecture,
            isolation_backend=selected_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=(
                self.executor_type.implementation_digest()
                if executor_implementation_digest is None
                else executor_implementation_digest
            ),
            runner_implementation_digest=(
                verification_runtime_v2_implementation_digest()
            ),
            critical_component_digests=tuple(
                sorted(
                    {
                        digest("runtime-component"),
                        self.checker_digest,
                        verification_execution_v2_implementation_digest(),
                        *(
                            entry.implementation_digest
                            for entry in self.validator_registry.validator_entries
                        ),
                        *(
                            local_linux_v2_required_profile_component_digests(
                                self.executor
                            )[1:]
                            if omit_required_runtime_component
                            else local_linux_v2_required_profile_component_digests(
                                self.executor
                            )
                        ),
                    }
                )
            ),
            toolchain_manifest_digest=(
                self.environment_manifest.toolchain_manifest_digest
                if toolchain_manifest_digest is None
                else toolchain_manifest_digest
            ),
            checker_identity_digests=(
                (self.checker_digest,)
                if checker_identity_digests is None
                else checker_identity_digests
            ),
            validator_registry_digest=self.validator_registry.digest,
            verification_policy_digest=self.acceptance_policy.digest,
            isolation_policy_digest=(
                local_linux_v2_isolation_policy_digest(self.executor)
                if isolation_policy_digest is None
                else isolation_policy_digest
            ),
            resource_policy_digest=(
                local_linux_v2_resource_policy_digest(self.executor)
                if resource_policy_digest is None
                else resource_policy_digest
            ),
            network_policy_digest=(
                local_linux_v2_network_policy_digest(self.executor)
                if network_policy_digest is None
                else network_policy_digest
            ),
            required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        ).with_digest()
        candidate = compose_review_candidate_for_native_deployment_v2(
            profile=profile,
            executor=self.executor,
            environment_manifest=self.environment_manifest,
            validator_registry=self.validator_registry,
            acceptance_policy=self.acceptance_policy,
            operational_corpus_bundle=self.operational_corpus_bundle,
            checker_executable_aliases=("checker",),
            qualification_probe_alias="checker",
        )
        self.environment_manifest = candidate.environment_manifest
        report_digest = (
            local_executor_v2_capability_report_digest(
                self.executor, capability_report(self.executor_type)
            )
            if capability_report_digest is None
            else capability_report_digest
        )
        deployment_review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=report_digest,
            qualification_suite_digest=digest("qualification-suite"),
            evidence_digests=(digest("qualification-evidence"),),
            verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
            label=f"runtime-{self.executor_type.native_machine}",
        )
        approval = issue_verifier_approval_v3(
            deployment_review,
            run,
            certification_scope_digest=digest("certification-scope"),
            approved_by="test-owner",
            approved_at="2026-01-01T00:00:00Z",
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2027-01-01T00:00:00Z",
        )
        authority_writer = ExternalAuthorityStateWriterV3(
            f"native-runtime:{id(self)}:{approval.approval_digest}"
        )
        authority_store = authority_writer.new_store(
            enabled=(approval.approval_digest,),
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(profile,),
            deployment_reviews=(deployment_review,),
            approvals=(approval,),
            authority_state_store=authority_store,
        )
        self.authority_writer = authority_writer
        self.authority_store = authority_store
        self.authority_approval = approval
        return resolver.resolve_for_issuance(
            approval.approval_digest,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=approval.certification_scope_digest,
            operating_system=profile.operating_system,
            architecture=profile.architecture,
            isolation_backend=profile.isolation_backend,
            deployment_configuration_digest=(
                deployment_review.deployment_configuration_digest
            ),
            environment_manifest_digest=(
                deployment_review.environment_manifest_digest
                if environment_manifest_digest is None
                else environment_manifest_digest
            ),
            run_configuration_digest=approval.run_configuration_digest,
        )

    def successful_execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.requests.append(request)
        self.observed_input_modes.append(
            tuple(stat.S_IMODE(path.stat().st_mode) for path in request.input_paths)
        )
        self.observed_input_symlinks.append(
            tuple(path.is_symlink() for path in request.input_paths)
        )
        payload = request.input_paths[0].read_bytes()
        output = request.output_directory / "proof.bin"
        output.write_bytes(b"verified:" + payload)
        return ExecutionResult(
            exit_code=0,
            exit_status="succeeded",
            stdout=b"accepted\n",
            stderr=b"",
            wall_time_seconds=0.25,
            timed_out=False,
            peak_memory_bytes=None,
            isolation_backend=self.executor_type.isolation_backend,
            output_paths=(output,),
        )

    def runtime(self) -> ProductionVerifierRuntimeV2:
        self.executor.execute = self.successful_execute
        return ProductionVerifierRuntimeV2(
            authority_root=self.root,
            executor=self.executor,
            environment_manifest=self.environment_manifest,
        )

    def execute(
        self,
        *,
        active: ActiveVerifierV2 | None = None,
        inputs: tuple[tuple[str, bytes, str], ...] | None = None,
    ) -> RawVerifierExecutionV2:
        selected_inputs = (
            (("input.bin", b"candidate", digest(b"candidate")),)
            if inputs is None
            else inputs
        )
        selected_active = self.active() if active is None else active
        with patch.object(
            self.executor_type,
            "capability_report",
            return_value=capability_report(self.executor_type),
        ):
            return self.runtime().execute(
                selected_active,
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=selected_inputs,
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )


class ProductionVerifierRuntimeV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(root, 0o700)
        self.platform_patch = patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=("linux", "x86_64", "6.8.0-qualified"),
        )
        self.platform_patch.start()
        self.fixture = PortableRuntimeFixture(root)

    def tearDown(self) -> None:
        self.platform_patch.stop()
        self.temporary.cleanup()

    def test_linux_runtime_does_not_invoke_darwin_acl_boundary(self) -> None:
        with patch.object(
            verification_runtime_v2,
            "require_no_extended_darwin_acl_v2",
            side_effect=AssertionError("Linux touched the Darwin ACL boundary"),
        ) as acl_check:
            self.fixture.runtime()
        acl_check.assert_not_called()

    def test_success_stages_private_bytes_and_returns_sealed_exact_snapshot(self) -> None:
        raw = self.fixture.execute(
            inputs=(
                ("nested/b.bin", b"bravo", digest(b"bravo")),
                ("a.bin", b"alpha", digest(b"alpha")),
            )
        )
        self.assertIs(require_runtime_issued_raw_execution(raw), raw)
        self.assertTrue(raw.verify_digest())
        self.assertEqual(raw.subject_digest, digest("subject"))
        self.assertEqual(raw.stage, "validation")
        self.assertEqual(raw.executable_alias, "checker")
        self.assertEqual(raw.executable_digest, self.fixture.checker_digest)
        self.assertIn(raw.executable_digest, raw.checker_identity_digests)
        self.assertEqual(raw.input_tree_digest_before, raw.input_tree_digest_after)
        self.assertEqual(
            tuple(item.relative_path for item in raw.inputs),
            ("a.bin", "nested/b.bin"),
        )
        self.assertEqual(raw.stdout, b"accepted\n")
        self.assertEqual(raw.outputs[0].payload, b"verified:alpha")
        self.assertFalse(raw.cache_used)

        request = self.fixture.requests[-1]
        self.assertEqual(dict(request.environment), {})
        self.assertEqual(request.attempt_id, raw.nonce)
        self.assertEqual(request.node_spec_digest, raw.run_configuration_digest)
        self.assertEqual(request.process_limit, 1)
        self.assertEqual(request.network_policy, "disabled")
        self.assertEqual(
            self.fixture.observed_input_modes[-1],
            (0o400, 0o400),
        )
        self.assertEqual(
            self.fixture.observed_input_symlinks[-1],
            (False, False),
        )
        job_root = request.working_directory.parent
        self.assertFalse(job_root.exists())
        self.assertFalse(request.output_directory.exists())
        self.assertEqual(
            raw.environment_manifest_digest,
            self.fixture.environment_manifest.environment_manifest_digest,
        )
        self.assertEqual(
            raw.toolchain_manifest_digest,
            self.fixture.environment_manifest.toolchain_manifest_digest,
        )

    def test_deactivation_after_execution_burns_before_raw_issuance(self) -> None:
        active = self.fixture.active()
        runtime = self.fixture.runtime()

        def deactivate_after_execution(request: ExecutionRequest) -> ExecutionResult:
            result = self.fixture.successful_execute(request)
            self.fixture.authority_writer.advance(
                self.fixture.authority_store,
                enabled=(),
            )
            return result

        self.fixture.executor.execute = deactivate_after_execution
        with (
            patch.object(
                LocalExecutorV2,
                "capability_report",
                return_value=capability_report(),
            ),
            self.assertRaisesRegex(
                VerifierAuthorityError,
                "approval digest is not enabled",
            ),
        ):
            runtime.execute(
                active,
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )

        request = self.fixture.requests[-1]
        self.assertFalse(request.working_directory.parent.exists())
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)

    def test_output_tree_is_normalized_to_a_durable_canonical_shape(self) -> None:
        observed_modes: list[tuple[int, int]] = []
        original_normalize = verification_runtime_v2._canonicalize_output_tree

        def nested_output(request: ExecutionRequest) -> ExecutionResult:
            directory = request.output_directory / "nested"
            directory.mkdir(mode=0o700)
            output = directory / "proof.bin"
            output.write_bytes(b"verified")
            output.chmod(0o600)
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(output,),
            )

        def observe_normalization(
            root: Path,
            files: tuple[verification_runtime_v2.CapturedVerifierFileV2, ...],
        ) -> None:
            original_normalize(root, files)
            observed_modes.append(
                (
                    stat.S_IMODE((root / "nested").stat().st_mode),
                    stat.S_IMODE((root / "nested" / "proof.bin").stat().st_mode),
                )
            )

        runtime = self.fixture.runtime()
        self.fixture.executor.execute = nested_output
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ), patch.object(
            verification_runtime_v2,
            "_canonicalize_output_tree",
            side_effect=observe_normalization,
        ):
            raw = runtime.execute(
                self.fixture.active(),
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )

        self.assertEqual(observed_modes, [(0o500, 0o400)])
        self.assertEqual(raw.outputs[0].relative_path, "nested/proof.bin")
        raw.require_valid()

    def test_output_tree_rejects_unrepresented_empty_directories(self) -> None:
        def empty_directory_output(request: ExecutionRequest) -> ExecutionResult:
            output = request.output_directory / "proof.bin"
            output.write_bytes(b"verified")
            (request.output_directory / "empty").mkdir()
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(output,),
            )

        runtime = self.fixture.runtime()
        self.fixture.executor.execute = empty_directory_output
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ), self.assertRaisesRegex(VerifierRuntimeV2Error, "empty or unrepresented"):
            runtime.execute(
                self.fixture.active(),
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        self.assertFalse(any(self.fixture.root.iterdir()))

    def test_raw_snapshot_rederives_native_output_tree_identity(self) -> None:
        raw = self.fixture.execute()
        original_tree_digest = raw.output_tree_digest
        original_snapshot_digest = raw.snapshot_digest
        object.__setattr__(raw, "output_tree_digest", digest("forged-output-tree"))
        object.__setattr__(raw, "snapshot_digest", raw._computed_digest())
        with self.assertRaisesRegex(VerifierRuntimeV2Error, "output tree differs"):
            raw.require_valid()
        object.__setattr__(raw, "output_tree_digest", original_tree_digest)
        object.__setattr__(raw, "snapshot_digest", original_snapshot_digest)
        self.assertIs(require_runtime_issued_raw_execution(raw), raw)

    def test_runtime_requires_exact_matching_environment_at_construction(self) -> None:
        mismatches = (
            replace(
                self.fixture.environment_manifest,
                environment_manifest_digest="",
                executor_configuration_digest=digest("wrong-configuration"),
            ).with_digest(),
            replace(
                self.fixture.environment_manifest,
                environment_manifest_digest="",
                executor_interface_digest=digest("wrong-interface"),
            ).with_digest(),
            replace(
                self.fixture.environment_manifest,
                environment_manifest_digest="",
                coordinator_runtime_implementation_digest=digest("wrong-runtime"),
            ).with_digest(),
        )
        for manifest in mismatches:
            with self.subTest(
                manifest=manifest.environment_manifest_digest
            ), self.assertRaises(VerifierRuntimeV2Error):
                ProductionVerifierRuntimeV2(
                    authority_root=self.fixture.root,
                    executor=self.fixture.executor,
                    environment_manifest=manifest,
                )

        class ManifestSubclass(VerificationEnvironmentManifestV2):
            pass

        substituted = ManifestSubclass(
            **self.fixture.environment_manifest.to_dict()
        )
        with self.assertRaisesRegex(VerifierRuntimeV2Error, "environment"):
            ProductionVerifierRuntimeV2(
                authority_root=self.fixture.root,
                executor=self.fixture.executor,
                environment_manifest=substituted,
            )

    def test_runtime_rejects_active_environment_and_toolchain_substitution(self) -> None:
        with self.assertRaisesRegex(
            VerifierAuthorityError, "requested environment_manifest_digest"
        ):
            self.fixture.active(
                environment_manifest_digest=digest("other-environment")
            )
        with self.assertRaisesRegex(
            AssertionError, "profile differs from composed candidate"
        ):
            self.fixture.active(toolchain_manifest_digest=digest("other-toolchain"))
        self.assertEqual(self.fixture.requests, [])

    def test_runtime_rejects_policy_and_runtime_component_substitution(self) -> None:
        substitutions = (
            {"isolation_policy_digest": digest("other-isolation-policy")},
            {"resource_policy_digest": digest("other-resource-policy")},
            {"network_policy_digest": digest("other-network-policy")},
            {"omit_required_runtime_component": True},
        )
        for kwargs in substitutions:
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(
                AssertionError, "profile differs from composed candidate"
            ):
                self.fixture.active(**kwargs)
        self.assertEqual(self.fixture.requests, [])

    def test_runtime_rejects_manifest_that_omits_an_executor_read_file(self) -> None:
        omitted = capture_verification_environment_v2(
            critical_files=(("checker.primary", self.fixture.checker_path),),
            isolation_backend=self.fixture.executor_type.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=(
                self.fixture.executor_type.implementation_digest()
            ),
            executor_configuration_digest=self.fixture.executor.configuration_digest,
            coordinator_runtime_implementation_digest=(
                verification_runtime_v2_implementation_digest()
            ),
        )
        self.fixture.executor.execute = self.fixture.successful_execute
        runtime = ProductionVerifierRuntimeV2(
            authority_root=self.fixture.root,
            executor=self.fixture.executor,
            environment_manifest=omitted,
        )
        with self.assertRaisesRegex(
            AssertionError, "profile differs from composed candidate"
        ):
            self.fixture.active(
                toolchain_manifest_digest=omitted.toolchain_manifest_digest,
                environment_manifest_digest=omitted.environment_manifest_digest,
            )
        self.assertEqual(self.fixture.requests, [])

    def test_runtime_rehashes_full_environment_before_execution(self) -> None:
        runtime = self.fixture.runtime()
        active = self.fixture.active()
        self.fixture.checker_path.chmod(0o700)
        self.fixture.checker_path.write_bytes(b"drifted before execution")
        self.fixture.checker_path.chmod(0o500)
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ), self.assertRaisesRegex(VerifierRuntimeV2Error, "environment"):
            runtime.execute(
                active,
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        self.assertEqual(self.fixture.requests, [])

    def test_runtime_rehashes_full_environment_after_success_before_acceptance(self) -> None:
        runtime = self.fixture.runtime()
        active = self.fixture.active()

        def mutate_toolchain_after_run(request: ExecutionRequest) -> ExecutionResult:
            result = self.fixture.successful_execute(request)
            self.fixture.checker_path.chmod(0o700)
            self.fixture.checker_path.write_bytes(b"drifted during execution")
            self.fixture.checker_path.chmod(0o500)
            return result

        self.fixture.executor.execute = mutate_toolchain_after_run
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ), self.assertRaisesRegex(VerifierRuntimeV2Error, "environment"):
            runtime.execute(
                active,
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        self.assertEqual(len(self.fixture.requests), 1)
        self.assertFalse(any(self.fixture.root.iterdir()))

    def test_each_run_has_a_fresh_nonce_and_never_reuses_a_job(self) -> None:
        first = self.fixture.execute()
        second = self.fixture.execute()
        self.assertNotEqual(first.nonce, second.nonce)
        self.assertNotEqual(first.snapshot_digest, second.snapshot_digest)
        self.assertNotEqual(
            self.fixture.requests[-2].working_directory,
            self.fixture.requests[-1].working_directory,
        )
        self.assertFalse(self.fixture.requests[-2].working_directory.exists())
        self.assertFalse(self.fixture.requests[-1].working_directory.exists())

    def test_arm64_executor_requires_its_distinct_profile_and_report(self) -> None:
        with patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=("linux", "aarch64", "6.8.0-qualified"),
        ):
            arm = PortableRuntimeFixture(
                self.fixture.base_root,
                LocalExecutorV2Arm64,
            )
            raw = arm.execute()
        self.assertIs(require_runtime_issued_raw_execution(raw), raw)
        self.assertEqual(raw.capability_report.machine, "aarch64")
        self.assertEqual(
            raw.capability_report.report_type,
            "LocalExecutorV2Arm64CapabilityReport",
        )
        self.assertEqual(
            raw.isolation_backend,
            LocalExecutorV2Arm64.isolation_backend,
        )
        self.assertEqual(
            raw.executor_implementation_digest,
            LocalExecutorV2Arm64.implementation_digest(),
        )

    def test_rejects_structural_subclass_and_arm_substitution_executors(self) -> None:
        class ExecutorSubclass(LocalExecutorV2):
            pass

        for executor in (
            SimpleNamespace(),
            object.__new__(ExecutorSubclass),
            object.__new__(LocalExecutorV2Arm64),
        ):
            with self.subTest(executor_type=type(executor).__name__), self.assertRaises(
                VerifierRuntimeV2Error
            ):
                ProductionVerifierRuntimeV2(
                    authority_root=self.fixture.root,
                    executor=executor,  # type: ignore[arg-type]
                    environment_manifest=self.fixture.environment_manifest,
                )

    def test_rejects_constructor_and_object_new_active_verifier_forgeries(self) -> None:
        active = self.fixture.active()
        with self.assertRaises(TypeError):
            ActiveVerifierV2(
                _factory_token=object(),
                profile=active.profile,
                deployment_review=active.deployment_review,
                approval=active.approval,
                authority_timestamp=active.authority_timestamp,
                historical_resolution=False,
            )
        forged = object.__new__(ActiveVerifierV2)
        for name in (
            "profile",
            "deployment_review",
            "approval",
            "authority_timestamp",
            "historical_resolution",
        ):
            object.__setattr__(forged, name, getattr(active, name))
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ), self.assertRaisesRegex(Exception, "not issued"):
            self.fixture.runtime().execute(
                forged,
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        self.assertEqual(self.fixture.requests, [])

    def test_rejects_profile_deployment_run_capability_and_checker_substitution(self) -> None:
        for kwargs in (
            {"executor_implementation_digest": digest("different-executor")},
            {"checker_identity_digests": (digest("different-checker"),)},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(
                AssertionError, "profile differs from composed candidate"
            ):
                self.fixture.active(**kwargs)
        mismatches = (
            self.fixture.active(
                capability_report_digest=digest("different-capability-report")
            ),
            self.fixture.active(
                run_configuration=self.fixture.run_configuration(timeout_seconds=29)
            ),
        )
        for active in mismatches:
            with self.subTest(profile=active.profile.profile_digest), self.assertRaises(
                VerifierRuntimeV2Error
            ):
                self.fixture.execute(active=active)
        self.assertEqual(self.fixture.requests, [])

        active = self.fixture.active()
        original = self.fixture.executor._configuration_digest
        self.fixture.executor._configuration_digest = digest("drifted-deployment")
        try:
            with self.assertRaises(VerifierRuntimeV2Error):
                self.fixture.execute(active=active)
        finally:
            self.fixture.executor._configuration_digest = original

    def test_rejects_unsafe_duplicate_mismatched_and_mutated_inputs(self) -> None:
        invalid_inputs = (
            (("../escape", b"x", digest(b"x")),),
            (("/absolute", b"x", digest(b"x")),),
            (("a\\b", b"x", digest(b"x")),),
            (("a", b"x", digest(b"x")), ("a", b"x", digest(b"x"))),
            (("a", b"x", digest(b"y")),),
            (("a", b"x", digest(b"x")), ("a/b", b"y", digest(b"y"))),
        )
        for inputs in invalid_inputs:
            with self.subTest(inputs=inputs), self.assertRaises(
                VerifierRuntimeV2Error
            ):
                self.fixture.execute(inputs=inputs)
        self.assertEqual(self.fixture.requests, [])

        def mutate_input(request: ExecutionRequest) -> ExecutionResult:
            os.chmod(request.input_paths[0], 0o600)
            request.input_paths[0].write_bytes(b"changed")
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            )

        self.fixture.executor.execute = mutate_input
        active = self.fixture.active()
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ), self.assertRaisesRegex(VerifierRuntimeV2Error, "read-only|changed"):
            ProductionVerifierRuntimeV2(
                authority_root=self.fixture.root,
                executor=self.fixture.executor,
                environment_manifest=self.fixture.environment_manifest,
            ).execute(
                active,
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        self.assertFalse(any(self.fixture.root.iterdir()))

    def test_rejects_every_non_success_and_truncated_result(self) -> None:
        cases = (
            ExecutionResult(
                exit_code=1,
                exit_status="failed",
                stdout=b"",
                stderr=b"failed",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            ),
            ExecutionResult(
                exit_code=None,
                exit_status="timed_out",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=30.0,
                timed_out=True,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            ),
            ExecutionResult(
                exit_code=0,
                exit_status="invalid_output",
                stdout=b"",
                stderr=b"truncated",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            ),
            ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"x" * (self.fixture.policy.max_stdout_bytes + 1),
                stderr=b"",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            ),
        )
        for result in cases:
            with self.subTest(status=result.exit_status, size=len(result.stdout)):
                active = self.fixture.active()
                self.fixture.executor.execute = lambda _request, value=result: value
                with patch.object(
                    LocalExecutorV2,
                    "capability_report",
                    return_value=capability_report(),
                ), self.assertRaises(VerifierRuntimeV2Error):
                    ProductionVerifierRuntimeV2(
                        authority_root=self.fixture.root,
                        executor=self.fixture.executor,
                        environment_manifest=self.fixture.environment_manifest,
                    ).execute(
                        active,
                        subject_digest=digest("subject"),
                        stage="validation",
                        command=("checker", "input.bin"),
                        inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                        timeout_seconds=30,
                        memory_bytes=128 * 1024 * 1024,
                    )
                self.assertFalse(any(self.fixture.root.iterdir()))

    def test_rejects_unreported_symlink_and_executable_outputs(self) -> None:
        def unsafe_output(request: ExecutionRequest, *, kind: str) -> ExecutionResult:
            output = request.output_directory / "unsafe"
            if kind == "symlink":
                output.symlink_to(request.input_paths[0])
            else:
                output.write_bytes(b"executable")
                output.chmod(0o700)
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(output,),
            )

        for kind in ("symlink", "executable"):
            active = self.fixture.active()
            self.fixture.executor.execute = (
                lambda request, selected=kind: unsafe_output(request, kind=selected)
            )
            with self.subTest(kind=kind), patch.object(
                LocalExecutorV2,
                "capability_report",
                return_value=capability_report(),
            ), self.assertRaises(VerifierRuntimeV2Error):
                ProductionVerifierRuntimeV2(
                    authority_root=self.fixture.root,
                    executor=self.fixture.executor,
                    environment_manifest=self.fixture.environment_manifest,
                ).execute(
                    active,
                    subject_digest=digest("subject"),
                    stage="validation",
                    command=("checker", "input.bin"),
                    inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                    timeout_seconds=30,
                    memory_bytes=128 * 1024 * 1024,
                )
            self.assertFalse(any(self.fixture.root.iterdir()))

    def test_success_and_failure_each_consume_one_live_capability(self) -> None:
        active = self.fixture.active()
        self.fixture.execute(active=active)
        request_count = len(self.fixture.requests)
        with self.assertRaisesRegex(VerifierAuthorityError, "already claimed"):
            self.fixture.execute(active=active)
        self.assertEqual(len(self.fixture.requests), request_count)

        failed = self.fixture.active()
        with self.assertRaises(VerifierRuntimeV2Error):
            self.fixture.runtime().execute(
                failed,
                subject_digest=digest("subject"),
                stage="INVALID",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        with self.assertRaisesRegex(VerifierAuthorityError, "already claimed"):
            self.fixture.execute(active=failed)

    def test_disappearing_authority_owned_job_is_an_integrity_failure(self) -> None:
        active = self.fixture.active()

        def remove_job(request: ExecutionRequest) -> ExecutionResult:
            os.chmod(request.working_directory, 0o700)
            shutil.rmtree(request.working_directory.parent)
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            )

        self.fixture.executor.execute = remove_job
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ), self.assertRaisesRegex(VerifierRuntimeV2Error, "disappeared"):
            ProductionVerifierRuntimeV2(
                authority_root=self.fixture.root,
                executor=self.fixture.executor,
                environment_manifest=self.fixture.environment_manifest,
            ).execute(
                active,
                subject_digest=digest("subject"),
                stage="validation",
                command=("checker", "input.bin"),
                inputs=(("input.bin", b"candidate", digest(b"candidate")),),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        self.assertFalse(any(self.fixture.root.iterdir()))

    def test_raw_factory_seal_rejects_object_new_mutation_and_equal_replacement(self) -> None:
        raw = self.fixture.execute()
        forged = object.__new__(RawVerifierExecutionV2)
        for name in raw.__dataclass_fields__:
            if name != "_factory_token":
                object.__setattr__(forged, name, getattr(raw, name))
        with self.assertRaisesRegex(VerifierRuntimeV2Error, "not issued"):
            require_runtime_issued_raw_execution(forged)

        original_subject = raw.subject_digest
        object.__setattr__(raw, "subject_digest", digest("mutated-subject"))
        with self.assertRaisesRegex(VerifierRuntimeV2Error, "issuance seal"):
            require_runtime_issued_raw_execution(raw)
        object.__setattr__(raw, "subject_digest", original_subject)
        self.assertIs(require_runtime_issued_raw_execution(raw), raw)

        equal_capability = replace(raw.capability_report)
        self.assertEqual(equal_capability, raw.capability_report)
        self.assertIsNot(equal_capability, raw.capability_report)
        original_capability = raw.capability_report
        object.__setattr__(raw, "capability_report", equal_capability)
        with self.assertRaisesRegex(VerifierRuntimeV2Error, "nested values"):
            require_runtime_issued_raw_execution(raw)
        object.__setattr__(raw, "capability_report", original_capability)
        self.assertIs(require_runtime_issued_raw_execution(raw), raw)

    def test_authority_root_must_be_private_owned_and_under_execution_root(self) -> None:
        os.chmod(self.fixture.root, 0o755)
        with self.assertRaisesRegex(VerifierRuntimeV2Error, "mode 0700"):
            self.fixture.runtime()
        os.chmod(self.fixture.root, 0o700)
        self.fixture.executor._execution_roots = (
            SimpleNamespace(path=Path("/definitely/elsewhere")),
        )
        with self.assertRaisesRegex(VerifierRuntimeV2Error, "outside"):
            self.fixture.runtime()

    def test_capability_snapshot_is_narrower_than_retained_deployment_review(self) -> None:
        raw = self.fixture.execute()
        self.assertIs(type(raw.capability_report), ExecutorCapabilitySnapshotV2)
        self.assertEqual(raw.capability_report.machine, "x86_64")
        self.assertEqual(raw.required_capabilities, BASELINE_VERIFIER_CAPABILITIES)
        self.assertTrue(
            set(raw.required_capabilities).issubset(raw.verified_capabilities)
        )
        self.assertNotIn("verified_capabilities", raw.capability_report.identity_object())


if __name__ == "__main__":
    unittest.main()
