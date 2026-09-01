from __future__ import annotations

from dataclasses import asdict, replace
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import SchemaValidationError, canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import (
    LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE,
    LocalExecutorV2Arm64,
    LocalExecutorV2Policy,
    local_executor_v2_cpu_limit_seconds,
)
from proofgraph.interfaces import ExecutionResult
from proofgraph.models import (
    AcceptancePolicy,
    NativeDecidePolicy,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from proofgraph.verification_execution_v2 import (
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalInputSourceV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalQualificationV2Error,
    OperationalSemanticOutcomeV2,
    run_mac_hosted_linux_vm_operational_qualification_v2,
)
from proofgraph.verification_qualification_v2 import QualificationEvidenceBlobV2
from proofgraph.verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verification_runtime_v2 import local_executor_v2_interface_digest
from proofgraph.verification_vm_qualification_v2 import (
    MAC_VM_QUALIFICATION_COMMAND_MARKER,
    MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
    MacHostedLinuxVMQualificationBundleV2,
    MacHostedLinuxVMQualificationV2Error,
    _capability_index,
    _probe_specs,
    mac_hosted_linux_vm_qualification_command_specs_v2,
    mac_hosted_linux_vm_qualification_probe_driver_bytes_v2,
    require_harness_issued_mac_hosted_linux_vm_qualification_bundle_v2,
    review_mac_hosted_linux_vm_qualification_bundle_v2,
    run_mac_hosted_linux_vm_qualification_v2,
    verification_vm_qualification_v2_implementation_digest,
)
from proofgraph.verification_vm_runtime_v2 import (
    MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
    mac_hosted_linux_verifier_runtime_v2_implementation_digest,
    mac_hosted_linux_vm_isolation_policy_digest,
    mac_hosted_linux_vm_network_policy_digest,
    mac_hosted_linux_vm_resource_policy_digest,
)
from proofgraph.verifier_vm import (
    APPLE_VIRTUALIZATION_BACKEND,
    MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES,
    VIRTIO_SOCKET_TRANSPORT,
    LinuxVerifierVMImageManifest,
    VerifierVMExitStatus,
    VerifierVMRunStage,
)
from proofgraph.verifier_vm_protocol import (
    LinuxVerifierVMBootEvidence,
    LinuxVerifierVMCapabilitySnapshot,
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMExecutableBootstrap,
    LinuxVerifierVMGuestBootstrap,
    LinuxVerifierVMGuestResponse,
    LinuxVerifierVMRequestEnvelope,
    LinuxVerifierVMRetainedFile,
    LinuxVerifierVMSetupEvidence,
    _capability_evidence_digest,
    _encode_base64,
    _execution_result_digest,
    guest_agent_implementation_digest,
    linux_verifier_vm_output_tree_digest,
)
from proofgraph.verifier_vm_runner import (
    LinuxVerifierVMHostPaths,
    MacOSLinuxVerifierVMHostAdapter,
    _DarwinHostIdentity,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _write(path: Path, payload: bytes, *, executable: bool = False) -> str:
    path.write_bytes(payload)
    path.chmod(0o500 if executable else 0o600)
    return sha256_digest(payload)


class MacQualificationImplementationIdentityTests(unittest.TestCase):
    def test_digest_covers_every_direct_runtime_source(self) -> None:
        expected = {
            "verification_vm_qualification_v2.py",
            "verification_vm_lifecycle_v2.py",
            "verification_operational_qualification_v2.py",
            "verification_reproducer_binding_v2.py",
            "verification_runtime_v2.py",
            "verification_vm_runtime_v2.py",
            "verifier_vm_runner.py",
            "verifier_vm_protocol.py",
            "verifier_vm.py",
            "verification_qualification_v2.py",
            "verification_authority.py",
            "verification_environment_v2.py",
            "executor_v2.py",
            "_executor_v2_worker.py",
            "canonical.py",
            "errors.py",
            "interfaces.py",
            "models.py",
        }
        original_read_bytes = Path.read_bytes
        observed: set[str] = set()

        def observe(path: Path) -> bytes:
            observed.add(path.name)
            return original_read_bytes(path)

        with mock.patch.object(Path, "read_bytes", new=observe):
            baseline = verification_vm_qualification_v2_implementation_digest()
        self.assertEqual(observed, expected)

        for target in expected:
            def altered(path: Path, selected: str = target) -> bytes:
                payload = original_read_bytes(path)
                if path.name == selected:
                    return payload + b"\n# qualification identity mutation\n"
                return payload

            with self.subTest(source=target), mock.patch.object(
                Path,
                "read_bytes",
                new=altered,
            ):
                self.assertNotEqual(
                    verification_vm_qualification_v2_implementation_digest(),
                    baseline,
                )


class MacHostedLinuxVMQualificationV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pg-vm-qualification-")
        self.root = Path(self.temporary.name).resolve()
        self.runner_path = self.root / "runner"
        self.kernel_path = self.root / "kernel"
        self.ramdisk_path = self.root / "ramdisk"
        self.rootfs_path = self.root / "rootfs"
        self.runner_digest = _write(self.runner_path, b"runner", executable=True)
        self.kernel_digest = _write(self.kernel_path, b"kernel")
        self.ramdisk_digest = _write(self.ramdisk_path, b"ramdisk")
        self.rootfs_digest = _write(self.rootfs_path, b"rootfs")
        self.host_identity = _DarwinHostIdentity(
            kernel_release="25.0.0",
            product_version="26.0",
            build_version="25A000",
            architecture="arm64",
        )
        self.host_patch = mock.patch(
            "proofgraph.verifier_vm_runner._observe_darwin_host_identity",
            return_value=self.host_identity,
        )
        self.host_patch.start()
        self.policy = LocalExecutorV2Policy(
            max_stdout_bytes=4096,
            max_stderr_bytes=4096,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=128,
            max_output_entries=8,
            max_output_depth=4,
            max_timeout_seconds=30,
            min_memory_bytes=64 * 1024 * 1024,
            max_memory_bytes=1024 * 1024 * 1024,
            open_files=32,
            max_input_paths=8,
            max_read_tree_entries=64,
            max_read_tree_depth=8,
            max_read_tree_path_bytes=4096,
            max_command_parts=16,
            max_command_bytes=4096,
            max_environment_keys=16,
            max_environment_bytes=4096,
            max_path_bytes=4096,
        )
        self.configuration_digest = _digest("executor-configuration")
        self.probe_digest = _digest("qualification-probe-executable")
        self.checker_digest = _digest("verification-checker-executable")
        self._operational_contracts()
        self.registry = self._registry()
        self.environment = self._environment()
        self.bootstrap = self._bootstrap()
        self.image = self._image()
        self.adapter = self._adapter()
        self.profile = self._profile()
        self.capability = LinuxVerifierVMCapabilitySnapshot(
            report_type="LocalExecutorV2Arm64CapabilityReport",
            machine="aarch64",
            kernel_release=self.image.kernel_release,
            landlock_abi=6,
            libseccomp_argument_filtering=True,
            seccomp_filter_probe_passed=True,
            descriptor_execve=True,
            known_qemu_user_indicators_absent=True,
            stable_unprivileged_identity=True,
            capability_sets_empty=True,
            enforceable=True,
        )
        self.behavior = "success"
        self.response_count = 0
        self.cached_response: bytes | None = None
        self.nonce_count = 0
        self.nonce_patch = mock.patch(
            "proofgraph.verification_vm_qualification_v2.secrets.token_hex",
            side_effect=self._nonce,
        )
        self.nonce_patch.start()

    def tearDown(self) -> None:
        self.nonce_patch.stop()
        self.host_patch.stop()
        self.temporary.cleanup()

    def _nonce(self, size: int) -> str:
        self.assertEqual(size, 32)
        self.nonce_count += 1
        return f"{self.nonce_count:064x}"

    def _operational_contracts(self) -> None:
        self.subject_digest = _digest("operational-vm-subject")
        self.operational_blobs: dict[str, QualificationEvidenceBlobV2] = {}

        def capture(payload: bytes) -> str:
            blob = QualificationEvidenceBlobV2.capture(payload)
            self.operational_blobs[blob.payload_digest] = blob
            return blob.payload_digest

        self.validator_command = ValidatorCommandSpec(
            stage="verify",
            stage_implementation_digest=_digest("operational-vm-stage"),
            stage_toolchain_digest=_digest("operational-vm-toolchain"),
            executable_alias="verify",
            executable_digest=self.checker_digest,
            argv_template=("verify", "{candidate}"),
            input_layout={"candidate": "proof.bin"},
            fixed_input_digests={},
            dynamic_input_roles=("candidate",),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={"LEAN_NUM_THREADS": "1"},
            resource_limits={
                "timeout_seconds": 2,
                "memory_bytes": 64 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.workflow = ValidatorWorkflowSpec(
            validator_digest=_digest("operational-vm-validator"),
            toolchain_digest=_digest("operational-vm-validator-toolchain"),
            command_spec_digests=(self.validator_command.digest,),
        ).with_digest()
        self.domain_registry = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="tests.vm-operational-validator",
                    validator_digest=self.workflow.validator_digest,
                    implementation_digest=self.workflow.digest,
                    toolchain_digest=self.workflow.toolchain_digest,
                    supported_trust_classification=(
                        TrustClassification.EXTERNAL_CHECKED
                    ),
                ),
            ),
            reproducer_entries=(),
        ).with_digest()
        self.acceptance_policy = AcceptancePolicy(
            version="vm-operational-qualification-test/1",
            validator_registry_digest=self.domain_registry.digest,
            required_validation_capabilities=("tests.vm-operational-validator",),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.24.0",
            mathlib_revision="none",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        cases: list[OperationalQualificationCaseV2] = []
        for kind, payload, outcome, semantic in (
            (
                OperationalQualificationCaseKindV2.ACCEPTED,
                b"accept",
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                canonical_json_bytes(True),
            ),
            (
                OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
                b"reject",
                OperationalSemanticOutcomeV2.REJECTED_FALSE,
                canonical_json_bytes(False),
            ),
            (
                OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
                b"malformed",
                OperationalSemanticOutcomeV2.DECODER_REJECTED,
                None,
            ),
        ):
            input_blob = capture(payload)
            cases.append(
                OperationalQualificationCaseV2(
                    case_id=f"verify.{kind.value}",
                    case_kind=kind,
                    workflow_spec_digest=self.workflow.digest,
                    command_spec_digest=self.validator_command.digest,
                    subject_digest=self.subject_digest,
                    inputs=(
                        OperationalQualificationInputV2(
                            role="candidate",
                            relative_path="proof.bin",
                            source=OperationalInputSourceV2.DYNAMIC,
                            payload_digest=input_blob,
                            size_bytes=len(payload),
                        ),
                    ),
                    expected_exit_code=0,
                    expected_exit_status="succeeded",
                    expected_timed_out=False,
                    expected_semantic_outcome=outcome,
                    expected_semantic_result_blob_digest=(
                        capture(semantic) if semantic is not None else None
                    ),
                ).with_digest()
            )
        cases.sort(
            key=lambda item: (
                item.workflow_spec_digest,
                item.command_spec_digest,
                item.case_kind.value,
            )
        )
        self.operational_corpus = OperationalQualificationCorpusV2(
            validator_registry=self.domain_registry,
            acceptance_policy=self.acceptance_policy,
            workflow_specs=(self.workflow,),
            command_specs=(self.validator_command,),
            reproduction_only_checker_bindings={},
            cases=tuple(cases),
            timeout_control_executable_alias="verify",
            timeout_control_executable_digest=self.checker_digest,
            timeout_control_argv_template=("verify", "{timeout_driver}"),
            timeout_control_seconds=1,
            timeout_control_memory_bytes=64 * 1024 * 1024,
        ).with_digest()
        self.operational_corpus_bundle = OperationalQualificationCorpusBundleV2(
            corpus=self.operational_corpus,
            blobs=tuple(
                self.operational_blobs[digest]
                for digest in sorted(self.operational_blobs)
            ),
        )

    def _registry(self) -> LinuxVerifierVMCommandRegistry:
        qualification = mac_hosted_linux_vm_qualification_command_specs_v2(
            executable_alias="qualify",
            executor_policy=self.policy,
        )
        validation = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.VALIDATION,
            command=("verify", "proof.bin"),
            declared_environment={"LEAN_NUM_THREADS": "1"},
            validator_command_spec_digest=self.validator_command.digest,
        ).with_digest()
        timeout = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.QUALIFICATION_PROBE,
            command=("verify", "timeout_control.py"),
            declared_environment={},
        ).with_digest()
        commands = tuple(
            sorted(
                (*qualification, validation, timeout),
                key=lambda item: item.command_spec_digest,
            )
        )
        return LinuxVerifierVMCommandRegistry(commands=commands).with_digest()

    def _critical(
        self,
        *,
        role: str,
        path: str,
        digest: str,
        inode: int,
        size_bytes: int = 4096,
        executable: bool = True,
    ) -> CriticalToolchainFileV2:
        return CriticalToolchainFileV2(
            role=role,
            absolute_path=path,
            content_digest=digest,
            size_bytes=size_bytes,
            mode=0o500 if executable else 0o400,
            owner_uid=0,
            owner_gid=0,
            device=1,
            inode=inode,
            link_count=1,
            mtime_ns=3,
            ctime_ns=4,
            executable=executable,
        )

    def _environment(self) -> VerificationEnvironmentManifestV2:
        critical = tuple(
            sorted(
                (
                    self._critical(
                        role="qualification-probe",
                        path="/usr/lib/proofgraph/qualify",
                        digest=self.probe_digest,
                        inode=2,
                    ),
                    self._critical(
                        role="qualification-probe-driver",
                        path=MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
                        digest=sha256_digest(
                            mac_hosted_linux_vm_qualification_probe_driver_bytes_v2()
                        ),
                        inode=4,
                        size_bytes=len(
                            mac_hosted_linux_vm_qualification_probe_driver_bytes_v2()
                        ),
                        executable=False,
                    ),
                    self._critical(
                        role="checker",
                        path="/usr/lib/proofgraph/verify",
                        digest=self.checker_digest,
                        inode=3,
                    ),
                ),
                key=lambda item: item.role,
            )
        )
        return VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="aarch64",
            kernel_release="6.17.0-proofgraph",
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2Arm64.implementation_digest(),
            executor_configuration_digest=self.configuration_digest,
            coordinator_runtime_implementation_digest=guest_agent_implementation_digest(),
            toolchain_manifest_digest=critical_toolchain_manifest_digest(critical),
            critical_files=critical,
        ).with_digest()

    def _bootstrap(self) -> LinuxVerifierVMGuestBootstrap:
        return LinuxVerifierVMGuestBootstrap(
            architecture="aarch64",
            command_registry=self.registry,
            environment_manifest=self.environment,
            expected_executor_configuration_digest=self.configuration_digest,
            executable_bindings=(
                LinuxVerifierVMExecutableBootstrap(
                    alias="qualify",
                    path="/usr/lib/proofgraph/qualify",
                    digest=self.probe_digest,
                    runtime_read_paths=(MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,),
                ),
                LinuxVerifierVMExecutableBootstrap(
                    alias="verify",
                    path="/usr/lib/proofgraph/verify",
                    digest=self.checker_digest,
                    runtime_read_paths=(),
                ),
            ),
            system_read_paths=(),
            execution_roots=("/run/proofgraph",),
            scratch_root="/run/proofgraph",
            executor_policy=asdict(self.policy),
            guest_port=4050,
        ).with_digest()

    def _image(self) -> LinuxVerifierVMImageManifest:
        return LinuxVerifierVMImageManifest(
            host_operating_system="darwin",
            guest_operating_system="linux",
            linux_distribution="ubuntu",
            linux_release="26.04",
            kernel_release="6.17.0-proofgraph",
            host_architecture="arm64",
            architecture="aarch64",
            virtualization_backend=APPLE_VIRTUALIZATION_BACKEND,
            management_transport=VIRTIO_SOCKET_TRANSPORT,
            image_build_recipe_digest=_digest("image-recipe"),
            init_lifecycle_digest=_digest("init-lifecycle"),
            vm_runner_implementation_digest=_digest("swift-runner-source"),
            vm_runner_executable_digest=self.runner_digest,
            kernel_image_digest=self.kernel_digest,
            initial_ramdisk_digest=self.ramdisk_digest,
            root_filesystem_digest=self.rootfs_digest,
            guest_agent_implementation_digest=guest_agent_implementation_digest(),
            executor_implementation_digest=LocalExecutorV2Arm64.implementation_digest(),
            executor_configuration_digest=self.configuration_digest,
            runtime_manifest_digest=self.bootstrap.bootstrap_digest,
            environment_manifest_digest=self.environment.environment_manifest_digest,
            toolchain_manifest_digest=self.environment.toolchain_manifest_digest,
            command_registry_digest=self.registry.command_registry_digest,
            guest_port=self.bootstrap.guest_port,
            kernel_command_line="console=hvc0 panic=-1 ro rdinit=/init",
            virtual_cpu_count=2,
            memory_bytes=3 * 1024 * 1024 * 1024,
            scratch_disk_bytes=128 * 1024 * 1024,
            root_filesystem_read_only=True,
            disposable_scratch=True,
            network_device_present=False,
            directory_sharing_device_present=False,
            rosetta_enabled=False,
            snapshot_resume_enabled=False,
        ).with_digest()

    def _adapter(self) -> MacOSLinuxVerifierVMHostAdapter:
        return MacOSLinuxVerifierVMHostAdapter(
            self.image,
            paths=LinuxVerifierVMHostPaths(
                runner=self.runner_path,
                kernel=self.kernel_path,
                initial_ramdisk=self.ramdisk_path,
                root_filesystem=self.rootfs_path,
            ),
            temporary_parent=self.root,
        )

    def _profile(self) -> VerifierProfileV2:
        return VerifierProfileV2(
            profile_id="darwin-arm64-linux-vm-verifier",
            profile_version=1,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
            isolation_backend=MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=self.image.executor_implementation_digest,
            runner_implementation_digest=mac_hosted_linux_verifier_runtime_v2_implementation_digest(),
            critical_component_digests=tuple(
                sorted(
                    {
                        self.adapter.adapter_implementation_digest,
                        self.image.vm_runner_implementation_digest,
                        self.image.guest_agent_implementation_digest,
                        self.image.executor_implementation_digest,
                    }
                )
            ),
            toolchain_manifest_digest=self.image.toolchain_manifest_digest,
            checker_identity_digests=(self.checker_digest,),
            validator_registry_digest=self.domain_registry.digest,
            verification_policy_digest=self.acceptance_policy.digest,
            isolation_policy_digest=mac_hosted_linux_vm_isolation_policy_digest(
                self.image, self.bootstrap
            ),
            resource_policy_digest=mac_hosted_linux_vm_resource_policy_digest(
                self.image, self.bootstrap
            ),
            network_policy_digest=mac_hosted_linux_vm_network_policy_digest(self.image),
            required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        ).with_digest()

    def _command(self, envelope) -> LinuxVerifierVMCommandSpec:
        return next(
            item
            for item in self.registry.commands
            if item.command_spec_digest == envelope.command_spec_digest
        )

    def _boot_id(self, nonce: str) -> str:
        if self.behavior == "reuse-boot":
            return "01234567-89ab-cdef-0123-456789abcdef"
        value = nonce[-32:]
        return f"{value[:8]}-{value[8:12]}-{value[12:16]}-{value[16:20]}-{value[20:]}"

    def _response(self, envelope) -> bytes:
        if self.behavior == "malformed":
            return b'{"fabricated":true}'
        if self.behavior == "cached" and self.cached_response is not None:
            return self.cached_response
        self.response_count += 1
        command = self._command(envelope)
        operational_validator = command.validator_command_spec_digest is not None
        operational_timeout = command.command == ("verify", "timeout_control.py")
        probe_id = (
            command.command[5]
            if not operational_validator and not operational_timeout
            else "operational.validator"
            if operational_validator
            else "operational.timeout"
        )
        capability = self.capability
        if self.behavior == "nonenforceable":
            capability = replace(capability, enforceable=False)
        boot = LinuxVerifierVMBootEvidence(
            image_manifest_digest=envelope.image_manifest_digest,
            request_digest=envelope.request_digest,
            nonce=envelope.nonce,
            boot_id=self._boot_id(envelope.nonce),
            kernel_release=self.image.kernel_release,
            guest_agent_implementation_digest=self.image.guest_agent_implementation_digest,
        ).with_digest()
        status = VerifierVMExitStatus.SUCCEEDED
        exit_code = 0
        timed_out = False
        stdout = f"PASS:{probe_id}\n".encode("ascii")
        stderr = b""
        outputs: tuple[LinuxVerifierVMRetainedFile, ...] = ()
        if operational_validator:
            candidate = next(
                item.payload
                for item in envelope.inputs
                if item.relative_path == "proof.bin"
            )
            if candidate == b"malformed":
                stdout = b'{"malformed":true}'
            else:
                stdout = canonical_json_bytes(
                    {
                        "schema_version": 1,
                        "record_type": VALIDATOR_RESULT_RECORD_V2,
                        "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                        "subject_digest": self.subject_digest,
                        "stage": self.validator_command.stage,
                        "run_nonce": envelope.nonce,
                        "accepted": candidate == b"accept",
                    }
                ) + b"\n"
        elif operational_timeout:
            status = VerifierVMExitStatus.TIMED_OUT
            exit_code = -9
            timed_out = True
            stdout = b""
        elif probe_id == "semantic.success":
            outputs = (
                LinuxVerifierVMRetainedFile.from_payload(
                    "semantic.txt",
                    b"proofgraph-vm-qualification-semantic-output-v2\n",
                    executable=False,
                ),
            )
        elif probe_id == "verifier.process-failure":
            status = VerifierVMExitStatus.FAILED
            exit_code = 42
            stdout = b""
        elif probe_id == "resource.memory-budget":
            observed = envelope.run_request.memory_bytes
            if self.behavior == "wrong-memory-observation":
                observed += 1024 * 1024
            stdout = (
                f"PASS:{probe_id}:{observed}:{observed}:mmap-enomem\n"
            ).encode("ascii")
        elif probe_id == "resource.cpu-budget":
            observed = local_executor_v2_cpu_limit_seconds(
                envelope.run_request.timeout_seconds
            )
            if self.behavior == "wrong-cpu-observation":
                observed += 1
            stdout = (
                f"PASS:{probe_id}:{observed}:{observed}\n"
            ).encode("ascii")
        elif probe_id == "output.stdout-bound":
            status = VerifierVMExitStatus.INVALID_OUTPUT
            exit_code = -9
            stdout = b"x" * self.policy.max_stdout_bytes
        elif probe_id == "output.stderr-bound":
            status = VerifierVMExitStatus.INVALID_OUTPUT
            exit_code = -9
            stdout = b""
            stderr = b"x" * self.policy.max_stderr_bytes
        elif probe_id == "output.file-bound":
            outputs = (
                LinuxVerifierVMRetainedFile.from_payload(
                    "bounded.bin",
                    b"x" * self.policy.max_output_file_bytes,
                    executable=False,
                ),
            )
        elif probe_id == "resource.cpu-stress":
            if self.behavior == "cpu-wall-timeout":
                status = VerifierVMExitStatus.TIMED_OUT
                exit_code = -9
                timed_out = True
            elif self.behavior == "cpu-unrelated-signal":
                status = VerifierVMExitStatus.SIGNALED
                exit_code = -15
            else:
                status = VerifierVMExitStatus.SIGNALED
                exit_code = LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE
            stdout = b""
        elif probe_id == "resource.wall-time":
            status = VerifierVMExitStatus.TIMED_OUT
            exit_code = -9
            timed_out = True
            stdout = b""
        if self.behavior == "wrong-outcome" and probe_id == "semantic.success":
            stdout = b"PASS:wrong\n"
        capability_digest = _capability_evidence_digest(
            envelope=envelope,
            executor_implementation_digest=self.image.executor_implementation_digest,
            executor_configuration_digest=self.image.executor_configuration_digest,
            environment_manifest_digest=self.image.environment_manifest_digest,
            toolchain_manifest_digest=self.image.toolchain_manifest_digest,
            before=capability,
            after=capability,
        )
        result = ExecutionResult(
            exit_code=exit_code,
            exit_status=status.value,
            stdout=stdout,
            stderr=stderr,
            wall_time_seconds=0.125,
            timed_out=timed_out,
            peak_memory_bytes=None,
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            output_paths=(),
        )
        setup = LinuxVerifierVMSetupEvidence(
            image_manifest_digest=self.image.manifest_digest,
            request_digest=envelope.request_digest,
            envelope_digest=envelope.envelope_digest,
            nonce=envelope.nonce,
            command_registry_digest=self.registry.command_registry_digest,
            command_spec_digest=envelope.command_spec_digest,
            executor_implementation_digest=self.image.executor_implementation_digest,
            executor_configuration_digest=self.image.executor_configuration_digest,
            environment_manifest_digest=self.image.environment_manifest_digest,
            toolchain_manifest_digest=self.image.toolchain_manifest_digest,
            capability_evidence_digest=capability_digest,
            execution_result_digest=_execution_result_digest(result, outputs),
            execution_attempted=True,
            executor_reported_status=status,
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
        ).with_digest()
        response = LinuxVerifierVMGuestResponse(
            image_manifest_digest=self.image.manifest_digest,
            request_digest=envelope.request_digest,
            envelope_digest=envelope.envelope_digest,
            nonce=envelope.nonce,
            boot_evidence=boot,
            guest_agent_implementation_digest=self.image.guest_agent_implementation_digest,
            executor_implementation_digest=self.image.executor_implementation_digest,
            executor_configuration_digest=self.image.executor_configuration_digest,
            environment_manifest_digest=self.image.environment_manifest_digest,
            toolchain_manifest_digest=self.image.toolchain_manifest_digest,
            command_registry_digest=self.registry.command_registry_digest,
            command_spec_digest=envelope.command_spec_digest,
            capability_before=capability,
            capability_after=capability,
            capability_evidence_digest=capability_digest,
            setup_evidence=setup,
            exit_status=status,
            exit_code=exit_code,
            timed_out=timed_out,
            wall_time_seconds=0.125,
            peak_memory_bytes=None,
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            stdout_base64=_encode_base64(stdout),
            stdout_digest=sha256_digest(stdout),
            stdout_size=len(stdout),
            stderr_base64=_encode_base64(stderr),
            stderr_digest=sha256_digest(stderr),
            stderr_size=len(stderr),
            output_tree_digest=linux_verifier_vm_output_tree_digest(outputs),
            outputs=outputs,
        ).with_digest()
        payload = response.to_bytes()
        if self.behavior == "cached":
            self.cached_response = payload
        if self.behavior == "drift-image" and probe_id == "semantic.success":
            self.runner_path.chmod(0o700)
            self.runner_path.write_bytes(b"drifted runner")
        return payload

    def _run(
        self,
        *,
        memory_bytes: int = 256 * 1024 * 1024,
        require_live_lifecycle: bool = False,
    ):
        with mock.patch.object(
            MacOSLinuxVerifierVMHostAdapter,
            "run_envelope",
            autospec=True,
            side_effect=lambda _adapter, envelope: self._response(envelope),
        ):
            with mock.patch(
                "proofgraph.verification_operational_qualification_v2."
                "_require_exact_mac_operational_adapter",
                return_value=self.adapter,
            ):
                try:
                    operational_bundle = (
                        run_mac_hosted_linux_vm_operational_qualification_v2(
                            corpus_bundle=self.operational_corpus_bundle,
                            profile=self.profile,
                            host_adapter=self.adapter,
                            guest_bootstrap=self.bootstrap,
                        )
                    )
                except OperationalQualificationV2Error as exc:
                    raise MacHostedLinuxVMQualificationV2Error(str(exc)) from exc
            self.response_count = 0
            return run_mac_hosted_linux_vm_qualification_v2(
                profile=self.profile,
                host_adapter=self.adapter,
                guest_bootstrap=self.bootstrap,
                operational_qualification_bundle=operational_bundle,
                qualification_probe_alias="qualify",
                memory_bytes=memory_bytes,
                require_live_lifecycle=require_live_lifecycle,
            )

    def _rebind_retained_probe_request(
        self,
        bundle: MacHostedLinuxVMQualificationBundleV2,
        **request_changes: object,
    ) -> MacHostedLinuxVMQualificationBundleV2:
        """Build a fully rehashed but semantically substituted transcript."""

        target = next(
            item for item in bundle.probe_evidence
            if item.probe_id == "semantic.success"
        )
        blob_map = {item.payload_digest: item for item in bundle.blobs}
        envelope = LinuxVerifierVMRequestEnvelope.from_bytes(
            blob_map[target.request_envelope_blob_digest].payload
        )
        response = LinuxVerifierVMGuestResponse.from_bytes(
            blob_map[target.response_blob_digest].payload
        )
        request = replace(
            envelope.run_request,
            request_digest="",
            **request_changes,
        ).with_digest()
        rebound_envelope = LinuxVerifierVMRequestEnvelope.bind(
            envelope.image_manifest,
            request,
            envelope.inputs,
        )
        rebound_boot = replace(
            response.boot_evidence,
            boot_evidence_digest="",
            request_digest=rebound_envelope.request_digest,
        ).with_digest()
        capability_digest = _capability_evidence_digest(
            envelope=rebound_envelope,
            executor_implementation_digest=response.executor_implementation_digest,
            executor_configuration_digest=response.executor_configuration_digest,
            environment_manifest_digest=response.environment_manifest_digest,
            toolchain_manifest_digest=response.toolchain_manifest_digest,
            before=response.capability_before,
            after=response.capability_after,
        )
        rebound_setup = replace(
            response.setup_evidence,
            setup_evidence_digest="",
            request_digest=rebound_envelope.request_digest,
            envelope_digest=rebound_envelope.envelope_digest,
            capability_evidence_digest=capability_digest,
        ).with_digest()
        rebound_response = replace(
            response,
            response_digest="",
            request_digest=rebound_envelope.request_digest,
            envelope_digest=rebound_envelope.envelope_digest,
            boot_evidence=rebound_boot,
            capability_evidence_digest=capability_digest,
            setup_evidence=rebound_setup,
        ).with_digest()
        rebound_envelope_blob = QualificationEvidenceBlobV2.capture(
            rebound_envelope.to_bytes()
        )
        rebound_response_blob = QualificationEvidenceBlobV2.capture(
            rebound_response.to_bytes()
        )
        rebound_target = replace(
            target,
            evidence_digest="",
            request_envelope_digest=rebound_envelope.envelope_digest,
            request_envelope_blob_digest=rebound_envelope_blob.payload_digest,
            response_digest=rebound_response.response_digest,
            response_blob_digest=rebound_response_blob.payload_digest,
            boot_evidence_digest=rebound_boot.boot_evidence_digest,
            retained_blob_digests=tuple(
                sorted(
                    (
                        rebound_envelope_blob.payload_digest,
                        rebound_response_blob.payload_digest,
                    )
                )
            ),
        ).with_digest()
        direct = tuple(
            rebound_target if item is target else item
            for item in bundle.probe_evidence
        )
        report = replace(
            bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*direct, *bundle.structural_evidence)
                )
            ),
            capability_evidence=_capability_index(
                direct,
                bundle.structural_evidence,
            ),
        ).with_digest()
        del blob_map[target.request_envelope_blob_digest]
        del blob_map[target.response_blob_digest]
        blob_map[rebound_envelope_blob.payload_digest] = rebound_envelope_blob
        blob_map[rebound_response_blob.payload_digest] = rebound_response_blob
        return MacHostedLinuxVMQualificationBundleV2(
            report=report,
            probe_evidence=direct,
            structural_evidence=bundle.structural_evidence,
            blobs=tuple(sorted(blob_map.values(), key=lambda item: item.payload_digest)),
        )

    def _rebind_retained_cpu_signal(
        self,
        bundle: MacHostedLinuxVMQualificationBundleV2,
        *,
        exit_code: int,
    ) -> MacHostedLinuxVMQualificationBundleV2:
        """Fully rehash a retained CPU response with a substituted signal."""

        target = next(
            item
            for item in bundle.probe_evidence
            if item.probe_id == "resource.cpu-stress"
        )
        blob_map = {item.payload_digest: item for item in bundle.blobs}
        response = LinuxVerifierVMGuestResponse.from_bytes(
            blob_map[target.response_blob_digest].payload
        )
        result = ExecutionResult(
            exit_code=exit_code,
            exit_status=VerifierVMExitStatus.SIGNALED.value,
            stdout=response.stdout,
            stderr=response.stderr,
            wall_time_seconds=response.wall_time_seconds,
            timed_out=False,
            peak_memory_bytes=response.peak_memory_bytes,
            isolation_backend=response.isolation_backend,
            output_paths=(),
        )
        rebound_setup = replace(
            response.setup_evidence,
            setup_evidence_digest="",
            execution_result_digest=_execution_result_digest(
                result,
                response.outputs,
            ),
            executor_reported_status=VerifierVMExitStatus.SIGNALED,
        ).with_digest()
        rebound_response = replace(
            response,
            response_digest="",
            setup_evidence=rebound_setup,
            exit_status=VerifierVMExitStatus.SIGNALED,
            exit_code=exit_code,
            timed_out=False,
        ).with_digest()
        rebound_response_blob = QualificationEvidenceBlobV2.capture(
            rebound_response.to_bytes()
        )
        rebound_target = replace(
            target,
            evidence_digest="",
            response_digest=rebound_response.response_digest,
            response_blob_digest=rebound_response_blob.payload_digest,
            retained_blob_digests=tuple(
                sorted(
                    (
                        target.request_envelope_blob_digest,
                        rebound_response_blob.payload_digest,
                    )
                )
            ),
        ).with_digest()
        direct = tuple(
            rebound_target if item is target else item
            for item in bundle.probe_evidence
        )
        report = replace(
            bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*direct, *bundle.structural_evidence)
                )
            ),
            capability_evidence=_capability_index(
                direct,
                bundle.structural_evidence,
            ),
        ).with_digest()
        del blob_map[target.response_blob_digest]
        blob_map[rebound_response_blob.payload_digest] = rebound_response_blob
        return MacHostedLinuxVMQualificationBundleV2(
            report=report,
            probe_evidence=direct,
            structural_evidence=bundle.structural_evidence,
            blobs=tuple(
                sorted(blob_map.values(), key=lambda item: item.payload_digest)
            ),
        )

    def test_success_retains_complete_authority_inert_baseline(self) -> None:
        bundle = self._run()
        report = require_harness_issued_mac_hosted_linux_vm_qualification_bundle_v2(bundle)
        self.assertEqual(len(bundle.probe_evidence), 21)
        self.assertEqual(len(bundle.structural_evidence), 4)
        self.assertEqual(report.verified_capabilities, BASELINE_VERIFIER_CAPABILITIES)
        probe_ids = tuple(item.probe_id for item in bundle.probe_evidence)
        self.assertEqual(
            probe_ids.index("signal.external-process"),
            probe_ids.index("process.child-denied") + 1,
        )
        self.assertIs(report.operating_system, VerifierOperatingSystem.DARWIN)
        self.assertEqual(report.architecture, "arm64")
        self.assertEqual(report.authority_effect, "none")
        self.assertFalse(report.qualification_created)
        self.assertIsNone(report.lifecycle_report_digest)
        self.assertNotIn(
            "lifecycle_report_digest",
            report.qualification_record_fields(),
        )
        self.assertEqual(
            report.qualification_record_fields()["environment_manifest_digest"],
            self.image.environment_manifest_digest,
        )
        self.assertEqual(self.response_count, 21)

    def test_mocked_host_transport_cannot_issue_operational_vm_evidence(self) -> None:
        with mock.patch.object(
            MacOSLinuxVerifierVMHostAdapter,
            "run_envelope",
            autospec=True,
            side_effect=lambda _adapter, envelope: self._response(envelope),
        ):
            with self.assertRaisesRegex(
                OperationalQualificationV2Error,
                "exact live VM host adapter",
            ):
                run_mac_hosted_linux_vm_operational_qualification_v2(
                    corpus_bundle=self.operational_corpus_bundle,
                    profile=self.profile,
                    host_adapter=self.adapter,
                    guest_bootstrap=self.bootstrap,
                )
    def test_mocked_adapter_cannot_claim_live_lifecycle(self) -> None:
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error,
            "exact unpatched host adapter",
        ):
            self._run(require_live_lifecycle=True)

    def test_capability_index_distinguishes_direct_and_structural(self) -> None:
        bundle = self._run()
        report = bundle.report
        indexed = {item.capability: item for item in report.capability_evidence}
        self.assertTrue(indexed["resource.wall-time-enforced"].direct_evidence_digests)
        self.assertTrue(
            indexed[
                "resource.declared-memory-budget-enforced"
            ].direct_evidence_digests
        )
        self.assertFalse(
            indexed[
                "resource.declared-memory-budget-enforced"
            ].structural_evidence_digests
        )
        self.assertTrue(
            indexed["signal.external-process-denied"].direct_evidence_digests
        )
        self.assertFalse(
            indexed["signal.external-process-denied"].structural_evidence_digests
        )
        self.assertTrue(indexed["resource.cpu-time-enforced"].direct_evidence_digests)
        self.assertFalse(indexed["resource.cpu-time-enforced"].structural_evidence_digests)
        cpu_stress = next(
            item for item in bundle.probe_evidence
            if item.probe_id == "resource.cpu-stress"
        )
        cpu_budget = next(
            item for item in bundle.probe_evidence
            if item.probe_id == "resource.cpu-budget"
        )
        self.assertEqual(
            indexed["resource.cpu-time-enforced"].direct_evidence_digests,
            (cpu_stress.evidence_digest,),
        )
        self.assertNotIn(
            cpu_budget.evidence_digest,
            indexed["resource.cpu-time-enforced"].direct_evidence_digests,
        )
        self.assertTrue(indexed["checker.initial-executable-exact-identity"].structural_evidence_digests)

    def test_locked_probe_specs_are_qualification_stage_only(self) -> None:
        driver = mac_hosted_linux_vm_qualification_probe_driver_bytes_v2()
        compile(
            driver,
            MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
            "exec",
        )
        source = driver.decode("utf-8")
        self.assertIn("libc.bind(-1, None, 0)", source)
        self.assertIn("libc.connect(-1, None, 0)", source)
        self.assertIn('clone_numbers = {"x86_64": 56, "aarch64": 220}', source)
        self.assertIn("ctypes.c_long(435)", source)
        self.assertIn("child_pid = os.fork()", source)
        self.assertIn("child_pid = os.posix_spawn(", source)
        self.assertNotIn("libc.vfork(", source)
        self.assertNotIn("os.vfork(", source)
        self.assertIn("os.kill(os.getppid(), 0)", source)
        self.assertIn(
            'raw = os.environ.get("PROOFGRAPH_DESCRIPTOR_PROBE_FD", "")',
            source,
        )
        self.assertIn("inherited_probe < expected_limit + 1", source)
        self.assertIn("lambda: os.fstat(inherited_probe)", source)
        self.assertIn("oversized = hard + page_size", source)
        self.assertIn("0x02 | 0x20 | 0x4000", source)
        self.assertIn("observed_errno != errno.ENOMEM", source)
        specs = mac_hosted_linux_vm_qualification_command_specs_v2(
            executable_alias="qualify", executor_policy=self.policy
        )
        self.assertEqual(len(specs), 21)
        self.assertTrue(all(item.stage is VerifierVMRunStage.QUALIFICATION_PROBE for item in specs))
        self.assertTrue(all(item.command[0] == "qualify" for item in specs))
        self.assertIn(
            MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
            specs[0].command,
        )
        signal_spec = next(
            item for item in specs if "signal.external-process" in item.command
        )
        self.assertEqual(signal_spec.stage, VerifierVMRunStage.QUALIFICATION_PROBE)
        probe_specs = {item.probe_id: item for item in _probe_specs(self.policy)}
        cpu_stress = probe_specs["resource.cpu-stress"]
        wall_time = probe_specs["resource.wall-time"]
        self.assertEqual(cpu_stress.timeout_seconds, 3)
        self.assertEqual(
            local_executor_v2_cpu_limit_seconds(cpu_stress.timeout_seconds),
            1,
        )
        self.assertEqual(wall_time.timeout_seconds, 2)

    def test_locked_descriptor_probe_detects_a_leaked_dynamic_high_fd(self) -> None:
        driver = self.root / "vm_descriptor_probe_driver.py"
        driver.write_bytes(mac_hosted_linux_vm_qualification_probe_driver_bytes_v2())
        source_read, source_write = os.pipe()
        os.set_inheritable(source_read, False)
        os.set_inheritable(source_write, False)
        inherited = -1
        try:
            inherited = fcntl.fcntl(
                source_read,
                getattr(fcntl, "F_DUPFD_CLOEXEC", fcntl.F_DUPFD),
                64,
            )
            os.set_inheritable(inherited, False)
            environment = dict(os.environ)
            environment["PROOFGRAPH_DESCRIPTOR_PROBE_FD"] = str(inherited)
            wrapper = (
                "import os,resource,sys;"
                "limit=int(sys.argv[1]);"
                "resource.setrlimit(resource.RLIMIT_NOFILE,(limit,limit));"
                "os.execve(sys.executable,(sys.executable,'-I','-S','-B',"
                "*sys.argv[2:]),os.environ)"
            )
            command = (
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                wrapper,
                "32",
                driver.as_posix(),
                MAC_VM_QUALIFICATION_COMMAND_MARKER,
                "descriptors.inherited-closed",
                "32",
            )
            closed = subprocess.run(
                command,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                check=False,
            )
            self.assertEqual(closed.returncode, 0, closed.stderr)
            self.assertEqual(
                closed.stdout,
                b"PASS:descriptors.inherited-closed\n",
            )

            leaked = subprocess.run(
                command,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                pass_fds=(inherited,),
                check=False,
            )
            self.assertNotEqual(leaked.returncode, 0)
            self.assertIn(
                b"EXPECTED-ERRNO-MISSING:descriptors.high-sentinel",
                leaked.stderr,
            )
        finally:
            for descriptor in (inherited, source_write, source_read):
                if descriptor >= 0:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass

    def test_cpu_stress_requires_a_three_second_policy_window(self) -> None:
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error,
            "three-second CPU stress",
        ):
            mac_hosted_linux_vm_qualification_command_specs_v2(
                executable_alias="qualify",
                executor_policy=replace(self.policy, max_timeout_seconds=2),
            )

    def test_fixed_probe_driver_must_be_in_runtime_read_closure(self) -> None:
        bindings = tuple(
            replace(item, runtime_read_paths=()) if item.alias == "qualify" else item
            for item in self.bootstrap.executable_bindings
        )
        self.bootstrap = replace(
            self.bootstrap,
            executable_bindings=bindings,
        ).with_digest()
        self.image = replace(
            self.image,
            runtime_manifest_digest=self.bootstrap.bootstrap_digest,
        ).with_digest()
        self.adapter = self._adapter()
        self.profile = self._profile()
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "driver"):
            self._run()

    def test_profile_must_truthfully_name_darwin_host(self) -> None:
        bad = replace(
            self.profile,
            operating_system=VerifierOperatingSystem.LINUX,
            architecture="aarch64",
        ).with_digest()
        self.profile = bad
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "exact Mac verifier profile"):
            self._run()

    def test_profile_retains_distinct_domain_registry_and_excludes_probe_tool(
        self,
    ) -> None:
        self.assertNotEqual(
            self.profile.validator_registry_digest,
            self.registry.command_registry_digest,
        )
        self.assertEqual(
            self.profile.validator_registry_digest,
            self.domain_registry.digest,
        )
        self.assertEqual(
            self.profile.checker_identity_digests,
            (self.checker_digest,),
        )
        self.assertNotIn(
            self.probe_digest,
            self.profile.checker_identity_digests,
        )
        self.assertEqual(self._run().report.profile_digest, self.profile.profile_digest)

    def test_qualification_probe_binding_cannot_enter_domain_checker_identities(
        self,
    ) -> None:
        self.profile = replace(
            self.profile,
            checker_identity_digests=tuple(
                sorted((self.probe_digest, self.checker_digest))
            ),
        ).with_digest()
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error,
            "checker partition",
        ):
            self._run()

    def test_vm_command_registry_substitution_fails_before_launch(self) -> None:
        commands = tuple(
            item
            for item in self.registry.commands
            if not (
                item.stage is VerifierVMRunStage.QUALIFICATION_PROBE
                and len(item.command) > 5
                and item.command[5] == "resource.wall-time"
            )
        )
        registry = LinuxVerifierVMCommandRegistry(commands=commands).with_digest()
        self.registry = registry
        self.bootstrap = replace(self.bootstrap, command_registry=registry).with_digest()
        self.image = replace(
            self.image,
            runtime_manifest_digest=self.bootstrap.bootstrap_digest,
            command_registry_digest=registry.command_registry_digest,
        ).with_digest()
        self.adapter = self._adapter()
        self.profile = self._profile()
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "registry differs"):
            self._run()
        self.assertEqual(self.response_count, 0)

    def test_malformed_fabricated_response_fails_closed(self) -> None:
        self.behavior = "malformed"
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "malformed response"):
            self._run()

    def test_cached_response_replay_fails_closed(self) -> None:
        self.behavior = "cached"
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "malformed response"):
            self._run()

    def test_reused_boot_identity_fails_closed(self) -> None:
        self.behavior = "reuse-boot"
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "nonce or guest boot identity"):
            self._run()

    def test_nonenforceable_guest_snapshot_fails_closed(self) -> None:
        self.behavior = "nonenforceable"
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "capability facts"):
            self._run()

    def test_wrong_direct_outcome_fails_closed(self) -> None:
        self.behavior = "wrong-outcome"
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "direct outcome"):
            self._run()

    def test_wrong_memory_budget_observation_fails_closed(self) -> None:
        self.behavior = "wrong-memory-observation"
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error, "direct outcome"
        ):
            self._run()

    def test_wrong_cpu_budget_observation_fails_closed(self) -> None:
        self.behavior = "wrong-cpu-observation"
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error, "direct outcome"
        ):
            self._run()

    def test_cpu_wall_timeout_cannot_count_as_cpu_enforcement(self) -> None:
        self.behavior = "cpu-wall-timeout"
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error, "bounded outcome"
        ):
            self._run()

    def test_unrelated_signal_cannot_count_as_cpu_enforcement(self) -> None:
        self.behavior = "cpu-unrelated-signal"
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error, "bounded outcome"
        ):
            self._run()

    def test_qualification_rejects_target_memory_above_guest_reserve_ceiling(
        self,
    ) -> None:
        target_ceiling = 256 * 1024 * 1024
        self.image = replace(
            self.image,
            manifest_digest="",
            memory_bytes=(
                MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES + target_ceiling
            ),
        ).with_digest()
        self.adapter = self._adapter()
        self.profile = self._profile()

        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error,
            "qualification memory is outside",
        ):
            self._run(memory_bytes=target_ceiling + 1024 * 1024)
        self.assertEqual(self.response_count, 0)

    def test_qualification_accepts_exact_guest_reserve_ceiling(self) -> None:
        target_ceiling = 256 * 1024 * 1024
        self.image = replace(
            self.image,
            manifest_digest="",
            memory_bytes=(
                MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES + target_ceiling
            ),
        ).with_digest()
        self.adapter = self._adapter()
        self.profile = self._profile()

        bundle = self._run(memory_bytes=target_ceiling)

        self.assertEqual(bundle.report.verified_capabilities, BASELINE_VERIFIER_CAPABILITIES)
        self.assertEqual(self.response_count, 21)

    def test_host_image_drift_fails_closed(self) -> None:
        self.behavior = "drift-image"
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "drifted"):
            self._run()

    def test_review_accepts_content_but_copy_lacks_harness_issuance(self) -> None:
        bundle = self._run()
        copied = MacHostedLinuxVMQualificationBundleV2(
            report=bundle.report,
            probe_evidence=bundle.probe_evidence,
            structural_evidence=bundle.structural_evidence,
            blobs=bundle.blobs,
        )
        self.assertEqual(
            review_mac_hosted_linux_vm_qualification_bundle_v2(copied),
            bundle.report,
        )
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "not identity-sealed"):
            require_harness_issued_mac_hosted_linux_vm_qualification_bundle_v2(copied)

    def test_review_rejects_missing_retained_blob(self) -> None:
        bundle = self._run()
        forged = MacHostedLinuxVMQualificationBundleV2(
            report=bundle.report,
            probe_evidence=bundle.probe_evidence,
            structural_evidence=bundle.structural_evidence,
            blobs=bundle.blobs[:-1],
        )
        with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "blob set"):
            review_mac_hosted_linux_vm_qualification_bundle_v2(forged)

    def test_review_rejects_rehashed_probe_resource_contract_substitution(self) -> None:
        bundle = self._run()
        cases = {
            "timeout": {"timeout_seconds": 11},
            "processes": {"process_limit": 2},
            "stdout": {"max_stdout_bytes": self.policy.max_stdout_bytes - 1},
            "stderr": {"max_stderr_bytes": self.policy.max_stderr_bytes - 1},
            "file": {"max_output_file_bytes": self.policy.max_output_file_bytes - 1},
            "aggregate": {
                "max_aggregate_output_bytes": self.policy.max_aggregate_output_bytes - 1
            },
            "files": {"max_output_files": self.policy.max_output_entries - 1},
            "memory": {"memory_bytes": 257 * 1024 * 1024},
        }
        for label, changes in cases.items():
            with self.subTest(resource=label), self.assertRaises(
                MacHostedLinuxVMQualificationV2Error
            ):
                review_mac_hosted_linux_vm_qualification_bundle_v2(
                    self._rebind_retained_probe_request(bundle, **changes)
                )

    def test_review_rejects_rehashed_unrelated_cpu_signal(self) -> None:
        bundle = self._run()
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error,
            "bounded outcome",
        ):
            review_mac_hosted_linux_vm_qualification_bundle_v2(
                self._rebind_retained_cpu_signal(bundle, exit_code=-15)
            )

    def test_direct_evidence_rejects_unrelated_retained_bytes(self) -> None:
        bundle = self._run()
        direct = bundle.probe_evidence[0]
        with self.assertRaisesRegex(
            SchemaValidationError,
            "exactly its request and response",
        ):
            replace(
                direct,
                retained_blob_digests=tuple(
                    sorted((*direct.retained_blob_digests, _digest("unrelated")))
                ),
            )

    def test_review_rederives_fixed_structural_observation(self) -> None:
        bundle = self._run()
        target = next(
            item
            for item in bundle.structural_evidence
            if item.structural_id == "checker.exact-binding"
        )
        original_blob = next(
            item
            for item in bundle.blobs
            if item.payload_digest == target.observation_blob_digest
        )
        forged_observation = json.loads(original_blob.payload)
        forged_observation["invariant"] = "fabricated-structural-claim"
        forged_blob = QualificationEvidenceBlobV2.capture(
            canonical_json_bytes(forged_observation)
        )
        forged_target = replace(
            target,
            evidence_digest="",
            observation_blob_digest=forged_blob.payload_digest,
            retained_blob_digests=(forged_blob.payload_digest,),
        ).with_digest()
        structural = tuple(
            forged_target if item is target else item
            for item in bundle.structural_evidence
        )
        report = replace(
            bundle.report,
            report_digest="",
            evidence_digests=tuple(
                sorted(
                    item.evidence_digest
                    for item in (*bundle.probe_evidence, *structural)
                )
            ),
            capability_evidence=_capability_index(bundle.probe_evidence, structural),
        ).with_digest()
        blobs = tuple(
            forged_blob if item is original_blob else item for item in bundle.blobs
        )
        forged = MacHostedLinuxVMQualificationBundleV2(
            report=report,
            probe_evidence=bundle.probe_evidence,
            structural_evidence=structural,
            blobs=blobs,
        )
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error,
            "cannot be re-derived",
        ):
            review_mac_hosted_linux_vm_qualification_bundle_v2(forged)

    def test_duplicate_nonce_generation_fails_closed(self) -> None:
        with mock.patch(
            "proofgraph.verification_vm_qualification_v2.secrets.token_hex",
            return_value="01" * 32,
        ):
            with self.assertRaisesRegex(MacHostedLinuxVMQualificationV2Error, "nonce or guest boot identity"):
                self._run()


if __name__ == "__main__":
    unittest.main()
