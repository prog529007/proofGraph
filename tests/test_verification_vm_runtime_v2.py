from __future__ import annotations

import copy
from dataclasses import asdict, replace
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.bundle import (
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    build_bundle,
    verify_bundle,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import LocalExecutorV2Arm64, LocalExecutorV2Policy
from proofgraph.interfaces import ExecutionResult
from proofgraph.models import (
    AcceptancePolicy,
    ClaimStatus,
    ClosureRouteSubject,
    NativeDecidePolicy,
    ReproducerEntry,
    ReproductionLevel,
    ScopeRef,
    TrustClassification,
    ValidatorRegistry,
)
from proofgraph.reproduction_v2 import BundleCommandV2, ReproductionOutputSpecV2
from proofgraph.reproduction_v3 import (
    REPRODUCTION_V3_ARTIFACT_PREFIX,
    REPRODUCTION_V3_BUNDLE_INPUT_PATH,
    REPRODUCTION_V3_COMMAND_PROVENANCE_KEY,
    REPRODUCTION_V3_REQUEST_INPUT_PATH,
    REPRODUCTION_V3_RESULT_OUTPUT_PATH,
    REPRODUCTION_V3_STAGE,
    REPRODUCTION_V3_STDERR_OUTPUT_PATH,
    REPRODUCTION_V3_STDOUT_OUTPUT_PATH,
    ReproductionExecutionErrorV3,
    canonical_reproduction_request_v3,
    canonical_reproduction_result_v3,
    issue_reproduction_v3,
    replay_and_resolve_v3,
    reproduction_v3_issuer_implementation_digest,
    reproduction_v3_runtime_command,
    require_reproduction_v3_eligible,
)
from proofgraph.verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    ActiveVerifierV2,
    VerifierActivationV2,
    VerifierApprovalV2,
    VerifierAssuranceTier,
    VerifierAuthorityError,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
)
from proofgraph.verification_deployment_v2 import (
    compose_mac_hosted_linux_vm_verifier_candidate_v2,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verification_execution_v2 import _run_binding
from proofgraph.verification_execution_v2 import (
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalSemanticOutcomeV2,
    export_operational_qualification_archive_v2,
    run_mac_hosted_linux_vm_operational_qualification_v2,
)
from proofgraph.verification_runtime_v2 import (
    MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
    _ISSUED_RAW_EXECUTIONS,
    _issue_mac_hosted_linux_vm_raw_execution_v2,
    local_executor_v2_interface_digest,
    require_runtime_issued_raw_execution,
)
from proofgraph.verification_vm_runtime_v2 import (
    MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
    MacHostedLinuxVMExecutionV2,
    MacHostedLinuxVerifierRuntimeV2,
    MacHostedLinuxVerifierRuntimeV2Error,
    mac_hosted_linux_verifier_runtime_v2_implementation_digest,
    mac_hosted_linux_vm_capability_report_digest,
    mac_hosted_linux_vm_isolation_policy_digest,
    mac_hosted_linux_vm_network_policy_digest,
    mac_hosted_linux_vm_resource_policy_digest,
    require_mac_hosted_linux_vm_execution_v2,
)
from proofgraph.verification_vm_qualification_v2 import (
    MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
    mac_hosted_linux_vm_qualification_command_specs_v2,
    mac_hosted_linux_vm_qualification_probe_driver_bytes_v2,
)
from proofgraph.verifier_vm import (
    APPLE_VIRTUALIZATION_BACKEND,
    MAX_VM_PROTOCOL_RESPONSE_BYTES,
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
from tests.verification_deployment_review_v2_fixtures import (
    fixture_policy_and_registry,
    fixture_operational_contract_v2,
    make_fixture_operational_corpus_bundle_v2,
    make_exact_vm_build_review_bundle_v2,
    make_qualification_for_review_v2,
    make_reviewed_mac_deployment_v2,
    register_fixture_mac_operational_archive_v2,
)
from tests.verification_authority_state_v2_fixtures import (
    make_authority_state_store_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class MacVerifierRuntimeImplementationIdentityTests(unittest.TestCase):
    def test_digest_covers_every_direct_semantic_source(self) -> None:
        names = {
            "canonical.py",
            "errors.py",
            "executor_v2.py",
            "interfaces.py",
            "models.py",
            "verification_authority.py",
            "verification_environment_v2.py",
            "verification_runtime_v2.py",
            "verification_vm_runtime_v2.py",
            "verifier_vm.py",
            "verifier_vm_protocol.py",
            "verifier_vm_runner.py",
        }

        def identity(name: str, changed: str | None = None) -> str:
            return _digest(name + ("-changed" if name == changed else ""))

        with mock.patch(
            "proofgraph.verification_vm_runtime_v2._implementation_source_digest",
            side_effect=identity,
        ) as source_digest:
            baseline = mac_hosted_linux_verifier_runtime_v2_implementation_digest()
        self.assertEqual(
            {call.args[0] for call in source_digest.call_args_list},
            names,
        )
        for name in names:
            with self.subTest(source=name), mock.patch(
                "proofgraph.verification_vm_runtime_v2._implementation_source_digest",
                side_effect=lambda item, changed=name: identity(item, changed),
            ):
                self.assertNotEqual(
                    mac_hosted_linux_verifier_runtime_v2_implementation_digest(),
                    baseline,
                )


def _write(path: Path, payload: bytes, *, executable: bool = False) -> str:
    path.write_bytes(payload)
    path.chmod(0o500 if executable else 0o600)
    return sha256_digest(payload)


class MacHostedLinuxVerifierRuntimeV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pg-mac-vm-authority-")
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
        self.observe_host = self.host_patch.start()
        self.configuration_digest = _digest("guest-executor-configuration")
        self.checker_digest = _digest("checker-bytes")
        self.qualification_probe_digest = _digest("qualification-probe-python")
        self.qualification_driver_digest = sha256_digest(
            mac_hosted_linux_vm_qualification_probe_driver_bytes_v2()
        )
        (
            self.acceptance_policy,
            self.validator_registry,
            self.operational_corpus_bundle,
        ) = fixture_operational_contract_v2(
            executable_alias="verify",
            executable_digest=self.checker_digest,
            case_namespace=f"mac-runtime:{self.id()}",
        )
        self.response_behavior = "success"
        self.last_envelope = None
        self.response_stdout = b"verified\n"
        self.response_stderr = b""
        self.response_outputs = (
            LinuxVerifierVMRetainedFile.from_payload(
                "result.json",
                b'{"accepted":true}',
                executable=False,
            ),
        )
        self.cached_response: bytes | None = None
        self.boot_id = "01234567-89ab-cdef-0123-456789abcdef"
        self.registry = self._registry()
        self.environment = self._environment()
        self.bootstrap = self._bootstrap(self.environment)
        self.image = self._image(self.bootstrap, self.environment)
        self.adapter = self._adapter(self.image)
        self.runtime = MacHostedLinuxVerifierRuntimeV2(
            host_adapter=self.adapter,
            guest_bootstrap=self.bootstrap,
        )
        self.command = next(
            command
            for command in self.registry.commands
            if command.stage is VerifierVMRunStage.VALIDATION
        )
        self.run_configuration = self.runtime.run_configuration_for(
            command_spec_digest=self.command.command_spec_digest,
            vm_stage=VerifierVMRunStage.VALIDATION,
            timeout_seconds=10,
            memory_bytes=512 * 1024 * 1024,
        )
        self.capability = self._capability()
        self.active = self._active()
        self.nonce_value = 1
        self.nonce_patch = mock.patch(
            "proofgraph.verification_vm_runtime_v2.secrets.token_hex",
            side_effect=self._nonce,
        )
        self.nonce_patch.start()

    def tearDown(self) -> None:
        self.nonce_patch.stop()
        self.host_patch.stop()
        self.temporary.cleanup()

    def _nonce(self, size: int) -> str:
        self.assertEqual(size, 32)
        value = f"{self.nonce_value:064x}"
        self.nonce_value += 1
        return value

    def _registry(self) -> LinuxVerifierVMCommandRegistry:
        validator = self.operational_corpus_bundle.corpus.command_specs[0]
        command = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.VALIDATION,
            command=("verify", validator.input_layout["candidate"]),
            declared_environment=dict(validator.environment),
            validator_command_spec_digest=validator.digest,
        ).with_digest()
        qualification = mac_hosted_linux_vm_qualification_command_specs_v2(
            executable_alias="qualify",
            executor_policy=LocalExecutorV2Policy(),
        )
        timeout = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.QUALIFICATION_PROBE,
            command=("verify", "timeout_control.py"),
            declared_environment={},
        ).with_digest()
        return LinuxVerifierVMCommandRegistry(
            commands=tuple(
                sorted(
                    (command, timeout, *qualification),
                    key=lambda item: item.command_spec_digest,
                )
            )
        ).with_digest()

    def _environment(self, *, kernel_release: str = "6.17.0-proofgraph"):
        critical = tuple(
            sorted(
                (
                    CriticalToolchainFileV2(
                        role="checker",
                        absolute_path="/usr/lib/proofgraph/checker",
                        content_digest=self.checker_digest,
                        size_bytes=4096,
                        mode=0o500,
                        owner_uid=0,
                        owner_gid=0,
                        device=1,
                        inode=2,
                        link_count=1,
                        mtime_ns=3,
                        ctime_ns=4,
                        executable=True,
                    ),
                    CriticalToolchainFileV2(
                        role="qualification-launcher",
                        absolute_path="/usr/lib/proofgraph/qualify",
                        content_digest=self.qualification_probe_digest,
                        size_bytes=4096,
                        mode=0o500,
                        owner_uid=0,
                        owner_gid=0,
                        device=1,
                        inode=3,
                        link_count=1,
                        mtime_ns=3,
                        ctime_ns=4,
                        executable=True,
                    ),
                    CriticalToolchainFileV2(
                        role="qualification-probe-driver",
                        absolute_path=MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
                        content_digest=self.qualification_driver_digest,
                        size_bytes=len(
                            mac_hosted_linux_vm_qualification_probe_driver_bytes_v2()
                        ),
                        mode=0o400,
                        owner_uid=0,
                        owner_gid=0,
                        device=1,
                        inode=4,
                        link_count=1,
                        mtime_ns=3,
                        ctime_ns=4,
                        executable=False,
                    ),
                ),
                key=lambda item: (item.role, item.absolute_path),
            )
        )
        return VerificationEnvironmentManifestV2(
            operating_system="linux",
            architecture="aarch64",
            kernel_release=kernel_release,
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2Arm64.implementation_digest(),
            executor_configuration_digest=self.configuration_digest,
            coordinator_runtime_implementation_digest=guest_agent_implementation_digest(),
            toolchain_manifest_digest=critical_toolchain_manifest_digest(critical),
            critical_files=critical,
        ).with_digest()

    def _bootstrap(
        self,
        environment: VerificationEnvironmentManifestV2,
    ) -> LinuxVerifierVMGuestBootstrap:
        return LinuxVerifierVMGuestBootstrap(
            architecture="aarch64",
            command_registry=self.registry,
            environment_manifest=environment,
            expected_executor_configuration_digest=self.configuration_digest,
            executable_bindings=tuple(
                sorted(
                    (
                        LinuxVerifierVMExecutableBootstrap(
                            alias="verify",
                            path="/usr/lib/proofgraph/checker",
                            digest=self.checker_digest,
                            runtime_read_paths=(),
                        ),
                        LinuxVerifierVMExecutableBootstrap(
                            alias="qualify",
                            path="/usr/lib/proofgraph/qualify",
                            digest=self.qualification_probe_digest,
                            runtime_read_paths=(
                                MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
                            ),
                        ),
                    ),
                    key=lambda item: item.alias,
                )
            ),
            system_read_paths=(),
            execution_roots=("/run/proofgraph",),
            scratch_root="/run/proofgraph",
            executor_policy=asdict(LocalExecutorV2Policy()),
            guest_port=4050,
        ).with_digest()

    def _image(
        self,
        bootstrap: LinuxVerifierVMGuestBootstrap,
        environment: VerificationEnvironmentManifestV2,
    ) -> LinuxVerifierVMImageManifest:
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
            runtime_manifest_digest=bootstrap.bootstrap_digest,
            environment_manifest_digest=environment.environment_manifest_digest,
            toolchain_manifest_digest=environment.toolchain_manifest_digest,
            command_registry_digest=self.registry.command_registry_digest,
            guest_port=bootstrap.guest_port,
            kernel_command_line="console=hvc0 panic=-1 ro rdinit=/init",
            virtual_cpu_count=2,
            memory_bytes=3 * 1024 * 1024 * 1024,
            scratch_disk_bytes=512 * 1024 * 1024,
            root_filesystem_read_only=True,
            disposable_scratch=True,
            network_device_present=False,
            directory_sharing_device_present=False,
            rosetta_enabled=False,
            snapshot_resume_enabled=False,
        ).with_digest()

    def _adapter(
        self,
        image: LinuxVerifierVMImageManifest,
        *,
        maximum_response_bytes: int = MAX_VM_PROTOCOL_RESPONSE_BYTES,
    ) -> MacOSLinuxVerifierVMHostAdapter:
        return MacOSLinuxVerifierVMHostAdapter(
            image,
            paths=LinuxVerifierVMHostPaths(
                runner=self.runner_path,
                kernel=self.kernel_path,
                initial_ramdisk=self.ramdisk_path,
                root_filesystem=self.rootfs_path,
            ),
            maximum_response_bytes=maximum_response_bytes,
            temporary_parent=self.root,
        )

    def _capability(self) -> LinuxVerifierVMCapabilitySnapshot:
        return LinuxVerifierVMCapabilitySnapshot(
            report_type="LocalExecutorV2Arm64CapabilityReport",
            machine="aarch64",
            kernel_release="6.17.0-proofgraph",
            landlock_abi=6,
            libseccomp_argument_filtering=True,
            seccomp_filter_probe_passed=True,
            descriptor_execve=True,
            known_qemu_user_indicators_absent=True,
            stable_unprivileged_identity=True,
            capability_sets_empty=True,
            enforceable=True,
        )

    def _active(
        self,
        *,
        profile_runner_digest: str | None = None,
        validator_registry: ValidatorRegistry | None = None,
        verification_policy: AcceptancePolicy | None = None,
        additional_critical_components: tuple[str, ...] = (),
    ) -> ActiveVerifierV2:
        selected_registry = (
            self.validator_registry if validator_registry is None else validator_registry
        )
        selected_policy = (
            self.acceptance_policy
            if verification_policy is None
            else verification_policy
        )
        if (
            selected_registry is self.validator_registry
            and selected_policy is self.acceptance_policy
        ):
            operational_corpus = self.operational_corpus_bundle
        else:
            operational_corpus = make_fixture_operational_corpus_bundle_v2(
                validator_registry=selected_registry,
                acceptance_policy=selected_policy,
                workflow_specs=(),
                command_specs=(),
                checker_bindings={"verify": self.checker_digest},
                case_namespace=f"mac-runtime-reproduction:{self.id()}",
            )
        build_review = make_exact_vm_build_review_bundle_v2()
        with mock.patch(
            "proofgraph.verification_deployment_v2._require_build_review_bundle",
            return_value=build_review,
        ):
            candidate = compose_mac_hosted_linux_vm_verifier_candidate_v2(
                profile_id="darwin-arm64-linux-vm-verifier",
                profile_version=1,
                host_adapter=self.adapter,
                guest_bootstrap=self.bootstrap,
                build_review_bundle=build_review,
                qualification_probe_alias="qualify",
                qualification_memory_bytes=128 * 1024 * 1024,
                validator_registry=selected_registry,
                acceptance_policy=selected_policy,
                operational_corpus_bundle=operational_corpus,
                additional_component_digests=additional_critical_components,
            )
        profile = candidate.profile
        if (
            profile_runner_digest is not None
            and profile_runner_digest != profile.runner_implementation_digest
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "reviewed candidate rejects a substituted runtime identity"
            )
        capability_digest = mac_hosted_linux_vm_capability_report_digest(
            host_configuration_digest=self.adapter.configuration_digest,
            image_manifest_digest=self.image.manifest_digest,
            bootstrap_digest=self.bootstrap.bootstrap_digest,
            capability=self.capability,
        )
        self._synthetic_operational_corpus = operational_corpus
        try:
            with (
                mock.patch.object(
                    MacOSLinuxVerifierVMHostAdapter,
                    "run_envelope",
                    autospec=True,
                    side_effect=self._run_envelope,
                ),
                mock.patch(
                    "proofgraph.verification_operational_qualification_v2."
                    "_require_exact_mac_operational_adapter",
                    return_value=self.adapter,
                ),
            ):
                synthetic_operational = (
                    run_mac_hosted_linux_vm_operational_qualification_v2(
                        corpus_bundle=operational_corpus,
                        profile=profile,
                        host_adapter=self.adapter,
                        guest_bootstrap=self.bootstrap,
                    )
                )
        finally:
            del self._synthetic_operational_corpus
        self.synthetic_operational_archive = (
            export_operational_qualification_archive_v2(synthetic_operational)
        )
        register_fixture_mac_operational_archive_v2(
            candidate=candidate,
            archive=self.synthetic_operational_archive,
        )
        review, reviewed_build_chain = make_reviewed_mac_deployment_v2(
            candidate=candidate,
            build_review_bundle=build_review,
            capability_report_digest=capability_digest,
            qualification_suite_digest=_digest("qualification-suite"),
            evidence_digests=(_digest("qualification-evidence"),),
            label="mac-runtime",
            reviewed_by="independent-deployment-reviewer",
            reviewed_at="2026-08-27T09:00:00Z",
        )
        self.reviewed_build_chain = reviewed_build_chain
        with mock.patch(
            "proofgraph.verification_deployment_review_v2._reviewed_mac_build_chain",
            return_value=reviewed_build_chain,
        ):
            qualification = make_qualification_for_review_v2(
                review,
                qualified_by="qualification-service",
                qualified_at="2026-08-27T10:00:00Z",
            )
        approval = VerifierApprovalV2(
            profile_digest=profile.profile_digest,
            qualification_digest=qualification.qualification_digest,
            assurance_tier=profile.assurance_tier,
            operating_system=profile.operating_system,
            architecture=profile.architecture,
            isolation_backend=profile.isolation_backend,
            certification_scope_digest=_digest("verification-scope"),
            approved_by="repository-owner",
            approved_at="2026-08-27T11:00:00Z",
            valid_from="2026-08-27T11:00:00Z",
            valid_until="2026-09-27T11:00:00Z",
        ).with_digest()
        activation = VerifierActivationV2(
            profile_digest=profile.profile_digest,
            qualification_digest=qualification.qualification_digest,
            approval_digest=approval.approval_digest,
            assurance_tier=profile.assurance_tier,
            operating_system=profile.operating_system,
            architecture=profile.architecture,
            isolation_backend=profile.isolation_backend,
            certification_scope_digest=approval.certification_scope_digest,
            deployment_configuration_digest=self.adapter.configuration_digest,
            environment_manifest_digest=self.image.environment_manifest_digest,
            run_configuration_digest=self.run_configuration.digest,
            activated_by="deployment-operator",
            activated_at="2026-08-27T12:00:00Z",
        ).with_digest()
        authority_store = make_authority_state_store_v2(
            approvals=(approval.approval_digest,),
            enabled=(activation.activation_digest,),
            label=f"mac-vm-runtime:{self.id()}:{activation.activation_digest}",
        )
        with mock.patch(
            "proofgraph.verification_deployment_review_v2._reviewed_mac_build_chain",
            return_value=reviewed_build_chain,
        ):
            resolver = VerifierAuthorityResolverV2(
                profiles=(profile,),
                deployment_reviews=(review,),
                qualifications=(qualification,),
                approvals=(approval,),
                activations=(activation,),
                authority_state_store=authority_store,
            )
        self.authority_state_store = authority_store
        self.authority_resolver = resolver
        self.authority_activation_digest = activation.activation_digest
        self.authority_resolution_arguments = {
            "minimum_assurance_tier": VerifierAssuranceTier.BASELINE,
            "certification_scope_digest": approval.certification_scope_digest,
            "operating_system": VerifierOperatingSystem.DARWIN,
            "architecture": "arm64",
            "isolation_backend": MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
            "deployment_configuration_digest": self.adapter.configuration_digest,
            "environment_manifest_digest": self.image.environment_manifest_digest,
            "run_configuration_digest": self.run_configuration.digest,
        }
        return self._fresh_active()

    def _fresh_active(self) -> ActiveVerifierV2:
        return self.authority_resolver.resolve_for_issuance(
            self.authority_activation_digest,
            **self.authority_resolution_arguments,
        )

    def _response(self, envelope) -> LinuxVerifierVMGuestResponse:
        capability = self.capability
        if self.response_behavior == "nonenforceable":
            capability = replace(capability, enforceable=False)
        nonce = envelope.nonce
        boot_nonce = nonce[-32:]
        boot_id = (
            self.boot_id
            if self.response_behavior == "reuse-boot"
            else (
                f"{boot_nonce[0:8]}-{boot_nonce[8:12]}-{boot_nonce[12:16]}-"
                f"{boot_nonce[16:20]}-{boot_nonce[20:32]}"
            )
        )
        boot = LinuxVerifierVMBootEvidence(
            image_manifest_digest=envelope.image_manifest_digest,
            request_digest=envelope.request_digest,
            nonce=envelope.nonce,
            boot_id=boot_id,
            kernel_release=self.image.kernel_release,
            guest_agent_implementation_digest=self.image.guest_agent_implementation_digest,
        ).with_digest()
        outputs = self.response_outputs
        status = VerifierVMExitStatus.SUCCEEDED
        exit_code = 0
        timed_out = False
        stdout = self.response_stdout
        stderr = self.response_stderr
        operational_bundle = getattr(self, "_synthetic_operational_corpus", None)
        command = next(
            item
            for item in self.registry.commands
            if item.command_spec_digest == envelope.command_spec_digest
        )
        operational_case = None
        if (
            operational_bundle is not None
            and command.validator_command_spec_digest is not None
        ):
            input_digests = tuple(
                sorted(sha256_digest(item.payload) for item in envelope.inputs)
            )
            operational_case = next(
                (
                    case
                    for case in operational_bundle.corpus.cases
                    if case.command_spec_digest
                    == command.validator_command_spec_digest
                    and tuple(
                        sorted(item.payload_digest for item in case.inputs)
                    )
                    == input_digests
                ),
                None,
            )
        if operational_case is not None:
            spec = next(
                item
                for item in operational_bundle.corpus.command_specs
                if item.digest == operational_case.command_spec_digest
            )
            outputs = ()
            status = VerifierVMExitStatus(operational_case.expected_exit_status)
            exit_code = operational_case.expected_exit_code
            timed_out = operational_case.expected_timed_out
            stderr = b""
            if operational_case.expected_semantic_outcome in {
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                OperationalSemanticOutcomeV2.REJECTED_FALSE,
            }:
                stdout = canonical_json_bytes(
                    {
                        "schema_version": 1,
                        "record_type": VALIDATOR_RESULT_RECORD_V2,
                        "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                        "subject_digest": operational_case.subject_digest,
                        "stage": spec.stage,
                        "run_nonce": envelope.nonce,
                        "accepted": operational_case.expected_semantic_outcome
                        is OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                    }
                ) + b"\n"
            elif (
                operational_case.expected_semantic_outcome
                is OperationalSemanticOutcomeV2.DECODER_REJECTED
            ):
                stdout = b"{malformed synthetic operational result\n"
            else:
                stdout = b""
        elif (
            operational_bundle is not None
            and command.command == ("verify", "timeout_control.py")
        ):
            outputs = ()
            status = VerifierVMExitStatus.TIMED_OUT
            exit_code = -9
            timed_out = True
            stdout = b""
            stderr = b""
        elif self.response_behavior == "failed":
            status = VerifierVMExitStatus.FAILED
            exit_code = 7
            stderr = b"verification failed"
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
            wall_time_seconds=0.25,
            timed_out=timed_out,
            peak_memory_bytes=1024,
            isolation_backend=LocalExecutorV2Arm64.isolation_backend,
            output_paths=(),
        )
        setup = LinuxVerifierVMSetupEvidence(
            image_manifest_digest=envelope.image_manifest_digest,
            request_digest=envelope.request_digest,
            envelope_digest=envelope.envelope_digest,
            nonce=envelope.nonce,
            command_registry_digest=envelope.command_registry_digest,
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
            image_manifest_digest=envelope.image_manifest_digest,
            request_digest=envelope.request_digest,
            envelope_digest=envelope.envelope_digest,
            nonce=envelope.nonce,
            boot_evidence=boot,
            guest_agent_implementation_digest=self.image.guest_agent_implementation_digest,
            executor_implementation_digest=self.image.executor_implementation_digest,
            executor_configuration_digest=self.image.executor_configuration_digest,
            environment_manifest_digest=self.image.environment_manifest_digest,
            toolchain_manifest_digest=self.image.toolchain_manifest_digest,
            command_registry_digest=envelope.command_registry_digest,
            command_spec_digest=envelope.command_spec_digest,
            capability_before=capability,
            capability_after=capability,
            capability_evidence_digest=capability_digest,
            setup_evidence=setup,
            exit_status=status,
            exit_code=exit_code,
            timed_out=timed_out,
            wall_time_seconds=0.25,
            peak_memory_bytes=1024,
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
        if self.response_behavior == "wrong-nonce":
            response = replace(response, nonce="ff" * 32).with_digest()
        elif self.response_behavior == "wrong-image":
            response = replace(
                response,
                image_manifest_digest=_digest("wrong-image"),
            ).with_digest()
        elif self.response_behavior == "wrong-environment":
            response = replace(
                response,
                environment_manifest_digest=_digest("wrong-environment"),
            ).with_digest()
        return response

    def _run_envelope(self, _adapter, envelope) -> bytes:
        self.last_envelope = envelope
        if self.response_behavior == "fabricated":
            return canonical_json_bytes({"fabricated": True})
        if self.response_behavior == "replay" and self.cached_response is not None:
            return self.cached_response
        payload = self._response(envelope).to_bytes()
        if self.response_behavior == "replay":
            self.cached_response = payload
        return payload

    def _execute(self, *, active: ActiveVerifierV2 | None = None):
        with mock.patch.object(
            MacOSLinuxVerifierVMHostAdapter,
            "run_envelope",
            autospec=True,
            side_effect=self._run_envelope,
        ):
            return self.runtime.execute(
                self.active if active is None else active,
                subject_digest=_digest("subject"),
                stage="artifact_binding",
                vm_stage=VerifierVMRunStage.VALIDATION,
                command_spec_digest=self.command.command_spec_digest,
                inputs=(("input.bin", b"proof", sha256_digest(b"proof")),),
                timeout_seconds=10,
                memory_bytes=512 * 1024 * 1024,
            )

    def _mac_reproduction_context(self) -> dict[str, object]:
        semantic_stdout = b"s UNSATISFIABLE\n"
        semantic_stderr = b""
        semantic_output = b"exact mac-hosted Linux reproduction"
        carrier = BundleCommand.create(
            level=ReproductionLevel.BUILD_REPRODUCTION,
            argv=("verify", "payload.txt", "{output:proof}"),
            executable_digest=self.checker_digest,
            expected_exit_code=20,
            timeout_seconds=10,
            memory_bytes=512 * 1024 * 1024,
            process_limit=1,
        )
        output = ReproductionOutputSpecV2(
            role="proof",
            relative_path="candidate.lrat",
            media_type="application/vnd.proofgraph.lrat",
            size_bytes=len(semantic_output),
            payload_digest=sha256_digest(semantic_output),
        )
        command = BundleCommandV2.create(
            level=carrier.level,
            carrier_command_digest=carrier.command_digest,
            executable_alias="verify",
            executable_digest=self.checker_digest,
            argv_template=carrier.argv,
            environment={},
            expected_exit_code=carrier.expected_exit_code,
            expected_stdout_digest=sha256_digest(semantic_stdout),
            expected_stderr_digest=sha256_digest(semantic_stderr),
            outputs=(output,),
            timeout_seconds=carrier.timeout_seconds,
            memory_bytes=carrier.memory_bytes,
            process_limit=carrier.process_limit,
            max_stdout_bytes=128,
            max_stderr_bytes=128,
            max_output_file_bytes=1024,
            max_aggregate_output_bytes=4096,
            max_output_entries=4,
        )

        # Rebuild the exact image-owned command registry around the one V3
        # outer command.  The guest remains authority-inert; the Darwin-side
        # runtime and the V3 factory separately seal execution and semantics.
        vm_command = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.REPRODUCTION,
            command=reproduction_v3_runtime_command(command),
        ).with_digest()
        qualification_commands = mac_hosted_linux_vm_qualification_command_specs_v2(
            executable_alias="qualify",
            executor_policy=LocalExecutorV2Policy(),
        )
        timeout_command = LinuxVerifierVMCommandSpec(
            stage=VerifierVMRunStage.QUALIFICATION_PROBE,
            command=("verify", "timeout_control.py"),
            declared_environment={},
        ).with_digest()
        self.registry = LinuxVerifierVMCommandRegistry(
            commands=tuple(
                sorted(
                    (*qualification_commands, timeout_command, vm_command),
                    key=lambda item: item.command_spec_digest,
                )
            )
        ).with_digest()
        self.environment = self._environment()
        self.bootstrap = self._bootstrap(self.environment)
        self.image = self._image(self.bootstrap, self.environment)
        self.adapter = self._adapter(self.image)
        self.runtime = MacHostedLinuxVerifierRuntimeV2(
            host_adapter=self.adapter,
            guest_bootstrap=self.bootstrap,
        )
        self.command = vm_command
        self.run_configuration = self.runtime.run_configuration_for(
            command_spec_digest=vm_command.command_spec_digest,
            vm_stage=VerifierVMRunStage.REPRODUCTION,
            timeout_seconds=command.timeout_seconds,
            memory_bytes=command.memory_bytes,
        )

        entry = ReproducerEntry(
            level=command.level,
            runner_digest=self.checker_digest,
            allowed_command_digests=(command.command_digest,),
            implementation_digest=reproduction_v3_issuer_implementation_digest(),
            toolchain_digest=self.environment.toolchain_manifest_digest,
        )
        authority_registry = ValidatorRegistry(
            validator_entries=(),
            reproducer_entries=(entry,),
        ).with_digest()
        policy = AcceptancePolicy(
            version="mac-hosted-linux-reproduction-v3-test",
            validator_registry_digest=authority_registry.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.UNVERIFIED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="not-used",
            mathlib_revision="not-used",
            result_verification_required=False,
            build_reproduction_required=True,
            independent_second_check_required=False,
        ).with_digest()
        problem_manifest_digest = _digest("mac-vm-problem-manifest")
        route = ClosureRouteSubject(
            problem_manifest_digest=problem_manifest_digest,
            claim_digest=_digest("mac-vm-claim"),
            logical_scope=ScopeRef(
                domain_pack_and_version="test.mac-vm-reproduction-v3@1",
                normalized_scope_digest=_digest("mac-vm-scope"),
                scope_payload={"guest": "linux", "architecture": "aarch64"},
            ),
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=_digest("mac-vm-supporting-edge"),
            dependency_closure_digest=_digest("mac-vm-dependency-closure"),
            acceptance_policy_digest=policy.digest,
            closure_validator_digest=_digest("mac-vm-closure-validator"),
        ).with_digest()
        source_payload = b"canonical mac-hosted reproduction input"
        source = BundleFile.from_bytes(
            path="payload.txt",
            payload=source_payload,
            media_type="text/plain",
        )
        manifest = ReproductionBundleManifest(
            subject_digest=route.digest,
            problem_id="test.mac-vm-reproduction-v3",
            problem_version="1",
            problem_manifest_digest=problem_manifest_digest,
            problem_specification_hash=_digest("mac-vm-problem-specification"),
            acceptance_policy_digest=policy.digest,
            toolchain_digest=entry.toolchain_digest,
            required_platform={"machine": "aarch64", "system": "Linux"},
            files=(source,),
            commands=(carrier,),
            provenance={
                REPRODUCTION_V3_COMMAND_PROVENANCE_KEY: command.command_digest
            },
            citation={"title": "Mac-hosted Linux reproduction V3 test"},
            license={"spdx": "MIT"},
        ).with_digest()
        bundle = verify_bundle(
            build_bundle(manifest, {"payload.txt": source_payload})
        )
        request_bytes = canonical_reproduction_request_v3(
            bundle=bundle,
            command=command,
            route_subject=route,
            problem_manifest_digest=problem_manifest_digest,
            policy=policy,
            registry=authority_registry,
            entry=entry,
        )
        result_bytes = canonical_reproduction_result_v3(
            request_bytes=request_bytes,
            command=command,
            semantic_exit_code=command.expected_exit_code,
            semantic_stdout=semantic_stdout,
            semantic_stderr=semantic_stderr,
            output_items=(("proof", semantic_output),),
        )
        output_payloads = {
            REPRODUCTION_V3_RESULT_OUTPUT_PATH: result_bytes,
            REPRODUCTION_V3_STDOUT_OUTPUT_PATH: semantic_stdout,
            REPRODUCTION_V3_STDERR_OUTPUT_PATH: semantic_stderr,
            f"{REPRODUCTION_V3_ARTIFACT_PREFIX}candidate.lrat": semantic_output,
        }
        self.response_stdout = b""
        self.response_stderr = b""
        self.response_outputs = tuple(
            LinuxVerifierVMRetainedFile.from_payload(
                path,
                payload,
                executable=False,
            )
            for path, payload in sorted(output_payloads.items())
        )
        self.active = self._active(
            validator_registry=authority_registry,
            verification_policy=policy,
            additional_critical_components=(
                reproduction_v3_issuer_implementation_digest(),
            ),
        )
        return {
            "bundle": bundle,
            "command": command,
            "entry": entry,
            "registry": authority_registry,
            "policy": policy,
            "route": route,
            "problem_manifest_digest": problem_manifest_digest,
            "request_bytes": request_bytes,
        }

    def _execute_mac_reproduction(self, context: dict[str, object]):
        bundle = context["bundle"]
        route = context["route"]
        command = context["command"]
        request_bytes = context["request_bytes"]
        inputs = tuple(
            sorted(
                (
                    (
                        REPRODUCTION_V3_BUNDLE_INPUT_PATH,
                        bundle.archive_bytes,
                        sha256_digest(bundle.archive_bytes),
                    ),
                    (
                        REPRODUCTION_V3_REQUEST_INPUT_PATH,
                        request_bytes,
                        sha256_digest(request_bytes),
                    ),
                )
            )
        )
        with mock.patch.object(
            MacOSLinuxVerifierVMHostAdapter,
            "run_envelope",
            autospec=True,
            side_effect=self._run_envelope,
        ):
            return self.runtime.execute(
                self.active,
                subject_digest=route.digest,
                stage=REPRODUCTION_V3_STAGE,
                vm_stage=VerifierVMRunStage.REPRODUCTION,
                command_spec_digest=self.command.command_spec_digest,
                inputs=inputs,
                timeout_seconds=command.timeout_seconds,
                memory_bytes=command.memory_bytes,
            )

    def test_success_retains_distinct_darwin_host_and_linux_guest_evidence(self) -> None:
        raw = require_runtime_issued_raw_execution(self._execute())
        self.assertEqual(raw.execution_origin, MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2)
        self.assertEqual(raw.host_operating_system, "darwin")
        self.assertEqual(raw.host_architecture, "arm64")
        self.assertEqual(raw.guest_operating_system, "linux")
        self.assertEqual(raw.guest_architecture, "aarch64")
        self.assertEqual(raw.isolation_backend, MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND)
        self.assertEqual(raw.guest_isolation_backend, LocalExecutorV2Arm64.isolation_backend)
        self.assertEqual(raw.vm_image_manifest_digest, self.image.manifest_digest)
        self.assertEqual(raw.vm_bootstrap_digest, self.bootstrap.bootstrap_digest)
        self.assertEqual(raw.host_configuration_digest, self.adapter.configuration_digest)
        self.assertEqual(raw.inputs[0].payload, b"proof")
        self.assertEqual(raw.outputs[0].payload, b'{"accepted":true}')
        self.assertEqual(raw.stdout, b"verified\n")
        self.assertIsNotNone(self.last_envelope)
        request = self.last_envelope.run_request
        self.assertEqual(
            request.max_output_file_bytes,
            self.run_configuration.max_output_file_bytes,
        )
        self.assertEqual(
            request.max_aggregate_output_bytes,
            self.run_configuration.max_aggregate_output_bytes,
        )
        self.assertIsNotNone(raw.source_execution_digest)
        stage_binding = _run_binding(raw)
        self.assertEqual(stage_binding.raw_execution_digest, raw.snapshot_digest)
        self.assertEqual(stage_binding.stage, "artifact_binding")

    def test_policy_identities_bind_launch_and_fixed_wire_limits(self) -> None:
        isolation = mac_hosted_linux_vm_isolation_policy_digest(
            self.image,
            self.bootstrap,
        )
        changed_init = replace(
            self.image,
            manifest_digest="",
            init_lifecycle_digest=_digest("changed-init-lifecycle"),
        ).with_digest()
        changed_port = replace(
            self.image,
            manifest_digest="",
            guest_port=self.image.guest_port + 1,
        ).with_digest()
        self.assertNotEqual(
            isolation,
            mac_hosted_linux_vm_isolation_policy_digest(
                changed_init,
                self.bootstrap,
            ),
        )
        self.assertNotEqual(
            isolation,
            mac_hosted_linux_vm_isolation_policy_digest(
                changed_port,
                self.bootstrap,
            ),
        )

        resource = mac_hosted_linux_vm_resource_policy_digest(
            self.image,
            self.bootstrap,
        )
        with mock.patch(
            "proofgraph.verification_vm_runtime_v2.MAX_VM_PROTOCOL_RESPONSE_BYTES",
            MAX_VM_PROTOCOL_RESPONSE_BYTES + 1,
        ):
            changed_resource = mac_hosted_linux_vm_resource_policy_digest(
                self.image,
                self.bootstrap,
            )
        self.assertNotEqual(resource, changed_resource)

    def test_reproduction_v3_issues_and_replays_across_factory_sealed_mac_vm_bridge(
        self,
    ) -> None:
        context = self._mac_reproduction_context()
        self.assertEqual(
            self.active.profile.validator_registry_digest,
            context["registry"].digest,
        )
        self.assertNotEqual(
            self.active.profile.validator_registry_digest,
            self.registry.command_registry_digest,
        )
        self.assertEqual(
            self.active.profile.checker_identity_digests,
            (self.checker_digest,),
        )
        self.assertNotIn(
            self.qualification_probe_digest,
            self.active.profile.checker_identity_digests,
        )

        def issue(raw):
            return issue_reproduction_v3(
                active_verifier=self.active,
                raw_execution=raw,
                bundle=context["bundle"],
                command=context["command"],
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
            )

        first_raw = require_runtime_issued_raw_execution(
            self._execute_mac_reproduction(context)
        )
        self.assertEqual(
            first_raw.execution_origin,
            MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
        )
        self.assertEqual(first_raw.host_operating_system, "darwin")
        self.assertEqual(first_raw.host_architecture, "arm64")
        self.assertEqual(first_raw.guest_operating_system, "linux")
        self.assertEqual(first_raw.guest_architecture, "aarch64")
        first = issue(first_raw)
        selected = require_reproduction_v3_eligible(
            first.reproduction_record,
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            bundle=context["bundle"],
            command=context["command"],
            policy=context["policy"],
            registry=context["registry"],
            execution_resolver=first.snapshot(),
        )
        self.assertIs(selected, context["entry"])

        self.active = self._fresh_active()
        second_raw = require_runtime_issued_raw_execution(
            self._execute_mac_reproduction(context)
        )
        self.assertNotEqual(first_raw.snapshot_digest, second_raw.snapshot_digest)
        replay = replay_and_resolve_v3(
            first.reproduction_record,
            first.execution_record,
            active_verifier=self.active,
            fresh_raw_execution=second_raw,
            bundle=context["bundle"],
            command=context["command"],
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            policy=context["policy"],
            registry=context["registry"],
            entry=context["entry"],
        )
        replayed = replay.lookup(first.reproduction_record.digest)
        self.assertNotEqual(
            replayed.runtime_execution_digest,
            first.execution_record.runtime_execution_digest,
        )
        self.assertEqual(
            replayed.replay_equivalence_digest,
            first.execution_record.replay_equivalence_digest,
        )

        self.active = self._fresh_active()
        substituted = self._execute_mac_reproduction(context)
        object.__setattr__(substituted, "guest_architecture", "x86_64")
        with self.assertRaisesRegex(
            ReproductionExecutionErrorV3,
            "runtime-issued",
        ):
            issue(substituted)

    def test_fabricated_wrong_image_nonce_and_environment_responses_fail(self) -> None:
        for behavior in ("fabricated", "wrong-image", "wrong-nonce", "wrong-environment"):
            with self.subTest(behavior=behavior):
                self.active = self._fresh_active()
                self.response_behavior = behavior
                with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
                    self._execute()

    def test_executable_guest_output_is_not_bridgeable_raw_data(self) -> None:
        self.response_outputs = tuple(
            replace(item, executable=True) for item in self.response_outputs
        )
        with self.assertRaisesRegex(
            MacHostedLinuxVerifierRuntimeV2Error,
            "executable output",
        ):
            self._execute()

    def test_wrong_profile_command_and_input_fail_before_authority_issuance(self) -> None:
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            self._active(profile_runner_digest=_digest("wrong-runtime"))
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            self.runtime.execute(
                self.active,
                subject_digest=_digest("subject"),
                stage="artifact_binding",
                vm_stage=VerifierVMRunStage.VALIDATION,
                command_spec_digest=_digest("alien-command"),
                inputs=(),
                timeout_seconds=10,
                memory_bytes=512 * 1024 * 1024,
            )
        self.active = self._fresh_active()
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            self.runtime.execute(
                self.active,
                subject_digest=_digest("subject"),
                stage="artifact_binding",
                vm_stage=VerifierVMRunStage.VALIDATION,
                command_spec_digest=self.command.command_spec_digest,
                inputs=(("input/proof.bin", b"proof", _digest("wrong")),),
                timeout_seconds=10,
                memory_bytes=512 * 1024 * 1024,
            )

    def test_runner_host_bootstrap_and_environment_drift_fail_closed(self) -> None:
        self.runner_path.chmod(0o700)
        self.runner_path.write_bytes(b"different-runner")
        self.runner_path.chmod(0o500)
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            self._execute()

        self.runner_path.chmod(0o700)
        _write(self.runner_path, b"runner", executable=True)
        drifted_host = replace(self.host_identity, build_version="25A999")
        self.observe_host.return_value = drifted_host
        self.active = self._fresh_active()
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            self._execute()
        self.observe_host.return_value = self.host_identity

        wrong_bootstrap = replace(
            self.bootstrap,
            expected_executor_configuration_digest=_digest("wrong-config"),
        ).with_digest()
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            MacHostedLinuxVerifierRuntimeV2(
                host_adapter=self.adapter,
                guest_bootstrap=wrong_bootstrap,
            )

        wrong_port_bootstrap = replace(
            self.bootstrap,
            guest_port=self.bootstrap.guest_port + 1,
        ).with_digest()
        wrong_port_image = replace(
            self.image,
            manifest_digest="",
            runtime_manifest_digest=wrong_port_bootstrap.bootstrap_digest,
        ).with_digest()
        wrong_port_adapter = self._adapter(wrong_port_image)
        with self.assertRaisesRegex(
            MacHostedLinuxVerifierRuntimeV2Error,
            "guest port",
        ):
            MacHostedLinuxVerifierRuntimeV2(
                host_adapter=wrong_port_adapter,
                guest_bootstrap=wrong_port_bootstrap,
            )

        undersized_response_adapter = self._adapter(
            self.image,
            maximum_response_bytes=MAX_VM_PROTOCOL_RESPONSE_BYTES - 1,
        )
        with self.assertRaisesRegex(
            MacHostedLinuxVerifierRuntimeV2Error,
            "response cap",
        ):
            MacHostedLinuxVerifierRuntimeV2(
                host_adapter=undersized_response_adapter,
                guest_bootstrap=self.bootstrap,
            )

        undersized_scratch_image = replace(
            self.image,
            manifest_digest="",
            scratch_disk_bytes=128 * 1024 * 1024,
        ).with_digest()
        with self.assertRaisesRegex(
            MacHostedLinuxVerifierRuntimeV2Error,
            "aggregate output.*scratch",
        ):
            MacHostedLinuxVerifierRuntimeV2(
                host_adapter=self._adapter(undersized_scratch_image),
                guest_bootstrap=self.bootstrap,
            )

        object.__setattr__(
            self.bootstrap.environment_manifest,
            "kernel_release",
            "6.17.1-substituted",
        )
        # The reviewed candidate retains this same manifest object, so the
        # authority seal detects post-issuance mutation before runtime.
        self.active = self._fresh_active()
        with self.assertRaises(VerifierAuthorityError):
            self._execute()

    def test_failed_nonenforceable_replayed_and_reused_boot_runs_fail(self) -> None:
        for behavior in ("failed", "nonenforceable"):
            with self.subTest(behavior=behavior):
                self.active = self._fresh_active()
                self.response_behavior = behavior
                with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
                    self._execute()

        # A new response with a new nonce but the same boot identity proves the
        # runner reused a guest instead of supplying a fresh boot.
        self.response_behavior = "reuse-boot"
        self.active = self._fresh_active()
        self._execute()
        self.active = self._fresh_active()
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            self._execute()

        # A byte-for-byte response replay is rejected even before boot-id reuse.
        fresh_runtime = MacHostedLinuxVerifierRuntimeV2(
            host_adapter=self.adapter,
            guest_bootstrap=self.bootstrap,
        )
        self.runtime = fresh_runtime
        self.response_behavior = "replay"
        self.cached_response = None
        self.active = self._fresh_active()
        self._execute()
        self.active = self._fresh_active()
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            self._execute()

    def test_bridge_requires_exact_factory_sealed_source_and_detects_substitution(self) -> None:
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            _issue_mac_hosted_linux_vm_raw_execution_v2(object())

        raw = self._execute()
        source = _ISSUED_RAW_EXECUTIONS[id(raw)].source_execution
        self.assertIsInstance(source, MacHostedLinuxVMExecutionV2)
        checked = require_mac_hosted_linux_vm_execution_v2(source)
        copied = copy.copy(checked)
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            require_mac_hosted_linux_vm_execution_v2(copied)
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            _issue_mac_hosted_linux_vm_raw_execution_v2(copied)

        object.__setattr__(checked, "subject_digest", _digest("substituted"))
        with self.assertRaises(MacHostedLinuxVerifierRuntimeV2Error):
            require_runtime_issued_raw_execution(raw)


if __name__ == "__main__":
    unittest.main()
