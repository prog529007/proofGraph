from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.models import (
    AcceptancePolicy,
    NativeDecidePolicy,
    ReproducerEntry,
    ReproductionLevel,
    TrustClassification,
    ValidatorEntry,
    ValidatorRegistry,
)
from proofgraph.reproduction_v3 import reproduction_v3_issuer_implementation_digest
from proofgraph.verification_reproducer_binding_v2 import (
    ReproducerExecutableBindingV2,
)
from proofgraph.verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verification_execution_v2 import (
    verification_execution_v2_implementation_digest,
)
from proofgraph.executor_darwin_v2 import (
    NativeDarwinCriticalFileV2,
    NativeDarwinExecutorV2Arm64,
)
from proofgraph.verification_native_darwin_deployment_v2 import (
    MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES,
    NATIVE_DARWIN_DESCRIPTOR_CLOSURE_V2,
    NATIVE_DARWIN_EXECUTOR_INTERFACE_V2,
    NATIVE_DARWIN_EXECUTOR_POLICY_V1,
    NATIVE_DARWIN_FIXED_ENVIRONMENT_KEYS_V2,
    NATIVE_DARWIN_MEMORY_SEMANTICS_V2,
    NATIVE_DARWIN_QUALIFICATION_ARCHIVE_KIND_V2,
    NATIVE_DARWIN_SEATBELT_INTERFACE_V2,
    NativeDarwinDeploymentReviewConclusionV2,
    NativeDarwinDeploymentV2Error,
    NativeDarwinExecutorDeploymentConfigurationV2,
    NativeDarwinRuntimeClosureBasisV2,
    NativeDarwinVerifierCandidateV2,
    ReviewedNativeDarwinVerifierDeploymentV2,
    _native_darwin_runtime_closure_digest_v2,
    native_darwin_deployment_record_bytes,
    native_darwin_executor_deployment_configuration_v2_bytes,
    native_darwin_verification_critical_file_sources_v2,
    native_darwin_runtime_closure_review_v2_bytes,
    native_darwin_verifier_candidate_v2_bytes,
    parse_native_darwin_deployment_record,
    parse_native_darwin_executor_deployment_configuration_v2,
    parse_native_darwin_runtime_closure_review_v2,
    parse_native_darwin_verifier_candidate_v2,
    parse_reviewed_native_darwin_verifier_deployment_v2,
    review_native_darwin_runtime_closure_v2,
    reviewed_native_darwin_verifier_deployment_v2_bytes,
)
from proofgraph.verification_native_darwin_environment_v2 import (
    NativeDarwinVerificationEnvironmentManifestV2,
)
from proofgraph.verification_native_darwin_qualification_v2 import (
    NativeDarwinQualificationReportV2,
)
from proofgraph.verification_qualification_v2 import (
    QualificationCapabilityEvidenceV2,
)
from proofgraph.verification_native_darwin_operator_v2 import (
    NativeDarwinQualificationOutputArtifactV2,
    NativeDarwinQualificationOutputManifestV2,
    native_darwin_qualification_operator_v2_implementation_digest,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def native_darwin_qualification_output_manifest_fixture(
    *,
    candidate: NativeDarwinVerifierCandidateV2,
    runtime_closure_review: object,
    qualification_report: NativeDarwinQualificationReportV2,
    qualification_archive_digest: str,
    qualification_archive_manifest_digest: str,
    qualification_archive_size: int,
) -> NativeDarwinQualificationOutputManifestV2:
    candidate_payload = native_darwin_verifier_candidate_v2_bytes(candidate)
    closure_review_payload = native_darwin_runtime_closure_review_v2_bytes(
        runtime_closure_review
    )
    corpus_input_payload = b"darwin-operational-corpus-input"
    request_payload = b"darwin-qualification-request"
    artifacts = (
        NativeDarwinQualificationOutputArtifactV2(
            relative_path="candidate.json",
            role="candidate",
            payload_digest=sha256_digest(candidate_payload),
            size_bytes=len(candidate_payload),
        ),
        NativeDarwinQualificationOutputArtifactV2(
            relative_path="operational-corpus-input-v2.json",
            role="operational-corpus-input",
            payload_digest=sha256_digest(corpus_input_payload),
            size_bytes=len(corpus_input_payload),
        ),
        NativeDarwinQualificationOutputArtifactV2(
            relative_path="qualification.tar",
            role="qualification-archive",
            payload_digest=qualification_archive_digest,
            size_bytes=qualification_archive_size,
        ),
        NativeDarwinQualificationOutputArtifactV2(
            relative_path="request.json",
            role="request",
            payload_digest=sha256_digest(request_payload),
            size_bytes=len(request_payload),
        ),
        NativeDarwinQualificationOutputArtifactV2(
            relative_path="runtime-closure-review.json",
            role="runtime-closure-review",
            payload_digest=sha256_digest(closure_review_payload),
            size_bytes=len(closure_review_payload),
        ),
    )
    execution_roots = tuple(
        sorted(
            item["path"]
            for item in candidate.deployment_configuration.executor_configuration[
                "execution_roots"
            ]
        )
    )
    return NativeDarwinQualificationOutputManifestV2(
        request_digest=_digest("darwin-qualification-request-record"),
        candidate_digest=candidate.candidate_digest,
        operator_implementation_digest=(
            native_darwin_qualification_operator_v2_implementation_digest()
        ),
        deployment_configuration_record_digest=(
            candidate.deployment_configuration_record_digest
        ),
        environment_manifest_digest=candidate.environment_manifest_digest,
        runtime_closure_digest=candidate.runtime_closure_digest,
        runtime_closure_review_digest=(
            runtime_closure_review.runtime_closure_review_digest
        ),
        operational_corpus_input_archive_digest=sha256_digest(
            corpus_input_payload
        ),
        operational_corpus_digest=candidate.operational_corpus_digest,
        qualification_archive_digest=qualification_archive_digest,
        qualification_archive_manifest_digest=(
            qualification_archive_manifest_digest
        ),
        qualification_report_digest=qualification_report.report_digest,
        execution_roots=execution_roots,
        qualification_root=f"{execution_roots[0]}/qualification",
        artifacts=tuple(sorted(artifacts, key=lambda item: item.relative_path)),
    ).with_digest()


def _file_identity(path: str, label: str, inode: int) -> dict[str, object]:
    return {
        "path": path,
        "digest": _digest(label),
        "size": len(label),
        "mode": stat.S_IFREG | 0o555,
        "device": 1,
        "inode": inode,
    }


def _policy() -> dict[str, int]:
    return {
        "max_stdout_bytes": 4 * 1024 * 1024,
        "max_stderr_bytes": 4 * 1024 * 1024,
        "max_output_file_bytes": 64 * 1024 * 1024,
        "max_aggregate_output_bytes": 256 * 1024 * 1024,
        "max_output_entries": 4096,
        "max_output_depth": 32,
        "max_timeout_seconds": 3600,
        "min_memory_bytes": 64 * 1024 * 1024,
        "max_memory_bytes": 64 * 1024 * 1024 * 1024,
        "open_files": 512,
        "max_input_paths": 256,
        "max_read_tree_entries": 100_000,
        "max_read_tree_depth": 64,
        "max_read_tree_path_bytes": 64 * 1024 * 1024,
        "max_command_parts": 256,
        "max_command_bytes": 1024 * 1024,
        "max_environment_keys": 64,
        "max_environment_bytes": 64 * 1024,
        "max_path_bytes": 64 * 1024 * 1024,
        "memory_poll_interval_milliseconds": 10,
        "kill_grace_milliseconds": 2000,
    }


def _policy_digest(policy: dict[str, int]) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": NATIVE_DARWIN_EXECUTOR_POLICY_V1,
                **policy,
            }
        )
    )


class NativeDarwinDeploymentV2Tests(unittest.TestCase):
    def test_executor_closure_roles_are_path_independent(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="pg-darwin-content-stable-roles-"
        ) as raw:
            root = Path(raw).resolve(strict=True)
            coordinator = root / "coordinator"
            coordinator.write_bytes(b"coordinator")
            coordinator.chmod(0o555)
            runtime = root / "runtime"
            runtime.write_bytes(b"runtime")
            runtime.chmod(0o444)
            configuration = replace(
                self.configuration,
                configuration_record_digest="",
                runner_executable_path=coordinator.as_posix(),
                runner_executable_digest=sha256_digest(
                    coordinator.read_bytes()
                ),
            ).with_digest()
            executor = object.__new__(NativeDarwinExecutorV2Arm64)

            def source_roles(
                directory: Path,
                payloads: tuple[tuple[str, bytes], ...],
            ) -> tuple[tuple[str, str], ...]:
                directory.mkdir()
                inventory = []
                for name, payload in payloads:
                    path = directory / name
                    path.write_bytes(payload)
                    path.chmod(0o444)
                    inventory.append(
                        NativeDarwinCriticalFileV2(
                            path=path.as_posix(),
                            digest=sha256_digest(payload),
                            size=len(payload),
                            mode=stat.S_IFREG | 0o444,
                            execute_permitted=False,
                        )
                    )
                with mock.patch.object(
                    NativeDarwinExecutorV2Arm64,
                    "deployment_critical_file_inventory",
                    return_value=tuple(inventory),
                ), mock.patch(
                    "proofgraph.verification_native_darwin_deployment_v2."
                    "native_darwin_executor_deployment_configuration_v2",
                    return_value=configuration,
                ):
                    sources = native_darwin_verification_critical_file_sources_v2(
                        executor=executor,
                        coordinator_runtime_files=(
                            ("coordinator.runner-executable", coordinator),
                            ("coordinator.runtime.0001", runtime),
                        ),
                    )
                return tuple(
                    (role, sha256_digest(path.read_bytes()))
                    for role, path in sources
                    if role.startswith("executor-closure-")
                )

            first = source_roles(
                root / "first",
                (("a", b"later-content"), ("z", b"earlier-content")),
            )
            relocated = source_roles(
                root / "relocated",
                (("a", b"earlier-content"), ("z", b"later-content")),
            )
            self.assertEqual(first, relocated)

    def test_shared_executor_and_coordinator_file_has_one_exact_role(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="pg-darwin-shared-critical-file-"
        ) as raw:
            root = Path(raw).resolve(strict=True)
            shared_python = root / "python3.14"
            shared_python.write_bytes(b"shared exact Python")
            shared_python.chmod(0o555)
            runtime = root / "runtime"
            runtime.write_bytes(b"coordinator runtime")
            runtime.chmod(0o444)
            other = root / "other"
            other.write_bytes(b"executor closure")
            other.chmod(0o444)
            configuration = replace(
                self.configuration,
                configuration_record_digest="",
                runner_executable_path=shared_python.as_posix(),
                runner_executable_digest=sha256_digest(shared_python.read_bytes()),
            ).with_digest()
            executor = object.__new__(NativeDarwinExecutorV2Arm64)
            inventory = (
                NativeDarwinCriticalFileV2(
                    path=shared_python.as_posix(),
                    digest=sha256_digest(shared_python.read_bytes()),
                    size=shared_python.stat().st_size,
                    mode=shared_python.stat().st_mode,
                    execute_permitted=True,
                ),
                NativeDarwinCriticalFileV2(
                    path=other.as_posix(),
                    digest=sha256_digest(other.read_bytes()),
                    size=other.stat().st_size,
                    mode=other.stat().st_mode,
                    execute_permitted=False,
                ),
            )
            coordinator = (
                ("coordinator.runner-executable", shared_python),
                ("coordinator.runtime.0001", runtime),
            )
            with mock.patch.object(
                NativeDarwinExecutorV2Arm64,
                "deployment_critical_file_inventory",
                return_value=inventory,
            ), mock.patch(
                "proofgraph.verification_native_darwin_deployment_v2."
                "native_darwin_executor_deployment_configuration_v2",
                return_value=configuration,
            ):
                sources = native_darwin_verification_critical_file_sources_v2(
                    executor=executor,
                    coordinator_runtime_files=coordinator,
                )
            by_path = {path: role for role, path in sources}
            self.assertEqual(len(by_path), 3)
            self.assertEqual(
                by_path[shared_python],
                "coordinator.runner-executable",
            )
            self.assertEqual(by_path[runtime], "coordinator.runtime.0001")
            self.assertTrue(by_path[other].startswith("executor-closure-"))

    @classmethod
    def setUpClass(cls) -> None:
        cls.checker_digest = _digest("darwin-operational-checker")
        cls.reproducer_checker_digest = _digest("darwin-reproduction-checker")
        cls.executor_implementation_digest = _digest("darwin-executor-implementation")
        cls.runner_implementation_digest = _digest("darwin-runner-implementation")
        cls.runner_executable_digest = _digest("darwin-runner-executable")
        cls.executor_interface_digest = _digest("darwin-executor-interface")
        cls.isolation_backend = "darwin-seatbelt-rlimit-arm64/2"
        policy = _policy()
        policy_digest = _policy_digest(policy)
        sandbox = _file_identity("/usr/bin/sandbox-exec", "sandbox-exec", 10)
        launcher = _file_identity("/usr/bin/python3", "launcher-python", 11)
        worker = _file_identity(
            "/opt/proofgraph/lib/native-darwin-worker.py",
            "native-darwin-worker",
            14,
        )
        launcher_runtime = {
            "path": "/opt/proofgraph/runtime.dat",
            "kind": "regular-file",
            "digest": _digest("launcher-runtime"),
            "entries": 1,
            "regular_file_bytes": 1,
            "mode": stat.S_IFREG | 0o444,
            "device": 1,
            "inode": 12,
        }
        configuration_object = {
            "schema_version": SCHEMA_VERSION,
            "profile": "proofgraph.native-darwin-executor/2",
            "interface_version": NATIVE_DARWIN_EXECUTOR_INTERFACE_V2,
            "isolation_backend": cls.isolation_backend,
            "native_machine": "arm64",
            "authority_eligible": False,
            "implementation_profile": "proofgraph.native-darwin-executor-arm64/2",
            "implementation_digest": cls.executor_implementation_digest,
            "memory_semantics": NATIVE_DARWIN_MEMORY_SEMANTICS_V2,
            "descriptor_closure": NATIVE_DARWIN_DESCRIPTOR_CLOSURE_V2,
            "process_identity": {
                "real_uid": 501,
                "effective_uid": 501,
                "real_gid": 20,
                "effective_gid": 20,
                "credential_taint_absent": True,
            },
            "policy": policy,
            "policy_digest": policy_digest,
            "execution_roots": (
                {
                    "path": "/private/var/tmp/proofgraph-execution",
                    "device": 1,
                    "inode": 13,
                    "mode": stat.S_IFDIR | 0o700,
                    "uid": 501,
                },
            ),
            "sandbox_exec": sandbox,
            "worker": worker,
            "launcher_python": launcher,
            "launcher_runtime_read_paths": (launcher_runtime,),
            "launcher_runtime_execute_paths": (),
            "executable_bindings": (
                {
                    "alias": "checker",
                    "path": "/opt/proofgraph/bin/checker",
                    "digest": cls.checker_digest,
                    "runtime_read_paths": (),
                    "runtime_execute_paths": (),
                },
                {
                    "alias": "reproduce",
                    "path": "/opt/proofgraph/bin/reproduce",
                    "digest": cls.reproducer_checker_digest,
                    "runtime_read_paths": (),
                    "runtime_execute_paths": (),
                },
            ),
            "fixed_device_reads": tuple(
                {
                    "path": path,
                    "mode": stat.S_IFCHR | 0o666,
                    "device": 2,
                    "inode": 30 + index,
                    "rdev": 40 + index,
                }
                for index, path in enumerate(
                    ("/dev/null", "/dev/urandom", "/dev/zero")
                )
            ),
            "fixed_environment_keys": NATIVE_DARWIN_FIXED_ENVIRONMENT_KEYS_V2,
        }
        executor_configuration_digest = sha256_digest(
            canonical_json_bytes(configuration_object)
        )
        cls.configuration = NativeDarwinExecutorDeploymentConfigurationV2(
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
            executor_interface_version=NATIVE_DARWIN_EXECUTOR_INTERFACE_V2,
            executor_interface_digest=cls.executor_interface_digest,
            executor_implementation_digest=cls.executor_implementation_digest,
            executor_configuration_digest=executor_configuration_digest,
            executor_configuration=configuration_object,
            executor_policy_digest=policy_digest,
            launcher_executable_path=launcher["path"],
            launcher_executable_digest=launcher["digest"],
            runner_profile="proofgraph.native-darwin-runner/2",
            runner_implementation_digest=cls.runner_implementation_digest,
            runner_executable_path=(
                "/opt/proofgraph/bin/native-darwin-runner"
            ),
            runner_executable_digest=cls.runner_executable_digest,
            isolation_backend=cls.isolation_backend,
            memory_semantics=NATIVE_DARWIN_MEMORY_SEMANTICS_V2,
            seatbelt_interface=NATIVE_DARWIN_SEATBELT_INTERFACE_V2,
            seatbelt_policy_profile="proofgraph.native-darwin-seatbelt-policy/2",
            seatbelt_policy_digest=_digest("darwin-seatbelt-policy"),
            isolation_policy_digest=_digest("darwin-isolation-policy"),
            resource_policy_digest=_digest("darwin-resource-policy"),
            network_policy_digest=_digest("darwin-network-policy"),
        ).with_digest()

        validator_implementation_digest = _digest("darwin-validator-implementation")
        reproducer_implementation_digest = _digest("darwin-reproducer-implementation")
        registry = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="test.validate",
                    validator_digest=_digest("darwin-logical-validator"),
                    implementation_digest=validator_implementation_digest,
                    toolchain_digest=_digest("darwin-validator-toolchain"),
                    supported_trust_classification=(
                        TrustClassification.EXTERNAL_CHECKED
                    ),
                ),
            ),
            reproducer_entries=(
                ReproducerEntry(
                    level=ReproductionLevel.RESULT_VERIFICATION,
                    runner_digest=_digest("darwin-reproducer-runner"),
                    allowed_command_digests=(_digest("darwin-command"),),
                    implementation_digest=reproducer_implementation_digest,
                    toolchain_digest=_digest("darwin-reproducer-toolchain"),
                ),
            ),
        ).with_digest()
        acceptance_policy = AcceptancePolicy(
            version="native-darwin-test/1",
            validator_registry_digest=registry.digest,
            required_validation_capabilities=("test.validate",),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.24.0",
            mathlib_revision="test",
            result_verification_required=True,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()

        critical_files = tuple(
            sorted(
                (
                    CriticalToolchainFileV2(
                        role=role,
                        absolute_path=path,
                        content_digest=digest,
                        size_bytes=1,
                        mode=0o555,
                        owner_uid=0,
                        owner_gid=0,
                        device=1,
                        inode=inode,
                        link_count=1,
                        mtime_ns=1,
                        ctime_ns=1,
                        executable=True,
                    )
                    for role, path, digest, inode in (
                        (
                            "checker",
                            "/opt/proofgraph/bin/checker",
                            cls.checker_digest,
                            20,
                        ),
                        (
                            "launcher",
                            "/usr/bin/python3",
                            launcher["digest"],
                            11,
                        ),
                        (
                            "reproducer",
                            "/opt/proofgraph/bin/reproduce",
                            cls.reproducer_checker_digest,
                            21,
                        ),
                        (
                            "runtime",
                            "/opt/proofgraph/runtime.dat",
                            launcher_runtime["digest"],
                            12,
                        ),
                        (
                            "coordinator.runner-executable",
                            "/opt/proofgraph/bin/native-darwin-runner",
                            cls.runner_executable_digest,
                            22,
                        ),
                        (
                            "coordinator.runtime.0001",
                            "/opt/proofgraph/lib/python-runtime.py",
                            _digest("darwin-coordinator-runtime"),
                            23,
                        ),
                        (
                            "sandbox",
                            "/usr/bin/sandbox-exec",
                            sandbox["digest"],
                            10,
                        ),
                        (
                            "worker",
                            worker["path"],
                            worker["digest"],
                            14,
                        ),
                    )
                ),
                key=lambda item: (item.role, item.absolute_path),
            )
        )
        toolchain_manifest_digest = critical_toolchain_manifest_digest(critical_files)
        cls.environment = NativeDarwinVerificationEnvironmentManifestV2(
            operating_system="darwin",
            architecture="arm64",
            kernel_release="25.6.0",
            macos_product_version="26.0",
            macos_build_version="25A000",
            isolation_backend=cls.isolation_backend,
            executor_interface_digest=cls.executor_interface_digest,
            executor_implementation_digest=cls.executor_implementation_digest,
            executor_configuration_digest=executor_configuration_digest,
            coordinator_runtime_implementation_digest=cls.runner_implementation_digest,
            toolchain_manifest_digest=toolchain_manifest_digest,
            critical_files=critical_files,
        ).with_digest()

        core = tuple(
            sorted(
                {
                    cls.executor_implementation_digest,
                    launcher["digest"],
                    cls.runner_implementation_digest,
                    cls.runner_executable_digest,
                    verification_execution_v2_implementation_digest(),
                    reproduction_v3_issuer_implementation_digest(),
                }
            )
        )
        domain = tuple(
            sorted(
                {
                    cls.checker_digest,
                    cls.reproducer_checker_digest,
                    validator_implementation_digest,
                    reproducer_implementation_digest,
                }
            )
        )
        profile = VerifierProfileV2(
            profile_id="proofgraph.native-darwin-baseline",
            profile_version=2,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
            isolation_backend=cls.isolation_backend,
            executor_interface_digest=cls.executor_interface_digest,
            executor_implementation_digest=cls.executor_implementation_digest,
            runner_implementation_digest=cls.runner_implementation_digest,
            critical_component_digests=tuple(sorted({*core, *domain})),
            toolchain_manifest_digest=toolchain_manifest_digest,
            checker_identity_digests=tuple(
                sorted({cls.checker_digest, cls.reproducer_checker_digest})
            ),
            validator_registry_digest=registry.digest,
            verification_policy_digest=acceptance_policy.digest,
            isolation_policy_digest=cls.configuration.isolation_policy_digest,
            resource_policy_digest=cls.configuration.resource_policy_digest,
            network_policy_digest=cls.configuration.network_policy_digest,
            required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        ).with_digest()
        cls.candidate = NativeDarwinVerifierCandidateV2(
            profile=profile,
            deployment_configuration=cls.configuration,
            environment_manifest=cls.environment,
            deployment_configuration_record_digest=(
                cls.configuration.configuration_record_digest
            ),
            deployment_configuration_digest=executor_configuration_digest,
            environment_manifest_digest=cls.environment.environment_manifest_digest,
            toolchain_manifest_digest=toolchain_manifest_digest,
            runtime_closure_digest=_native_darwin_runtime_closure_digest_v2(
                cls.configuration,
                cls.environment,
            ),
            validator_registry=registry,
            acceptance_policy=acceptance_policy,
            operational_corpus_digest=_digest("darwin-operational-corpus"),
            operational_validator_checker_identity_digests=(cls.checker_digest,),
            reproduction_only_checker_identity_digests=(
                cls.reproducer_checker_digest,
            ),
            reproducer_executable_bindings=(
                ReproducerExecutableBindingV2(
                    runner_digest=_digest("darwin-reproducer-runner"),
                    executable_alias="reproduce",
                    executable_digest=cls.reproducer_checker_digest,
                ),
            ),
            core_component_digests=core,
            domain_component_digests=domain,
        ).with_digest()

        external = {
            "environment": _digest("darwin-environment-evidence"),
            "toolchain": _digest("darwin-toolchain-closure-evidence"),
            "containment": _digest("darwin-containment-evidence"),
            "signing": _digest("darwin-runner-signing-evidence"),
            "seatbelt": _digest("darwin-seatbelt-review-evidence"),
            "operator": _digest("darwin-operator-installation-execution-evidence"),
            "storage": _digest("darwin-evidence-storage-durability-custody"),
            "lifecycle": _digest("darwin-lifecycle-cleanup-recovery-evidence"),
            "monitoring": _digest("darwin-operational-monitoring-plan"),
            "closure_a": _digest("darwin-runtime-closure-evidence-a"),
            "closure_b": _digest("darwin-runtime-closure-evidence-b"),
        }
        cls.external = external
        qualification_report = NativeDarwinQualificationReportV2(
            candidate_digest=cls.candidate.candidate_digest,
            profile_digest=profile.profile_digest,
            deployment_configuration_digest=executor_configuration_digest,
            environment_manifest_digest=cls.environment.environment_manifest_digest,
            toolchain_manifest_digest=toolchain_manifest_digest,
            runtime_closure_digest=cls.candidate.runtime_closure_digest,
            operational_corpus_digest=cls.candidate.operational_corpus_digest,
            operational_qualification_report_digest=_digest(
                "darwin-operational-qualification-report"
            ),
            operational_qualification_archive_digest=_digest(
                "darwin-operational-qualification-archive"
            ),
            operational_validator_checker_identity_digests=(cls.checker_digest,),
            reproduction_only_checker_identity_digests=(
                cls.reproducer_checker_digest,
            ),
            capability_report_digest=_digest("darwin-capability-report"),
            qualification_suite_digest=_digest("darwin-qualification-suite"),
            evidence_digests=(_digest("darwin-qualification-evidence"),),
            identity_blob_digests=(_digest("darwin-qualification-identity-blob"),),
            verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
            capability_evidence=tuple(
                QualificationCapabilityEvidenceV2(
                    capability=capability,
                    direct_evidence_digests=(
                        _digest(f"darwin-direct-evidence:{capability}"),
                    ),
                    structural_evidence_digests=(),
                )
                for capability in BASELINE_VERIFIER_CAPABILITIES
            ),
        ).with_digest()
        cls.qualification_report = qualification_report
        cls.runtime_closure_review = review_native_darwin_runtime_closure_v2(
            candidate=cls.candidate,
            closure_basis_artifacts=(
                (
                    NativeDarwinRuntimeClosureBasisV2.EXACT_RUNTIME_FILE_INVENTORY,
                    b"darwin-runtime-closure-evidence-a",
                ),
            ),
            external_closure_evidence=(
                b"darwin-runtime-closure-evidence-b",
            ),
            reviewer_conclusion=(
                NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            reviewed_by="independent-native-darwin-closure-reviewer",
            reviewed_at="2026-08-29T11:00:00Z",
            reviewer_statement=(
                "Reviewed the exact declarative native Darwin runtime closure."
            ),
        )
        cls.qualification_output_manifest = (
            native_darwin_qualification_output_manifest_fixture(
                candidate=cls.candidate,
                runtime_closure_review=cls.runtime_closure_review,
                qualification_report=qualification_report,
                qualification_archive_digest=_digest(
                    "darwin-qualification-archive"
                ),
                qualification_archive_manifest_digest=_digest(
                    "darwin-qualification-archive-manifest"
                ),
                qualification_archive_size=len(b"darwin-qualification-archive"),
            )
        )
        cls.review = ReviewedNativeDarwinVerifierDeploymentV2(
            candidate=cls.candidate,
            candidate_digest=cls.candidate.candidate_digest,
            profile_digest=profile.profile_digest,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
            isolation_backend=cls.isolation_backend,
            deployment_configuration_record_digest=(
                cls.configuration.configuration_record_digest
            ),
            deployment_configuration_digest=executor_configuration_digest,
            environment_manifest_digest=cls.environment.environment_manifest_digest,
            toolchain_manifest_digest=toolchain_manifest_digest,
            runtime_closure_digest=cls.candidate.runtime_closure_digest,
            runtime_closure_review=cls.runtime_closure_review,
            runtime_closure_review_digest=(
                cls.runtime_closure_review.runtime_closure_review_digest
            ),
            qualification_output_manifest=(
                cls.qualification_output_manifest.to_dict()
            ),
            qualification_output_manifest_digest=(
                cls.qualification_output_manifest.output_manifest_digest
            ),
            operational_corpus_digest=cls.candidate.operational_corpus_digest,
            operational_validator_checker_identity_digests=(cls.checker_digest,),
            reproduction_only_checker_identity_digests=(
                cls.reproducer_checker_digest,
            ),
            qualification_archive_kind=NATIVE_DARWIN_QUALIFICATION_ARCHIVE_KIND_V2,
            qualification_archive_digest=_digest("darwin-qualification-archive"),
            qualification_archive_manifest_digest=_digest(
                "darwin-qualification-archive-manifest"
            ),
            qualification_report=qualification_report,
            qualification_report_digest=qualification_report.report_digest,
            operational_qualification_report_digest=(
                qualification_report.operational_qualification_report_digest
            ),
            operational_qualification_archive_digest=(
                qualification_report.operational_qualification_archive_digest
            ),
            capability_report_digest=qualification_report.capability_report_digest,
            qualification_suite_digest=qualification_report.qualification_suite_digest,
            qualification_evidence_digests=qualification_report.evidence_digests,
            qualification_identity_blob_digests=(
                qualification_report.identity_blob_digests
            ),
            verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
            environment_evidence_digest=external["environment"],
            toolchain_closure_evidence_digest=external["toolchain"],
            containment_evidence_digest=external["containment"],
            runner_signing_evidence_digest=external["signing"],
            seatbelt_policy_review_evidence_digest=external["seatbelt"],
            operator_installation_execution_evidence_digest=external["operator"],
            evidence_storage_durability_custody_digest=external["storage"],
            lifecycle_cleanup_recovery_evidence_digest=external["lifecycle"],
            operational_monitoring_plan_digest=external["monitoring"],
            runtime_closure_evidence_digests=tuple(
                sorted({external["closure_a"], external["closure_b"]})
            ),
            retained_external_evidence_digests=tuple(sorted(external.values())),
            reviewer_conclusion=(
                NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            reviewed_by="independent-native-darwin-reviewer",
            reviewed_at="2026-08-29T12:00:00Z",
            reviewer_statement=(
                "Reviewed the exact native Darwin baseline evidence closure."
            ),
        ).with_digest()

    def test_records_bind_exact_baseline_and_remain_authority_inert(self) -> None:
        self.assertEqual(
            self.candidate.profile.required_capabilities,
            BASELINE_VERIFIER_CAPABILITIES,
        )
        self.assertEqual(
            self.candidate.environment_manifest,
            self.environment,
        )
        self.assertEqual(
            self.review.retained_external_evidence_digests,
            tuple(sorted(self.external.values())),
        )
        for record in (self.configuration, self.candidate, self.review):
            with self.subTest(record=type(record).__name__):
                self.assertTrue(record.verify_digest())
                self.assertEqual(record.authority_effect, "none")
                self.assertFalse(record.approval_created)
                self.assertFalse(record.activation_created)
                self.assertFalse(record.claim_status_modified)
                self.assertFalse(record.research_journal_modified)

    def test_framework_evidence_issuers_are_exact_core_components(self) -> None:
        issuers = (
            verification_execution_v2_implementation_digest(),
            reproduction_v3_issuer_implementation_digest(),
        )
        for issuer in issuers:
            with self.subTest(issuer=issuer):
                self.assertEqual(
                    self.candidate.core_component_digests.count(issuer), 1
                )
                self.assertEqual(
                    self.candidate.profile.critical_component_digests.count(issuer),
                    1,
                )
                self.assertNotIn(issuer, self.candidate.domain_component_digests)
                with self.assertRaisesRegex(
                    SchemaValidationError, "framework issuer identity"
                ):
                    replace(
                        self.candidate,
                        candidate_digest="",
                        core_component_digests=tuple(
                            item
                            for item in self.candidate.core_component_digests
                            if item != issuer
                        ),
                        domain_component_digests=tuple(
                            sorted(
                                {*self.candidate.domain_component_digests, issuer}
                            )
                        ),
                    )

    def test_typed_runtime_closure_review_is_candidate_bound_and_nontrace(self) -> None:
        closure = self.runtime_closure_review
        self.assertEqual(closure.candidate, self.candidate)
        self.assertEqual(
            closure.runtime_closure_digest, self.candidate.runtime_closure_digest
        )
        self.assertFalse(closure.trace_only_evidence_accepted)
        with self.assertRaisesRegex(
            SchemaValidationError,
            "reject trace-only evidence",
        ):
            replace(
                closure,
                runtime_closure_review_digest="",
                trace_only_evidence_accepted=True,
            )
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error,
            "distinct artifacts",
        ):
            review_native_darwin_runtime_closure_v2(
                candidate=self.candidate,
                closure_basis_artifacts=(
                    (
                        NativeDarwinRuntimeClosureBasisV2.EXACT_RUNTIME_FILE_INVENTORY,
                        b"same-closure-evidence",
                    ),
                ),
                external_closure_evidence=(b"same-closure-evidence",),
                reviewer_conclusion=(
                    NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-native-darwin-closure-reviewer",
                reviewed_at="2026-08-29T11:00:00Z",
                reviewer_statement="Reviewed the declarative closure evidence.",
            )
        with self.assertRaisesRegex(
            SchemaValidationError,
            "differs from the exact reviewed candidate or digest",
        ):
            replace(
                self.review,
                deployment_review_digest="",
                runtime_closure_review_digest=_digest("substituted-closure-review"),
            )

    def test_review_requires_the_exact_completed_qualification_manifest(self) -> None:
        with self.assertRaisesRegex(
            SchemaValidationError,
            "differs from the retained completion manifest",
        ):
            replace(
                self.review,
                deployment_review_digest="",
                qualification_output_manifest_digest=_digest(
                    "substituted-output-manifest"
                ),
            )

        foreign = replace(
            self.qualification_output_manifest,
            output_manifest_digest="",
            qualification_archive_digest=_digest("foreign-archive"),
        ).with_digest()
        with self.assertRaisesRegex(
            SchemaValidationError,
            "qualification_archive_digest.*differs",
        ):
            replace(
                self.review,
                deployment_review_digest="",
                qualification_output_manifest=foreign.to_dict(),
                qualification_output_manifest_digest=(
                    foreign.output_manifest_digest
                ),
            )

    def test_specific_and_union_canonical_round_trips(self) -> None:
        cases = (
            (
                self.configuration,
                native_darwin_executor_deployment_configuration_v2_bytes,
                parse_native_darwin_executor_deployment_configuration_v2,
            ),
            (
                self.candidate,
                native_darwin_verifier_candidate_v2_bytes,
                parse_native_darwin_verifier_candidate_v2,
            ),
            (
                self.runtime_closure_review,
                native_darwin_runtime_closure_review_v2_bytes,
                parse_native_darwin_runtime_closure_review_v2,
            ),
            (
                self.review,
                reviewed_native_darwin_verifier_deployment_v2_bytes,
                parse_reviewed_native_darwin_verifier_deployment_v2,
            ),
        )
        for record, encoder, parser in cases:
            with self.subTest(record=type(record).__name__):
                payload = encoder(record)
                self.assertEqual(payload, canonical_json_bytes(record.to_dict()))
                self.assertEqual(parser(payload), record)
                self.assertEqual(parse_native_darwin_deployment_record(payload), record)
                self.assertEqual(native_darwin_deployment_record_bytes(record), payload)

    def test_parser_rejects_noncanonical_and_hostile_payloads(self) -> None:
        payload = native_darwin_verifier_candidate_v2_bytes(self.candidate)
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error, "canonical JSON object"
        ):
            parse_native_darwin_deployment_record(payload + b"\n")
        duplicate = payload.replace(b"{", b'{"schema_version":1,', 1)
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error, "strict bounded"
        ):
            parse_native_darwin_deployment_record(duplicate)
        with self.assertRaisesRegex(NativeDarwinDeploymentV2Error, "unsupported"):
            parse_native_darwin_deployment_record(
                canonical_json_bytes({"record_type": "proofgraph.unknown/1"})
            )
        tampered = self.candidate.to_dict()
        tampered["runtime_closure_digest"] = _digest("attacker-closure")
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error, "malformed or misbound"
        ):
            parse_native_darwin_deployment_record(canonical_json_bytes(tampered))
        with self.assertRaisesRegex(
            SchemaValidationError, "runtime_closure_digest"
        ):
            replace(
                self.candidate,
                candidate_digest="",
                runtime_closure_digest=_digest("self-consistent-attacker-closure"),
            ).with_digest()
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error, "absent or excessive"
        ):
            parse_native_darwin_deployment_record(
                b"x" * (MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES + 1)
            )
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error, "not an exact"
        ):
            parse_native_darwin_executor_deployment_configuration_v2(payload)

    def test_configuration_is_reconstructable_and_discloses_darwin_limits(self) -> None:
        raw = self.configuration.executor_configuration
        self.assertEqual(
            sha256_digest(canonical_json_bytes(dict(raw))),
            self.configuration.executor_configuration_digest,
        )
        self.assertFalse(self.configuration.supported_sandbox_interface)
        self.assertFalse(self.configuration.aggregate_kernel_memory_enforced)
        self.assertFalse(self.configuration.socket_capability_denied)
        self.assertFalse(self.configuration.same_process_reexecution_denied)
        with self.assertRaisesRegex(SchemaValidationError, "cannot claim"):
            replace(
                self.configuration,
                configuration_record_digest="",
                supported_sandbox_interface=True,
            )
        changed = dict(raw)
        changed["authority_eligible"] = True
        with self.assertRaisesRegex(SchemaValidationError, "must remain false"):
            replace(
                self.configuration,
                configuration_record_digest="",
                executor_configuration=changed,
                executor_configuration_digest=sha256_digest(
                    canonical_json_bytes(changed)
                ),
            )
        changed_policy = dict(raw["policy"])
        changed_policy.pop("open_files")
        changed = dict(raw)
        changed["policy"] = changed_policy
        with self.assertRaisesRegex(SchemaValidationError, "inexact object"):
            replace(
                self.configuration,
                configuration_record_digest="",
                executor_configuration=changed,
                executor_configuration_digest=sha256_digest(
                    canonical_json_bytes(changed)
                ),
            )
        changed_identity = dict(raw["process_identity"])
        changed_identity["real_uid"] = 0
        changed_identity["effective_uid"] = 0
        changed = dict(raw)
        changed["process_identity"] = changed_identity
        with self.assertRaisesRegex(SchemaValidationError, "equal nonzero"):
            replace(
                self.configuration,
                configuration_record_digest="",
                executor_configuration=changed,
                executor_configuration_digest=sha256_digest(
                    canonical_json_bytes(changed)
                ),
            )
        changed_identity = dict(raw["process_identity"])
        changed_identity["credential_taint_absent"] = False
        changed = dict(raw)
        changed["process_identity"] = changed_identity
        with self.assertRaisesRegex(
            SchemaValidationError, "untainted credential history"
        ):
            replace(
                self.configuration,
                configuration_record_digest="",
                executor_configuration=changed,
                executor_configuration_digest=sha256_digest(
                    canonical_json_bytes(changed)
                ),
            )
        mismatched_root = dict(raw["execution_roots"][0])
        mismatched_root["uid"] = 502
        changed = dict(raw)
        changed["execution_roots"] = (mismatched_root,)
        with self.assertRaisesRegex(
            SchemaValidationError, "retained unprivileged process UID"
        ):
            replace(
                self.configuration,
                configuration_record_digest="",
                executor_configuration=changed,
                executor_configuration_digest=sha256_digest(
                    canonical_json_bytes(changed)
                ),
            )
        missing_worker = dict(raw)
        missing_worker.pop("worker")
        with self.assertRaisesRegex(SchemaValidationError, "inexact object"):
            replace(
                self.configuration,
                configuration_record_digest="",
                executor_configuration=missing_worker,
                executor_configuration_digest=sha256_digest(
                    canonical_json_bytes(missing_worker)
                ),
            )

    def test_candidate_rejects_profile_partition_and_environment_drift(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "checker partitions"):
            replace(
                self.candidate,
                candidate_digest="",
                operational_validator_checker_identity_digests=(
                    self.checker_digest,
                    self.reproducer_checker_digest,
                ),
                reproduction_only_checker_identity_digests=(
                    self.reproducer_checker_digest,
                ),
            )
        with self.assertRaisesRegex(
            SchemaValidationError, "component role sets must be disjoint"
        ):
            replace(
                self.candidate,
                candidate_digest="",
                domain_component_digests=tuple(
                    sorted(
                        {
                            *self.candidate.domain_component_digests,
                            self.executor_implementation_digest,
                        }
                    )
                ),
            )
        changed_environment = replace(
            self.environment,
            environment_manifest_digest="",
            kernel_release="25.7.0",
        ).with_digest()
        with self.assertRaisesRegex(
            SchemaValidationError, "environment_manifest_digest"
        ):
            replace(
                self.candidate,
                candidate_digest="",
                environment_manifest=changed_environment,
            )
        high_profile = replace(
            self.candidate.profile,
            profile_digest="",
            assurance_tier=VerifierAssuranceTier.HIGH_ASSURANCE,
            required_capabilities=tuple(
                sorted(
                    {
                        *BASELINE_VERIFIER_CAPABILITIES,
                        "host.immutable-attestation",
                        "memory.aggregate-kernel-enforced",
                        "network.socket-capability-denied",
                        "recovery.fail-closed-qualified",
                        "sandbox.supported-interface",
                    }
                )
            ),
        ).with_digest()
        with self.assertRaisesRegex(SchemaValidationError, "assurance_tier"):
            replace(
                self.candidate,
                candidate_digest="",
                profile=high_profile,
            )

    def test_review_rejects_incomplete_or_reused_external_evidence(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "qualification report"):
            replace(
                self.review,
                deployment_review_digest="",
                verified_capabilities=BASELINE_VERIFIER_CAPABILITIES[:-1],
            )
        with self.assertRaisesRegex(SchemaValidationError, "exact candidate"):
            replace(
                self.review,
                deployment_review_digest="",
                runtime_closure_digest=_digest("substituted-runtime-closure"),
            )
        substituted_report = replace(
            self.qualification_report,
            report_digest="",
            capability_report_digest=_digest("substituted-capability-report"),
        ).with_digest()
        with self.assertRaisesRegex(SchemaValidationError, "qualification report"):
            replace(
                self.review,
                deployment_review_digest="",
                qualification_report=substituted_report,
            )
        with self.assertRaisesRegex(SchemaValidationError, "distinct categorized"):
            replace(
                self.review,
                deployment_review_digest="",
                runner_signing_evidence_digest=(
                    self.review.containment_evidence_digest
                ),
            )
        with self.assertRaisesRegex(SchemaValidationError, "external-evidence closure"):
            replace(
                self.review,
                deployment_review_digest="",
                retained_external_evidence_digests=(
                    self.review.environment_evidence_digest,
                ),
            )
        with self.assertRaisesRegex(SchemaValidationError, "valid timestamp"):
            replace(
                self.review,
                deployment_review_digest="",
                reviewed_at="2026-02-31T00:00:00Z",
            )
        with self.assertRaisesRegex(SchemaValidationError, "approval_created"):
            replace(
                self.review,
                deployment_review_digest="",
                approval_created=True,
            )


if __name__ == "__main__":
    unittest.main()
