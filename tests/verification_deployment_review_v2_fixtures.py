"""Shared exact V2 deployment-review fixtures for authority-chain tests."""

from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Mapping
import tempfile
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    ExecutorCriticalFileV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Policy,
)
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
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
from proofgraph.verification_reproducer_binding_v2 import (
    ReproducerExecutableBindingV2,
)
from proofgraph.verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierProfileV2,
)
from proofgraph.verification_deployment_review_v2 import (
    DeploymentReviewConclusionV2,
    MacBuildProvenanceBasisEvidenceV2,
    MacBuildProvenanceBasisV2,
    MacHostContainmentEvidenceV2,
    MacHostRuntimeClosureBasisEvidenceV2,
    MacHostRuntimeClosureBasisV2,
    MacRunnerSigningEvidenceV2,
    NativeRuntimeClosureBasisEvidenceV2,
    NativeRuntimeClosureBasisV2,
    NativePreControlRuntimeClosureReviewV2,
    ReviewedVerifierDeploymentV4,
    review_native_pre_control_runtime_closure_v2,
)
from proofgraph.verification_deployment_v2 import (
    MacHostedLinuxVMVerifierCandidateV2,
    NativeLinuxVerifierCandidateV2,
    compose_native_linux_verifier_candidate_v2,
    verifier_candidate_v2_bytes,
)
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalExecutionTransportV2,
    OperationalInputSourceV2,
    OperationalQualificationArchiveV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalSemanticOutcomeV2,
    export_operational_qualification_archive_v2,
    import_operational_qualification_archive_v2,
    review_operational_qualification_bundle_v2,
    run_operational_qualification_v2,
)
from proofgraph.verification_native_linux_operator_v2 import (
    NativeLinuxQualificationOutputArtifactV2,
    NativeLinuxQualificationOutputManifestV2,
)
from proofgraph.verification_macos_vm_operator_v2 import (
    MacHostedLinuxVMQualificationOutputManifestV2,
    MacHostedLinuxVMQualificationRequestV2,
    MacOSVMQualificationHostArtifactV2,
    MacOSVMQualificationOutputArtifactV2,
)
from proofgraph.verification_qualification_archive_v2 import (
    LINUX_QUALIFICATION_BUNDLE_KIND_V2,
    MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
)
from proofgraph.verification_qualification_v2 import (
    QualificationCapabilityEvidenceV2,
    QualificationEvidenceBlobV2,
    VerificationQualificationReportV2,
)
from proofgraph.verification_vm_qualification_v2 import (
    MacHostedLinuxVMQualificationReportV2,
)
from proofgraph.verification_runtime_v2 import (
    local_executor_v2_interface_digest,
    verification_runtime_v2_implementation_digest,
)
from proofgraph.verification_execution_v2 import (
    AUDIT_RESULT_RECORD_V2,
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
)
from proofgraph.verifier_vm_image_build_v2 import (
    LinuxVerifierVMArtifactVerificationV2,
    LinuxVerifierVMBuildReviewBundleV2,
    LinuxVerifierVMRootAssemblyPlanV2,
    create_build_review_bundle_v2,
    init_compile_plan_v2,
    root_filesystem_assembly_plan_v2,
)


def fixture_digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def make_native_qualification_output_manifest_v2(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    runtime_closure_review: NativePreControlRuntimeClosureReviewV2,
    qualification_archive_digest: str,
    qualification_archive_manifest_digest: str,
    qualification_report_digest: str,
    operational_corpus_digest: str,
    label: str,
) -> NativeLinuxQualificationOutputManifestV2:
    """Build one internally bound synthetic completion manifest for fixtures."""

    candidate_payload = canonical_json_bytes(candidate.to_dict())
    closure_payload = canonical_json_bytes(runtime_closure_review.to_dict())
    request_payload = f"fixture request:{label}".encode("utf-8")
    corpus_payload = f"fixture corpus:{label}".encode("utf-8")
    corpus_archive_digest = sha256_digest(corpus_payload)
    roots = tuple(
        sorted(
            item["path"]
            for item in candidate.deployment_configuration.configuration[
                "execution_roots"
            ]
        )
    )
    qualification_root = roots[0].rstrip("/") + "/qualification-review-fixture"
    artifacts = (
        NativeLinuxQualificationOutputArtifactV2(
            relative_path="candidate.json",
            role="candidate",
            payload_digest=sha256_digest(candidate_payload),
            size_bytes=len(candidate_payload),
        ),
        NativeLinuxQualificationOutputArtifactV2(
            relative_path="operational-corpus-input-v2.json",
            role="operational-corpus-input",
            payload_digest=corpus_archive_digest,
            size_bytes=len(corpus_payload),
        ),
        NativeLinuxQualificationOutputArtifactV2(
            relative_path="qualification.tar",
            role="qualification-archive",
            payload_digest=qualification_archive_digest,
            size_bytes=1,
        ),
        NativeLinuxQualificationOutputArtifactV2(
            relative_path="request.json",
            role="request",
            payload_digest=sha256_digest(request_payload),
            size_bytes=len(request_payload),
        ),
        NativeLinuxQualificationOutputArtifactV2(
            relative_path="runtime-closure-review.json",
            role="runtime-closure-review",
            payload_digest=sha256_digest(closure_payload),
            size_bytes=len(closure_payload),
        ),
    )
    return NativeLinuxQualificationOutputManifestV2(
        request_digest=fixture_digest(f"{label}-qualification-request"),
        candidate_digest=candidate.candidate_digest,
        operator_implementation_digest=fixture_digest(
            f"{label}-qualification-operator"
        ),
        runtime_closure_review_digest=(
            runtime_closure_review.runtime_closure_review_digest
        ),
        operational_corpus_input_archive_digest=corpus_archive_digest,
        operational_corpus_digest=operational_corpus_digest,
        qualification_archive_digest=qualification_archive_digest,
        qualification_archive_manifest_digest=(
            qualification_archive_manifest_digest
        ),
        qualification_report_digest=qualification_report_digest,
        execution_roots=roots,
        qualification_root=qualification_root,
        artifacts=artifacts,
    ).with_digest()


def make_macos_vm_qualification_output_manifest_v2(
    *,
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    build_review_bundle: LinuxVerifierVMBuildReviewBundleV2,
    qualification_archive_digest: str,
    qualification_archive_manifest_digest: str,
    qualification_report_digest: str,
    lifecycle_report_digest: str,
    operational_corpus_digest: str,
    label: str,
) -> MacHostedLinuxVMQualificationOutputManifestV2:
    """Build one structurally exact, explicitly synthetic Mac completion record.

    Product review never calls this helper.  The synthetic request and corpus
    bytes let authority-chain unit tests exercise exact role/path/payload
    binding without claiming that a VM was booted or that an external review
    occurred.  The resulting producer record remains authority-inert.
    """

    candidate_payload = verifier_candidate_v2_bytes(candidate)
    build_payload = build_review_bundle.to_bytes()
    corpus_payload = f"synthetic Mac corpus input:{label}".encode("utf-8")
    corpus_archive_digest = sha256_digest(corpus_payload)
    host = candidate.host_configuration
    role_keys = {
        "initial-ramdisk": "initial_ramdisk",
        "kernel": "kernel",
        "root-filesystem": "root_filesystem",
        "runner": "runner",
    }
    host_artifacts = tuple(
        MacOSVMQualificationHostArtifactV2(
            role=role,
            absolute_path=host[key]["path"],
            content_digest=host[key]["digest"],
        )
        for role, key in sorted(role_keys.items())
    )
    fixture_root = "/proofgraph-test-fixtures/macos-vm-review"
    request = MacHostedLinuxVMQualificationRequestV2(
        profile_id=candidate.profile.profile_id,
        profile_version=candidate.profile.profile_version,
        operator_implementation_digest=fixture_digest(f"{label}-Mac-operator"),
        expected_candidate_digest=candidate.candidate_digest,
        candidate_path=f"{fixture_root}/candidate.json",
        operational_corpus_input_archive_path=f"{fixture_root}/corpus.json",
        operational_corpus_input_archive_digest=corpus_archive_digest,
        operational_corpus_digest=operational_corpus_digest,
        build_review_bundle_path=f"{fixture_root}/build-review.json",
        build_review_bundle_digest=build_review_bundle.bundle_digest,
        image_manifest_digest=candidate.image_manifest.manifest_digest,
        host_configuration_digest=candidate.host_configuration_digest,
        host_artifacts=host_artifacts,
        temporary_parent=host["temporary_parent"]["path"],
        publication_directory=f"{fixture_root}/publication",
    ).with_digest()
    request_payload = request.to_bytes()
    artifacts = tuple(
        sorted(
            (
                MacOSVMQualificationOutputArtifactV2(
                    relative_path="build-review.json",
                    role="build-review-bundle",
                    payload_digest=sha256_digest(build_payload),
                    size_bytes=len(build_payload),
                ),
                MacOSVMQualificationOutputArtifactV2(
                    relative_path="candidate.json",
                    role="candidate",
                    payload_digest=sha256_digest(candidate_payload),
                    size_bytes=len(candidate_payload),
                ),
                MacOSVMQualificationOutputArtifactV2(
                    relative_path="operational-corpus-input-v2.json",
                    role="operational-corpus-input",
                    payload_digest=corpus_archive_digest,
                    size_bytes=len(corpus_payload),
                ),
                MacOSVMQualificationOutputArtifactV2(
                    relative_path="qualification.tar",
                    role="qualification-archive",
                    payload_digest=qualification_archive_digest,
                    size_bytes=1,
                ),
                MacOSVMQualificationOutputArtifactV2(
                    relative_path="request.json",
                    role="request",
                    payload_digest=sha256_digest(request_payload),
                    size_bytes=len(request_payload),
                ),
            ),
            key=lambda item: item.relative_path,
        )
    )
    return MacHostedLinuxVMQualificationOutputManifestV2(
        request_digest=request.request_digest,
        candidate_digest=candidate.candidate_digest,
        operator_implementation_digest=request.operator_implementation_digest,
        operational_corpus_input_archive_digest=corpus_archive_digest,
        operational_corpus_digest=operational_corpus_digest,
        build_review_bundle_digest=build_review_bundle.bundle_digest,
        image_manifest_digest=candidate.image_manifest.manifest_digest,
        host_configuration_digest=candidate.host_configuration_digest,
        qualification_archive_digest=qualification_archive_digest,
        qualification_archive_manifest_digest=qualification_archive_manifest_digest,
        qualification_report_digest=qualification_report_digest,
        lifecycle_report_digest=lifecycle_report_digest,
        artifacts=artifacts,
    ).with_digest()


_FIXTURE_OPERATIONAL_ARCHIVES: dict[str, object] = {}
_FIXTURE_MAC_OPERATIONAL_ARCHIVES: dict[
    str, tuple[OperationalQualificationArchiveV2, object]
] = {}


def register_fixture_mac_operational_archive_v2(
    *,
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    archive: OperationalQualificationArchiveV2,
) -> None:
    """Retain one synthetic exact VM archive after the real shared decoder.

    This fixture path never represents a live-host qualification seal.  It
    exists only so runtime/authority unit tests carry an internally consistent
    Mac VM operational corpus, report, archive, and checker partition.
    """

    if type(candidate) is not MacHostedLinuxVMVerifierCandidateV2:
        raise AssertionError("Mac operational fixture candidate is inexact")
    if type(archive) is not OperationalQualificationArchiveV2:
        raise AssertionError("Mac operational fixture archive is inexact")
    restored = import_operational_qualification_archive_v2(archive)
    report = review_operational_qualification_bundle_v2(restored)
    timeout_command = next(
        (
            item
            for item in candidate.guest_bootstrap.command_registry.commands
            if item.command_spec_digest
            == candidate.operational_timeout_command_spec_digest
        ),
        None,
    )
    timeout_argv = tuple(
        "timeout_control.py" if item == "{timeout_driver}" else item
        for item in restored.corpus.timeout_control_argv_template
    )
    bindings = {
        item.alias: item.digest
        for item in candidate.guest_bootstrap.executable_bindings
    }
    if (
        report.execution_transport
        is not OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM
        or report.profile_digest != candidate.profile.profile_digest
        or report.environment_manifest_digest
        != candidate.image_manifest.environment_manifest_digest
        or report.deployment_configuration_digest
        != candidate.host_configuration_digest
        or report.validator_registry_digest
        != candidate.profile.validator_registry_digest
        or report.acceptance_policy_digest
        != candidate.profile.verification_policy_digest
        or report.corpus_digest != candidate.operational_corpus_digest
        or report.checker_identity_digests
        != candidate.profile.checker_identity_digests
        or report.operational_validator_checker_identity_digests
        != candidate.operational_validator_checker_identity_digests
        or report.reproduction_only_checker_identity_digests
        != candidate.reproduction_only_checker_identity_digests
        or restored.corpus.timeout_control_executable_alias
        != candidate.operational_timeout_executable_alias
        or restored.corpus.timeout_control_seconds
        != candidate.operational_timeout_seconds
        or restored.corpus.timeout_control_memory_bytes
        != candidate.operational_timeout_memory_bytes
        or timeout_command is None
        or timeout_command.command != timeout_argv
        or bindings.get(candidate.operational_timeout_executable_alias)
        != restored.corpus.timeout_control_executable_digest
        or restored.timeout_evidence.executable_alias
        != candidate.operational_timeout_executable_alias
        or restored.timeout_evidence.timeout_seconds
        != candidate.operational_timeout_seconds
        or restored.timeout_evidence.memory_bytes
        != candidate.operational_timeout_memory_bytes
    ):
        raise AssertionError(
            "synthetic Mac operational archive differs from the exact candidate"
        )
    _FIXTURE_MAC_OPERATIONAL_ARCHIVES[candidate.candidate_digest] = (
        archive,
        report,
    )


def _register_fixture_operational_archive_v2(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
) -> None:
    """Run the exact corpus with deterministic test behavior and retain its archive."""

    if candidate.candidate_digest in _FIXTURE_OPERATIONAL_ARCHIVES:
        return

    corpus = corpus_bundle.corpus
    cases_by_command: dict[str, list[OperationalQualificationCaseV2]] = {}
    for case in corpus.cases:
        cases_by_command.setdefault(case.command_spec_digest, []).append(case)
    commands = {item.digest: item for item in corpus.command_specs}
    workflows = {item.digest: item for item in corpus.workflow_specs}
    audit_entries = tuple(
        item
        for item in corpus.validator_registry.validator_entries
        if item.capability == "core.audit.dependency"
    )

    def execute(request: ExecutionRequest) -> ExecutionResult:
        if request.node_spec_digest == corpus.corpus_digest:
            return ExecutionResult(
                exit_code=-9,
                exit_status="timed_out",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.01,
                timed_out=True,
                peak_memory_bytes=1024,
                isolation_backend=type(executor).isolation_backend,
                output_paths=(),
            )
        try:
            case = cases_by_command[request.node_spec_digest].pop(0)
            spec = commands[request.node_spec_digest]
        except (KeyError, IndexError) as exc:
            raise AssertionError("unexpected fixture operational execution") from exc
        payload = b""
        outcome = case.expected_semantic_outcome
        if outcome is OperationalSemanticOutcomeV2.OPAQUE_SUCCESS:
            payload = b"fixture opaque success\n"
        elif outcome in {
            OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
            OperationalSemanticOutcomeV2.REJECTED_FALSE,
        }:
            passed = outcome is OperationalSemanticOutcomeV2.ACCEPTED_TRUE
            workflow = workflows[case.workflow_spec_digest]
            audit_result = (
                len(audit_entries) == 1
                and audit_entries[0].implementation_digest == workflow.digest
                and workflow.command_spec_digests == (spec.digest,)
                and spec.result_protocol
                is ValidatorResultProtocol.CANONICAL_JSON_INLINE
            )
            if audit_result:
                payload = canonical_json_bytes(
                    {
                        "schema_version": 1,
                        "record_type": AUDIT_RESULT_RECORD_V2,
                        "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                        "subject_digest": case.subject_digest,
                        "stage": spec.stage,
                        "run_nonce": request.attempt_id,
                        "result": "audited" if passed else "audit_failed",
                        "check_results": [
                            {"check": "fixture-audit", "passed": passed}
                        ],
                        "findings": (
                            []
                            if passed
                            else [{"code": "fixture", "severity": "error"}]
                        ),
                    }
                ) + b"\n"
            else:
                payload = canonical_json_bytes(
                    {
                        "schema_version": 1,
                        "record_type": VALIDATOR_RESULT_RECORD_V2,
                        "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                        "subject_digest": case.subject_digest,
                        "stage": spec.stage,
                        "run_nonce": request.attempt_id,
                        "accepted": passed,
                    }
                ) + b"\n"
        elif outcome is OperationalSemanticOutcomeV2.ACCEPTED_INLINE:
            payload = canonical_json_bytes(
                {
                    "schema_version": 1,
                    "record_type": VALIDATOR_RESULT_RECORD_V2,
                    "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                    "subject_digest": case.subject_digest,
                    "stage": spec.stage,
                    "run_nonce": request.attempt_id,
                    "passed": True,
                    "result": {"fixture": "accepted"},
                }
            ) + b"\n"
        elif outcome is OperationalSemanticOutcomeV2.DECODER_REJECTED:
            payload = b"{malformed fixture result\n"
        stdout = payload if spec.result_channel is ValidatorResultChannel.STDOUT else b""
        stderr = payload if spec.result_channel is ValidatorResultChannel.STDERR else b""
        output_paths: tuple[Path, ...] = ()
        if spec.result_channel is ValidatorResultChannel.OUTPUT and payload:
            assert case.result_relative_path is not None
            output = request.output_directory / case.result_relative_path
            output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            output.write_bytes(payload)
            output_paths = (output,)
        return ExecutionResult(
            exit_code=case.expected_exit_code,
            exit_status=case.expected_exit_status,
            stdout=stdout,
            stderr=stderr,
            wall_time_seconds=0.01,
            timed_out=False,
            peak_memory_bytes=1024,
            isolation_backend=type(executor).isolation_backend,
            output_paths=output_paths,
        )

    report_type = type(executor).capability_report_type
    capability = report_type(
        machine=type(executor).native_machine,
        kernel_release=candidate.environment_manifest.kernel_release,
        landlock_abi=6,
        libseccomp_argument_filtering=True,
        seccomp_filter_probe_passed=True,
        descriptor_execve=True,
        known_qemu_user_indicators_absent=True,
        stable_unprivileged_identity=True,
        capability_sets_empty=True,
    )
    old_execute = executor.execute
    old_roots = executor._execution_roots
    with tempfile.TemporaryDirectory(prefix="pg-operational-fixture-") as temporary:
        root = Path(temporary).resolve(strict=True)
        root.chmod(0o700)
        executor.execute = execute
        executor._execution_roots = (SimpleNamespace(path=root),)
        try:
            with (
                mock.patch.object(
                    type(executor),
                    "capability_report",
                    return_value=capability,
                ),
                mock.patch(
                    "proofgraph.verification_operational_qualification_v2."
                    "require_current_verification_environment_v2",
                    return_value=candidate.environment_manifest,
                ),
            ):
                bundle = run_operational_qualification_v2(
                    corpus_bundle=corpus_bundle,
                    profile=candidate.profile,
                    environment_manifest=candidate.environment_manifest,
                    executor=executor,
                    qualification_root=root,
                )
        finally:
            executor.execute = old_execute
            executor._execution_roots = old_roots
    archive = export_operational_qualification_archive_v2(bundle)
    _FIXTURE_OPERATIONAL_ARCHIVES[candidate.candidate_digest] = archive


def make_fixture_operational_corpus_bundle_v2(
    *,
    validator_registry: ValidatorRegistry,
    acceptance_policy: AcceptancePolicy,
    workflow_specs: tuple[ValidatorWorkflowSpec, ...],
    command_specs: tuple[ValidatorCommandSpec, ...],
    checker_bindings: Mapping[str, str],
    reproducer_executable_bindings: (
        tuple[ReproducerExecutableBindingV2, ...] | None
    ) = None,
    fixed_input_payloads: Mapping[str, bytes] | None = None,
    case_namespace: str = "fixture",
) -> OperationalQualificationCorpusBundleV2:
    """Build a fully content-addressed semantic corpus for exact test contracts."""

    retained: dict[str, QualificationEvidenceBlobV2] = {}

    def capture(payload: bytes) -> str:
        blob = QualificationEvidenceBlobV2.capture(payload)
        retained[blob.payload_digest] = blob
        return blob.payload_digest

    fixed_payloads = {
        fixture_digest("fixed-config"): b"fixed-config",
        **({} if fixed_input_payloads is None else dict(fixed_input_payloads)),
    }
    command_by_digest = {item.digest: item for item in command_specs}
    audit_entries = tuple(
        item
        for item in validator_registry.validator_entries
        if item.capability == "core.audit.dependency"
    )
    cases: list[OperationalQualificationCaseV2] = []
    for workflow in workflow_specs:
        ordered = tuple(
            command_by_digest[digest_] for digest_ in workflow.command_spec_digests
        )
        for index, spec in enumerate(ordered):
            final_stage = index == len(ordered) - 1
            audit_result = (
                len(audit_entries) == 1
                and audit_entries[0].implementation_digest == workflow.digest
                and len(ordered) == 1
                and spec.result_protocol
                is ValidatorResultProtocol.CANONICAL_JSON_INLINE
            )
            for kind in OperationalQualificationCaseKindV2:
                inputs: list[OperationalQualificationInputV2] = []
                for role in sorted(spec.input_layout):
                    if role in spec.fixed_input_digests:
                        source = OperationalInputSourceV2.FIXED
                        payload_digest = spec.fixed_input_digests[role]
                        try:
                            payload = fixed_payloads[payload_digest]
                        except KeyError as exc:
                            raise AssertionError(
                                "fixture operational corpus lacks exact fixed-input bytes"
                            ) from exc
                        if sha256_digest(payload) != payload_digest:
                            raise AssertionError(
                                "fixture fixed-input bytes differ from their digest"
                            )
                        capture(payload)
                    else:
                        source = (
                            OperationalInputSourceV2.DYNAMIC
                            if role in spec.dynamic_input_roles
                            else OperationalInputSourceV2.UPSTREAM
                        )
                        payload = (
                            f"{case_namespace}:{spec.digest}:{kind.value}:{role}\n".encode(
                                "ascii"
                            )
                        )
                        payload_digest = capture(payload)
                    inputs.append(
                        OperationalQualificationInputV2(
                            role=role,
                            relative_path=spec.input_layout[role],
                            source=source,
                            payload_digest=payload_digest,
                            size_bytes=len(payload),
                        )
                    )
                semantic_digest: str | None = None
                expected_exit = spec.expected_exit_code
                expected_status = "succeeded"
                if kind is OperationalQualificationCaseKindV2.ACCEPTED:
                    outcome = (
                        OperationalSemanticOutcomeV2.ACCEPTED_TRUE
                        if audit_result
                        else {
                            ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED: (
                                OperationalSemanticOutcomeV2.ACCEPTED_TRUE
                            ),
                            ValidatorResultProtocol.CANONICAL_JSON_INLINE: (
                                OperationalSemanticOutcomeV2.ACCEPTED_INLINE
                            ),
                            ValidatorResultProtocol.OPAQUE_SUCCESS: (
                                OperationalSemanticOutcomeV2.OPAQUE_SUCCESS
                            ),
                        }[spec.result_protocol]
                    )
                    if outcome is OperationalSemanticOutcomeV2.ACCEPTED_TRUE:
                        semantic_digest = capture(canonical_json_bytes(True))
                    elif outcome is OperationalSemanticOutcomeV2.ACCEPTED_INLINE:
                        semantic_digest = capture(
                            canonical_json_bytes({"fixture": "accepted"})
                        )
                elif (
                    kind
                    is OperationalQualificationCaseKindV2.ORDINARY_REJECTED
                    and final_stage
                    and (
                        spec.result_protocol
                        is ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED
                        or audit_result
                    )
                ):
                    outcome = OperationalSemanticOutcomeV2.REJECTED_FALSE
                    semantic_digest = capture(canonical_json_bytes(False))
                elif (
                    kind
                    is OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED
                    and spec.result_protocol
                    is not ValidatorResultProtocol.OPAQUE_SUCCESS
                ):
                    outcome = OperationalSemanticOutcomeV2.DECODER_REJECTED
                else:
                    outcome = OperationalSemanticOutcomeV2.PROCESS_REJECTED
                    expected_exit = (
                        spec.expected_exit_code + 1
                        if spec.expected_exit_code != -1
                        else 1
                    )
                    expected_status = "failed"
                cases.append(
                    OperationalQualificationCaseV2(
                        case_id=(
                            f"{spec.stage}.{kind.value}.{spec.digest[-12:]}"
                        ),
                        case_kind=kind,
                        workflow_spec_digest=workflow.digest,
                        command_spec_digest=spec.digest,
                        subject_digest=fixture_digest(
                            f"operational-subject:{case_namespace}:{workflow.digest}"
                        ),
                        inputs=tuple(inputs),
                        result_relative_path=(
                            "result.json"
                            if spec.result_channel is ValidatorResultChannel.OUTPUT
                            else None
                        ),
                        expected_exit_code=expected_exit,
                        expected_exit_status=expected_status,
                        expected_timed_out=False,
                        expected_semantic_outcome=outcome,
                        expected_semantic_result_blob_digest=semantic_digest,
                    ).with_digest()
                )
    cases.sort(
        key=lambda item: (
            item.workflow_spec_digest,
            item.command_spec_digest,
            item.case_kind.value,
        )
    )
    operational_digests = {item.executable_digest for item in command_specs}
    reproduction_only = (
        {
            item.runner_digest for item in validator_registry.reproducer_entries
        }
        if reproducer_executable_bindings is None
        else {
            item.executable_digest for item in reproducer_executable_bindings
        }
    ) - operational_digests
    reproduction_bindings: dict[str, str] = {}
    for checker_digest in sorted(reproduction_only):
        aliases = tuple(
            alias
            for alias, digest_ in sorted(checker_bindings.items())
            if digest_ == checker_digest
        )
        if len(aliases) != 1:
            raise AssertionError(
                "fixture reproduction-only checker lacks one exact alias"
            )
        reproduction_bindings[aliases[0]] = checker_digest
    timeout_alias = (
        command_specs[0].executable_alias
        if command_specs
        else next(iter(reproduction_bindings))
    )
    corpus = OperationalQualificationCorpusV2(
        validator_registry=validator_registry,
        acceptance_policy=acceptance_policy,
        workflow_specs=tuple(sorted(workflow_specs, key=lambda item: item.digest)),
        command_specs=tuple(sorted(command_specs, key=lambda item: item.digest)),
        reproduction_only_checker_bindings=dict(sorted(reproduction_bindings.items())),
        reproducer_executable_bindings=reproducer_executable_bindings,
        cases=tuple(cases),
        timeout_control_executable_alias=timeout_alias,
        timeout_control_executable_digest=checker_bindings[timeout_alias],
        timeout_control_argv_template=(timeout_alias, "{timeout_driver}"),
        timeout_control_seconds=1,
        timeout_control_memory_bytes=64 * 1024 * 1024,
        authority_internal_validator_implementation_digests=tuple(
            sorted(
                {
                    item.implementation_digest
                    for item in validator_registry.validator_entries
                }
                - {item.digest for item in workflow_specs}
            )
        ),
    ).with_digest()
    return OperationalQualificationCorpusBundleV2(
        corpus=corpus,
        blobs=tuple(retained[item] for item in sorted(retained)),
    )


def fixture_operational_contract_v2(
    *,
    executable_alias: str = "checker",
    executable_digest: str | None = None,
    case_namespace: str = "fixture",
) -> tuple[
    AcceptancePolicy,
    ValidatorRegistry,
    OperationalQualificationCorpusBundleV2,
]:
    selected_digest = (
        fixture_digest("fixture-checker")
        if executable_digest is None
        else executable_digest
    )
    command = ValidatorCommandSpec(
        stage="verify",
        stage_implementation_digest=fixture_digest("fixture-validator-stage"),
        stage_toolchain_digest=fixture_digest("fixture-semantic-toolchain"),
        executable_alias=executable_alias,
        executable_digest=selected_digest,
        argv_template=(executable_alias, "{candidate}"),
        input_layout={"candidate": "input.bin"},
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
    workflow = ValidatorWorkflowSpec(
        validator_digest=fixture_digest("fixture-logical-validator"),
        toolchain_digest=fixture_digest("fixture-semantic-toolchain"),
        command_spec_digests=(command.digest,),
    ).with_digest()
    entry = ValidatorEntry(
        capability="test.validate",
        validator_digest=workflow.validator_digest,
        implementation_digest=workflow.digest,
        toolchain_digest=workflow.toolchain_digest,
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
    )
    registry = ValidatorRegistry(
        validator_entries=(entry,), reproducer_entries=()
    ).with_digest()
    policy = AcceptancePolicy(
        version="test-reviewed-deployment/1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(entry.capability,),
        artifact_validation_requirements=(),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.24.0",
        mathlib_revision="fixture",
        result_verification_required=True,
        build_reproduction_required=False,
        independent_second_check_required=False,
    ).with_digest()
    corpus = make_fixture_operational_corpus_bundle_v2(
        validator_registry=registry,
        acceptance_policy=policy,
        workflow_specs=(workflow,),
        command_specs=(command,),
        checker_bindings={executable_alias: selected_digest},
        case_namespace=case_namespace,
    )
    return policy, registry, corpus


def fixture_policy_and_registry() -> tuple[AcceptancePolicy, ValidatorRegistry]:
    policy, registry, _ = fixture_operational_contract_v2()
    return policy, registry


def _critical_file(
    *, role: str, path: str, digest: str, inode: int, executable: bool
) -> CriticalToolchainFileV2:
    return CriticalToolchainFileV2(
        role=role,
        absolute_path=path,
        content_digest=digest,
        size_bytes=64,
        mode=0o500 if executable else 0o400,
        owner_uid=1000,
        owner_gid=1000,
        device=7,
        inode=inode,
        link_count=1,
        mtime_ns=10,
        ctime_ns=11,
        executable=executable,
    )


def make_fixture_native_candidate_v2(
    *,
    profile_id: str = "linux-x86-64-reviewed-fixture",
    operational_case_namespace: str = "fixture",
) -> NativeLinuxVerifierCandidateV2:
    policy, registry, operational_corpus = fixture_operational_contract_v2(
        case_namespace=operational_case_namespace,
    )
    checker_path = Path("/proofgraph/fixture/bin/checker")
    launcher_path = Path("/proofgraph/fixture/bin/python")
    worker_path = Path("/proofgraph/fixture/lib/executor-worker.py")
    checker_digest = fixture_digest("fixture-checker")
    launcher_digest = fixture_digest("fixture-launcher-python")
    worker_digest = fixture_digest("fixture-executor-worker")
    retained = tuple(
        sorted(
            (
                _critical_file(
                    role="checker",
                    path=checker_path.as_posix(),
                    digest=checker_digest,
                    inode=1,
                    executable=True,
                ),
                _critical_file(
                    role="executor-worker",
                    path=worker_path.as_posix(),
                    digest=worker_digest,
                    inode=3,
                    executable=False,
                ),
                _critical_file(
                    role="launcher-python",
                    path=launcher_path.as_posix(),
                    digest=launcher_digest,
                    inode=2,
                    executable=True,
                ),
            ),
            key=lambda item: (item.role, item.absolute_path),
        )
    )
    executor = object.__new__(LocalExecutorV2)
    executor.policy = LocalExecutorV2Policy(
        max_stdout_bytes=128,
        max_stderr_bytes=128,
        max_output_file_bytes=128,
        max_aggregate_output_bytes=256,
        max_timeout_seconds=10,
    )
    executor._execution_roots = (SimpleNamespace(path=Path("/proofgraph/work")),)

    def file_identity(path: Path, payload_digest: str, inode: int, mode: int):
        return {
            "path": path.as_posix(),
            "digest": payload_digest,
            "device": 7,
            "inode": inode,
            "mode": mode,
            "size": 64,
            "uid": 1000,
            "gid": 1000,
            "nlink": 1,
            "mtime_ns": 10,
            "ctime_ns": 11,
        }

    configuration = {
        "schema_version": 1,
        "profile": LocalExecutorV2.configuration_profile,
        "architecture": LocalExecutorV2.native_machine,
        "implementation_digest": LocalExecutorV2.implementation_digest(),
        "interface_version": LocalExecutorV2.interface_version,
        "isolation_backend": LocalExecutorV2.isolation_backend,
        "memory_semantics": LocalExecutorV2.memory_semantics,
        "policy": executor.policy.as_identity_object(),
        "policy_digest": executor.policy.digest,
        "launcher_python": file_identity(launcher_path, launcher_digest, 2, 0o100500),
        "worker": file_identity(worker_path, worker_digest, 3, 0o100400),
        "system_read_paths": [],
        "execution_roots": [
            {
                "path": "/proofgraph/work",
                "device": 8,
                "inode": 4,
                "mode": 0o40700,
                "uid": 1000,
                "gid": 1000,
            }
        ],
        "executable_bindings": {
            "checker": {
                "declared_digest": checker_digest,
                "executable": file_identity(
                    checker_path, checker_digest, 1, 0o100500
                ),
                "runtime_read_paths": [],
                "runtime_list_paths": [],
                "runtime_execute_paths": [],
            }
        },
    }
    executor._configuration_digest = sha256_digest(canonical_json_bytes(configuration))
    executor._require_sealed_configuration = lambda: None
    executor._configuration_identity_object = lambda: configuration
    binding = ExecutableBindingV2(path=checker_path, digest=checker_digest)
    executor.executable_binding = lambda alias: (
        binding if alias == "checker" else (_ for _ in ()).throw(KeyError(alias))
    )
    inventory = (
        ExecutorCriticalFileV2(
            path=checker_path,
            digest=checker_digest,
            executable=True,
            execute_permitted=True,
        ),
    )
    executor.critical_file_inventory = lambda alias: (
        inventory if alias == "checker" else (_ for _ in ()).throw(KeyError(alias))
    )
    manifest = VerificationEnvironmentManifestV2(
        operating_system="linux",
        architecture="x86_64",
        kernel_release="6.17.0-proofgraph-fixture",
        isolation_backend=LocalExecutorV2.isolation_backend,
        executor_interface_digest=local_executor_v2_interface_digest(),
        executor_implementation_digest=LocalExecutorV2.implementation_digest(),
        executor_configuration_digest=executor.configuration_digest,
        coordinator_runtime_implementation_digest=(
            verification_runtime_v2_implementation_digest()
        ),
        toolchain_manifest_digest=critical_toolchain_manifest_digest(retained),
        critical_files=retained,
    ).with_digest()
    with mock.patch(
        "proofgraph.verification_deployment_v2."
        "require_current_verification_environment_v2",
        return_value=manifest,
    ):
        candidate = compose_native_linux_verifier_candidate_v2(
            profile_id=profile_id,
            profile_version=1,
            executor=executor,
            environment_manifest=manifest,
            checker_executable_aliases=("checker",),
            qualification_probe_alias="checker",
            validator_registry=registry,
            acceptance_policy=policy,
            operational_corpus_bundle=operational_corpus,
        )
    _register_fixture_operational_archive_v2(
        candidate=candidate,
        executor=executor,
        corpus_bundle=operational_corpus,
    )
    return candidate


def seal_native_test_executor_configuration_v2(
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    environment_manifest: VerificationEnvironmentManifestV2,
) -> VerificationEnvironmentManifestV2:
    """Install a canonical configuration snapshot before a test runtime opens."""

    def file_identity(identity) -> dict[str, object]:
        path = identity.path.resolve(strict=True)
        metadata = path.stat()
        return {
            "path": path.as_posix(),
            "digest": identity.digest,
            "device": metadata.st_dev,
            "inode": metadata.st_ino,
            "mode": metadata.st_mode,
            "size": metadata.st_size,
            "uid": metadata.st_uid,
            "gid": metadata.st_gid,
            "nlink": metadata.st_nlink,
            "mtime_ns": metadata.st_mtime_ns,
            "ctime_ns": metadata.st_ctime_ns,
        }

    bindings = {
        alias: {
            "declared_digest": binding.digest,
            "executable": file_identity(command),
            "runtime_read_paths": [file_identity(item) for item in runtime_reads],
            "runtime_list_paths": [
                item.identity_object()
                for item in getattr(executor, "_runtime_list_paths", {}).get(alias, ())
            ],
            "runtime_execute_paths": [
                file_identity(item) for item in runtime_executables
            ],
        }
        for alias, (
            binding,
            command,
            runtime_reads,
            runtime_executables,
        ) in sorted(executor._bindings.items())
    }
    execution_roots = []
    for identity in executor._execution_roots:
        path = identity.path.resolve(strict=True)
        metadata = path.stat()
        execution_roots.append(
            {
                "path": path.as_posix(),
                "device": metadata.st_dev,
                "inode": metadata.st_ino,
                "mode": metadata.st_mode,
                "uid": metadata.st_uid,
                "gid": metadata.st_gid,
            }
        )
    executor_type = type(executor)
    configuration = {
        "schema_version": 1,
        "profile": executor_type.configuration_profile,
        "architecture": executor_type.native_machine,
        "implementation_digest": executor_type.implementation_digest(),
        "interface_version": executor_type.interface_version,
        "isolation_backend": executor_type.isolation_backend,
        "memory_semantics": executor_type.memory_semantics,
        "policy": executor.policy.as_identity_object(),
        "policy_digest": executor.policy.digest,
        "launcher_python": file_identity(executor._python_identity),
        "worker": file_identity(executor._worker_identity),
        "system_read_paths": [
            file_identity(item) for item in executor._system_read_paths
        ],
        "execution_roots": execution_roots,
        "executable_bindings": bindings,
    }
    configuration_digest = sha256_digest(canonical_json_bytes(configuration))
    executor._configuration_digest = configuration_digest
    executor._configuration_identity_object = lambda: configuration
    executor._require_sealed_configuration = lambda: None
    return replace(
        environment_manifest,
        environment_manifest_digest="",
        executor_configuration_digest=configuration_digest,
    ).with_digest()


def compose_review_candidate_for_native_deployment_v2(
    *,
    profile: VerifierProfileV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    environment_manifest: VerificationEnvironmentManifestV2,
    validator_registry: ValidatorRegistry,
    acceptance_policy: AcceptancePolicy,
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2,
    checker_executable_aliases: tuple[str, ...],
    qualification_probe_alias: str,
) -> NativeLinuxVerifierCandidateV2:
    """Compose the exact candidate underlying an existing test deployment."""

    environment_manifest = seal_native_test_executor_configuration_v2(
        executor, environment_manifest
    )
    with mock.patch(
        "proofgraph.verification_deployment_v2."
        "require_current_verification_environment_v2",
        return_value=environment_manifest,
    ):
        candidate = compose_native_linux_verifier_candidate_v2(
            profile_id=profile.profile_id,
            profile_version=profile.profile_version,
            executor=executor,
            environment_manifest=environment_manifest,
            checker_executable_aliases=checker_executable_aliases,
            qualification_probe_alias=qualification_probe_alias,
            validator_registry=validator_registry,
            acceptance_policy=acceptance_policy,
            operational_corpus_bundle=operational_corpus_bundle,
            additional_component_digests=profile.critical_component_digests,
        )
    if candidate.profile != profile:
        raise AssertionError("test deployment profile differs from composed candidate")
    _register_fixture_operational_archive_v2(
        candidate=candidate,
        executor=executor,
        corpus_bundle=operational_corpus_bundle,
    )
    return candidate


def make_reviewed_native_deployment_v2(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    capability_report_digest: str,
    qualification_suite_digest: str,
    evidence_digests: tuple[str, ...],
    verified_capabilities: tuple[str, ...] = BASELINE_VERIFIER_CAPABILITIES,
    label: str = "fixture",
    reviewed_by: str = "independent-deployment-reviewer",
    reviewed_at: str = "2025-12-31T00:00:00Z",
) -> ReviewedVerifierDeploymentV4:
    try:
        operational_archive = _FIXTURE_OPERATIONAL_ARCHIVES[
            candidate.candidate_digest
        ]
    except KeyError as exc:
        raise AssertionError(
            "fixture candidate lacks its retained operational archive"
        ) from exc
    evidence = tuple(sorted(set(evidence_digests)))
    structural = fixture_digest(f"{label}-capability-structure")
    report = VerificationQualificationReportV2(
        profile_digest=candidate.profile.profile_digest,
        assurance_tier=candidate.profile.assurance_tier,
        operating_system=candidate.profile.operating_system,
        architecture=candidate.profile.architecture,
        isolation_backend=candidate.profile.isolation_backend,
        deployment_configuration_digest=candidate.deployment_configuration_digest,
        environment_manifest_digest=(
            candidate.environment_manifest.environment_manifest_digest
        ),
        toolchain_manifest_digest=candidate.environment_manifest.toolchain_manifest_digest,
        capability_report_digest=capability_report_digest,
        qualification_suite_digest=qualification_suite_digest,
        operational_corpus_digest=candidate.operational_corpus_digest,
        operational_qualification_report_digest=(
            operational_archive.report_digest
        ),
        operational_qualification_archive_digest=(
            operational_archive.archive_digest
        ),
        operational_validator_checker_identity_digests=(
            candidate.operational_validator_checker_identity_digests
        ),
        reproduction_only_checker_identity_digests=(
            candidate.reproduction_only_checker_identity_digests
        ),
        evidence_digests=evidence,
        identity_blob_digests=(fixture_digest(f"{label}-identity-blob"),),
        verified_capabilities=verified_capabilities,
        capability_evidence=tuple(
            QualificationCapabilityEvidenceV2(
                capability=capability,
                direct_evidence_digests=(),
                structural_evidence_digests=(structural,),
            )
            for capability in verified_capabilities
        ),
    ).with_digest()
    closure = review_native_pre_control_runtime_closure_v2(
        candidate=candidate,
        closure_basis_evidence=(
            NativeRuntimeClosureBasisEvidenceV2(
                basis=NativeRuntimeClosureBasisV2.DECLARATIVE_IMAGE_CLOSURE,
                closure_manifest_digest=fixture_digest(f"{label}-closure-manifest"),
            ),
        ),
        external_closure_evidence_digests=(
            fixture_digest(f"{label}-external-closure-evidence"),
        ),
        reviewer_conclusion=DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE,
        reviewed_by=reviewed_by,
        reviewed_at=reviewed_at,
        reviewer_statement="Explicit declarative closure review completed for this fixture.",
    )
    qualification_archive_digest = fixture_digest(f"{label}-archive")
    qualification_archive_manifest_digest = fixture_digest(
        f"{label}-archive-manifest"
    )
    output_manifest = make_native_qualification_output_manifest_v2(
        candidate=candidate,
        runtime_closure_review=closure,
        qualification_archive_digest=qualification_archive_digest,
        qualification_archive_manifest_digest=(
            qualification_archive_manifest_digest
        ),
        qualification_report_digest=report.report_digest,
        operational_corpus_digest=report.operational_corpus_digest,
        label=label,
    )
    native_operational_evidence = {
        "native_host_environment_evidence_digest": fixture_digest(
            f"{label}-native-host-environment-evidence"
        ),
        "native_operator_installation_execution_evidence_digest": fixture_digest(
            f"{label}-native-operator-installation-execution-evidence"
        ),
        "native_evidence_storage_durability_custody_digest": fixture_digest(
            f"{label}-native-storage-durability-custody-evidence"
        ),
        "native_lifecycle_cleanup_recovery_evidence_digest": fixture_digest(
            f"{label}-native-lifecycle-cleanup-recovery-evidence"
        ),
        "native_operational_monitoring_plan_digest": fixture_digest(
            f"{label}-native-operational-monitoring-plan"
        ),
    }
    return ReviewedVerifierDeploymentV4(
        candidate=candidate,
        candidate_digest=candidate.candidate_digest,
        candidate_kind="native-linux",
        profile_digest=candidate.profile.profile_digest,
        assurance_tier=candidate.profile.assurance_tier,
        operating_system=candidate.profile.operating_system,
        architecture=candidate.profile.architecture,
        isolation_backend=candidate.profile.isolation_backend,
        deployment_configuration_digest=candidate.deployment_configuration_digest,
        environment_manifest_digest=(
            candidate.environment_manifest.environment_manifest_digest
        ),
        toolchain_manifest_digest=candidate.environment_manifest.toolchain_manifest_digest,
        qualification_archive_digest=qualification_archive_digest,
        qualification_archive_manifest_digest=qualification_archive_manifest_digest,
        qualification_archive_kind=LINUX_QUALIFICATION_BUNDLE_KIND_V2,
        qualification_report=report,
        qualification_report_digest=report.report_digest,
        capability_report_digest=report.capability_report_digest,
        qualification_suite_digest=report.qualification_suite_digest,
        operational_corpus_digest=report.operational_corpus_digest,
        operational_qualification_report_digest=(
            report.operational_qualification_report_digest
        ),
        operational_qualification_archive_digest=(
            report.operational_qualification_archive_digest
        ),
        operational_validator_checker_identity_digests=(
            report.operational_validator_checker_identity_digests
        ),
        reproduction_only_checker_identity_digests=(
            report.reproduction_only_checker_identity_digests
        ),
        qualification_evidence_digests=report.evidence_digests,
        verified_capabilities=report.verified_capabilities,
        runtime_closure_digest=closure.runtime_closure_review_digest,
        retained_external_evidence_digests=tuple(
            sorted(
                {
                    *closure.external_closure_evidence_digests,
                    *native_operational_evidence.values(),
                }
            )
        ),
        reviewer_conclusion=DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE,
        reviewed_by=reviewed_by,
        reviewed_at=reviewed_at,
        reviewer_statement="Explicit deployment review completed for this fixture.",
        native_qualification_output_manifest=output_manifest.to_dict(),
        native_runtime_closure_review=closure,
        **native_operational_evidence,
    ).with_digest()


@lru_cache(maxsize=1)
def make_exact_vm_build_review_bundle_v2() -> LinuxVerifierVMBuildReviewBundleV2:
    """Build one self-contained exact bundle shared by synthetic VM authority tests."""

    # Reuse the repository's build-chain fixture instead of inventing a weaker
    # stand-in for this large, tightly cross-bound record.
    from tests.test_verifier_vm_image_build_v2 import VerifierVMImageBuildV2Tests

    builder = VerifierVMImageBuildV2Tests(methodName="runTest")
    builder.setUp()
    try:
        chain = builder._two_phase_build()
        final_spec = chain["final_spec"]
        image = builder._final_image(chain)
        init_plan = init_compile_plan_v2(
            final_spec,
            source_directory=builder.fixture.source,
            output_path=builder.base / "review-init-output",
            work_directory=builder.base / "review-init-work",
        )
        root_plan = root_filesystem_assembly_plan_v2(
            final_spec,
            source_directory=builder.fixture.source,
            output_path=builder.base / "review-root-output",
            sort_file_path=builder.base / "review-root-sort",
        )
        return create_build_review_bundle_v2(
            provisional_spec=builder.fixture.spec,
            candidate_artifacts=chain["candidate_artifacts"],
            enrollment=chain["enrollment"],
            candidate_launch_plan=chain["launch_plan"],
            candidate_run_receipt=chain["run_receipt"],
            observation=chain["observation"],
            final_spec=final_spec,
            final_build_binding=chain["binding"],
            init_compile_plan=init_plan,
            root_assembly_plan=root_plan,
            final_artifacts=chain["final_artifacts"],
            image_manifest=image,
        )
    finally:
        builder.tearDown()


def synthetic_mac_build_chain_for_candidate_v2(
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    bundle: LinuxVerifierVMBuildReviewBundleV2,
):
    """Adapt exact bundle records to a separate runtime fixture's image.

    Only tests that exercise authority/runtime composition use this adapter.
    Product review tests separately assert that the unpatched implementation
    rejects a bundle whose exact final image differs from the candidate.
    """

    by_role = {item.role: item for item in bundle.blobs}
    root_plan = LinuxVerifierVMRootAssemblyPlanV2.from_bytes(
        by_role["root-assembly-plan"].payload
    )
    artifacts = LinuxVerifierVMArtifactVerificationV2.from_bytes(
        by_role["final-artifact-verification"].payload
    )
    image = candidate.image_manifest
    root_plan = replace(
        root_plan,
        plan_digest="",
        expected_output_digest=image.root_filesystem_digest,
    ).with_digest()
    artifacts = replace(
        artifacts,
        artifact_verification_digest="",
        kernel_image_digest=image.kernel_image_digest,
        initial_ramdisk_digest=image.initial_ramdisk_digest,
        root_filesystem_digest=image.root_filesystem_digest,
    ).with_digest()
    return bundle, root_plan, artifacts, image


def make_reviewed_mac_deployment_v2(
    *,
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    build_review_bundle: LinuxVerifierVMBuildReviewBundleV2,
    capability_report_digest: str,
    qualification_suite_digest: str,
    evidence_digests: tuple[str, ...],
    label: str = "mac-fixture",
    reviewed_by: str = "independent-mac-deployment-reviewer",
    reviewed_at: str = "2025-12-31T00:00:00Z",
) -> tuple[ReviewedVerifierDeploymentV4, tuple[object, ...]]:
    """Create an authority-inert Mac review for a runtime-only test image.

    The returned chain must be supplied through a temporary patch of
    ``_reviewed_mac_build_chain`` while the authority resolver indexes the
    record.  This keeps runtime tests focused while production review tests use
    the unpatched exact image/bundle comparison.
    """

    chain = synthetic_mac_build_chain_for_candidate_v2(
        candidate, build_review_bundle
    )
    try:
        operational_archive, operational_report = _FIXTURE_MAC_OPERATIONAL_ARCHIVES[
            candidate.candidate_digest
        ]
    except KeyError as exc:
        raise AssertionError(
            "Mac fixture candidate lacks its decoded synthetic operational archive"
        ) from exc
    reviewed, root_plan, artifacts, image = chain
    structural = fixture_digest(f"{label}-capability-structure")
    evidence = tuple(
        sorted(
            {
                *evidence_digests,
                operational_archive.archive_digest,
                operational_report.report_digest,
            }
        )
    )
    lifecycle_report_digest = fixture_digest(f"{label}-synthetic-lifecycle-report")
    report = MacHostedLinuxVMQualificationReportV2(
        profile_digest=candidate.profile.profile_digest,
        assurance_tier=candidate.profile.assurance_tier,
        operating_system=candidate.profile.operating_system,
        architecture=candidate.profile.architecture,
        isolation_backend=candidate.profile.isolation_backend,
        deployment_configuration_digest=candidate.host_configuration_digest,
        environment_manifest_digest=image.environment_manifest_digest,
        toolchain_manifest_digest=image.toolchain_manifest_digest,
        image_manifest_digest=image.manifest_digest,
        bootstrap_digest=candidate.guest_bootstrap.bootstrap_digest,
        host_adapter_implementation_digest=(
            candidate.host_configuration["adapter_implementation"]["digest"]
        ),
        vm_runner_implementation_digest=image.vm_runner_implementation_digest,
        vm_runner_executable_digest=image.vm_runner_executable_digest,
        guest_agent_implementation_digest=image.guest_agent_implementation_digest,
        executor_implementation_digest=image.executor_implementation_digest,
        capability_report_digest=capability_report_digest,
        operational_corpus_digest=operational_report.corpus_digest,
        operational_qualification_report_digest=(
            operational_report.report_digest
        ),
        operational_qualification_archive_digest=(
            operational_archive.archive_digest
        ),
        operational_validator_checker_identity_digests=(
            operational_report.operational_validator_checker_identity_digests
        ),
        reproduction_only_checker_identity_digests=(
            operational_report.reproduction_only_checker_identity_digests
        ),
        qualification_suite_digest=qualification_suite_digest,
        evidence_digests=evidence,
        identity_blob_digests=tuple(
            sorted(
                {
                    fixture_digest(f"{label}-identity-blob"),
                    operational_archive.archive_digest,
                }
            )
        ),
        verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        capability_evidence=tuple(
            QualificationCapabilityEvidenceV2(
                capability=capability,
                direct_evidence_digests=(),
                structural_evidence_digests=(structural,),
            )
            for capability in BASELINE_VERIFIER_CAPABILITIES
        ),
        lifecycle_report_digest=lifecycle_report_digest,
    ).with_digest()
    host_basis = (
        MacHostRuntimeClosureBasisEvidenceV2(
            basis=MacHostRuntimeClosureBasisV2.EXACT_RUNTIME_FILE_INVENTORY,
            closure_manifest_digest=fixture_digest(f"{label}-host-runtime-inventory"),
        ),
    )
    host_evidence = (fixture_digest(f"{label}-host-runtime-review"),)
    runner_signing_evidence = MacRunnerSigningEvidenceV2(
        vm_runner_executable_digest=image.vm_runner_executable_digest,
        code_signature_assessment_evidence_digest=fixture_digest(
            f"{label}-runner-code-signature-assessment"
        ),
        entitlement_manifest_digest=fixture_digest(
            f"{label}-runner-entitlement-manifest"
        ),
    )
    build_evidence = (fixture_digest(f"{label}-build-replay"),)
    boot_evidence = (fixture_digest(f"{label}-boot-replay"),)
    host_containment_evidence = MacHostContainmentEvidenceV2(
        candidate_digest=candidate.candidate_digest,
        host_configuration_digest=candidate.host_configuration_digest,
        service_credential_custody_evidence_digest=fixture_digest(
            f"{label}-service-credential-custody"
        ),
        same_uid_process_isolation_evidence_digest=fixture_digest(
            f"{label}-same-uid-process-isolation"
        ),
        private_apfs_storage_custody_evidence_digest=fixture_digest(
            f"{label}-private-apfs-storage-custody"
        ),
        artifact_parent_chain_custody_evidence_digest=fixture_digest(
            f"{label}-artifact-parent-chain-custody"
        ),
    ).with_digest()
    operational_evidence = {
        "host_environment": fixture_digest(f"{label}-host-environment-evidence"),
        "operator_installation_execution": fixture_digest(
            f"{label}-operator-installation-execution-evidence"
        ),
        "evidence_storage_durability_custody": fixture_digest(
            f"{label}-evidence-storage-durability-custody"
        ),
        "lifecycle_cleanup_recovery": fixture_digest(
            f"{label}-lifecycle-cleanup-recovery-evidence"
        ),
        "operational_monitoring_plan": fixture_digest(
            f"{label}-operational-monitoring-plan"
        ),
    }
    build_basis = (
        MacBuildProvenanceBasisEvidenceV2(
            basis=(
                MacBuildProvenanceBasisV2.INDEPENDENT_REPRODUCIBLE_BUILD_REPLAY
            ),
            provenance_manifest_digest=fixture_digest(
                f"{label}-build-provenance-manifest"
            ),
            direct_binary_recipe_review_digest=fixture_digest(
                f"{label}-binary-recipe-review"
            ),
        ),
    )
    from proofgraph.verification_deployment_review_v2 import (
        mac_vm_runtime_closure_digest_v3,
    )

    runtime_closure = mac_vm_runtime_closure_digest_v3(
        candidate_digest=candidate.candidate_digest,
        build_review_bundle_digest=reviewed.bundle_digest,
        image_manifest_digest=image.manifest_digest,
        final_recipe_digest=reviewed.final_recipe_digest,
        root_assembly_plan_digest=root_plan.plan_digest,
        final_root_tree_digest=root_plan.root_tree_digest,
        final_artifact_verification_digest=artifacts.artifact_verification_digest,
        final_kernel_image_digest=artifacts.kernel_image_digest,
        final_initial_ramdisk_digest=artifacts.initial_ramdisk_digest,
        final_root_filesystem_digest=artifacts.root_filesystem_digest,
        host_runtime_closure_basis_evidence=host_basis,
        host_runtime_closure_evidence_digests=host_evidence,
        runner_signing_evidence=runner_signing_evidence,
        build_provenance_basis_evidence=build_basis,
        independent_build_replay_evidence_digests=build_evidence,
        independent_boot_replay_evidence_digests=boot_evidence,
        reviewer_conclusion=DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE,
        reviewed_by=reviewed_by,
        reviewed_at=reviewed_at,
        reviewer_statement="Explicit Mac host, build, and boot closure review completed.",
        host_attestation_digest=None,
    )
    qualification_archive_digest = fixture_digest(f"{label}-archive")
    qualification_archive_manifest_digest = fixture_digest(
        f"{label}-archive-manifest"
    )
    output_manifest = make_macos_vm_qualification_output_manifest_v2(
        candidate=candidate,
        build_review_bundle=reviewed,
        qualification_archive_digest=qualification_archive_digest,
        qualification_archive_manifest_digest=qualification_archive_manifest_digest,
        qualification_report_digest=report.report_digest,
        lifecycle_report_digest=lifecycle_report_digest,
        operational_corpus_digest=report.operational_corpus_digest,
        label=label,
    )
    with mock.patch(
        "proofgraph.verification_deployment_review_v2._reviewed_mac_build_chain",
        return_value=chain,
    ):
        review = ReviewedVerifierDeploymentV4(
            candidate=candidate,
            candidate_digest=candidate.candidate_digest,
            candidate_kind="mac-hosted-linux-vm",
            profile_digest=candidate.profile.profile_digest,
            assurance_tier=candidate.profile.assurance_tier,
            operating_system=candidate.profile.operating_system,
            architecture=candidate.profile.architecture,
            isolation_backend=candidate.profile.isolation_backend,
            deployment_configuration_digest=candidate.host_configuration_digest,
            environment_manifest_digest=image.environment_manifest_digest,
            toolchain_manifest_digest=image.toolchain_manifest_digest,
            qualification_archive_digest=qualification_archive_digest,
            qualification_archive_manifest_digest=(
                qualification_archive_manifest_digest
            ),
            qualification_archive_kind=MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
            qualification_report=report,
            qualification_report_digest=report.report_digest,
            operational_corpus_digest=report.operational_corpus_digest,
            operational_qualification_report_digest=(
                report.operational_qualification_report_digest
            ),
            operational_qualification_archive_digest=(
                report.operational_qualification_archive_digest
            ),
            operational_validator_checker_identity_digests=(
                report.operational_validator_checker_identity_digests
            ),
            reproduction_only_checker_identity_digests=(
                report.reproduction_only_checker_identity_digests
            ),
            capability_report_digest=report.capability_report_digest,
            qualification_suite_digest=report.qualification_suite_digest,
            qualification_evidence_digests=report.evidence_digests,
            verified_capabilities=report.verified_capabilities,
            runtime_closure_digest=runtime_closure,
            retained_external_evidence_digests=tuple(
                sorted(
                    {
                        *host_evidence,
                        host_containment_evidence.containment_evidence_digest,
                        host_containment_evidence.service_credential_custody_evidence_digest,
                        host_containment_evidence.same_uid_process_isolation_evidence_digest,
                        host_containment_evidence.private_apfs_storage_custody_evidence_digest,
                        host_containment_evidence.artifact_parent_chain_custody_evidence_digest,
                        *operational_evidence.values(),
                        (
                            runner_signing_evidence
                            .code_signature_assessment_evidence_digest
                        ),
                        runner_signing_evidence.entitlement_manifest_digest,
                        *build_evidence,
                        *boot_evidence,
                        *(item.provenance_manifest_digest for item in build_basis),
                        *(
                            item.direct_binary_recipe_review_digest
                            for item in build_basis
                        ),
                    }
                )
            ),
            reviewer_conclusion=DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            reviewer_statement="Explicit Mac host, build, and boot closure review completed.",
            mac_qualification_output_manifest=output_manifest.to_dict(),
            mac_build_review_bundle=reviewed,
            mac_host_runtime_closure_basis_evidence=host_basis,
            mac_host_runtime_closure_evidence_digests=host_evidence,
            mac_runner_signing_evidence=runner_signing_evidence,
            mac_build_provenance_basis_evidence=build_basis,
            mac_independent_build_replay_evidence_digests=build_evidence,
            mac_independent_boot_replay_evidence_digests=boot_evidence,
            mac_host_containment_evidence=host_containment_evidence,
            mac_host_containment_evidence_digest=(
                host_containment_evidence.containment_evidence_digest
            ),
            mac_host_environment_evidence_digest=(
                operational_evidence["host_environment"]
            ),
            mac_operator_installation_execution_evidence_digest=(
                operational_evidence["operator_installation_execution"]
            ),
            mac_evidence_storage_durability_custody_digest=(
                operational_evidence["evidence_storage_durability_custody"]
            ),
            mac_lifecycle_cleanup_recovery_evidence_digest=(
                operational_evidence["lifecycle_cleanup_recovery"]
            ),
            mac_operational_monitoring_plan_digest=(
                operational_evidence["operational_monitoring_plan"]
            ),
            mac_image_manifest_digest=image.manifest_digest,
            mac_final_recipe_digest=reviewed.final_recipe_digest,
            mac_root_assembly_plan_digest=root_plan.plan_digest,
            mac_final_root_tree_digest=root_plan.root_tree_digest,
            mac_final_artifact_verification_digest=(
                artifacts.artifact_verification_digest
            ),
            mac_final_kernel_image_digest=artifacts.kernel_image_digest,
            mac_final_initial_ramdisk_digest=artifacts.initial_ramdisk_digest,
            mac_final_root_filesystem_digest=artifacts.root_filesystem_digest,
        ).with_digest()
    return review, chain
