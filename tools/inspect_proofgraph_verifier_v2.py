#!/usr/bin/env python3
"""Read-only inspection for authority-inert verifier deployment artifacts."""

from __future__ import annotations

import argparse
import os
from pathlib import Path, PurePosixPath
import stat
import sys

from proofgraph.canonical import canonical_json_bytes
from proofgraph.errors import ProofGraphError
from proofgraph.verification_authority import (
    VerifierApprovalV3,
    VerifierProfileV2,
    VerifierRevocationV3,
)
from proofgraph.verification_authority_ingestion_v2 import (
    read_verifier_authority_record_v2,
)
from proofgraph.verification_deployment_review_v2 import (
    read_reviewed_verifier_deployment_v4,
)
from proofgraph.verification_deployment_v2 import (
    MacHostedLinuxVMVerifierCandidateV2,
    NativeLinuxVerifierCandidateV2,
    read_verifier_candidate_v2,
)
from proofgraph.verification_native_darwin_deployment_v2 import (
    NativeDarwinVerifierCandidateV2,
    ReviewedNativeDarwinVerifierDeploymentV2,
    read_native_darwin_verifier_candidate_v2,
    read_reviewed_native_darwin_verifier_deployment_v2,
)
from proofgraph.verification_qualification_archive_v2 import (
    import_qualification_bundle_archive_v2,
    read_qualification_bundle_archive_v2,
)
from proofgraph.verifier_vm_image_build_v2 import (
    MAX_BUILD_REVIEW_BUNDLE_BYTES,
    review_build_review_bundle_v2,
)


_READ_CHUNK_BYTES = 1024 * 1024


def _absolute_path(value: str) -> Path:
    candidate = PurePosixPath(value)
    if (
        not candidate.is_absolute()
        or candidate.as_posix() != value
        or value.startswith("//")
        or value == "/"
        or "\x00" in value
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        raise argparse.ArgumentTypeError(
            "path must be a normalized absolute non-root POSIX path"
        )
    return Path(value)


def _read_candidate(path: Path):
    try:
        return read_native_darwin_verifier_candidate_v2(path)
    except ProofGraphError as native_error:
        try:
            return read_verifier_candidate_v2(path)
        except ProofGraphError as generic_error:
            raise ValueError(
                "candidate is neither a native Darwin nor Linux/VM record"
            ) from generic_error


def _candidate_summary(path: Path) -> dict[str, object]:
    candidate = _read_candidate(path)
    if type(candidate) is NativeLinuxVerifierCandidateV2:
        kind = "native-linux"
        deployment_digest = candidate.deployment_configuration_digest
        environment_digest = candidate.environment_manifest.environment_manifest_digest
        closure_inventory_source = candidate.critical_closure_inventory_source
        deployment_evidence = {
            "deployment_configuration_record_digest": (
                candidate.deployment_configuration.configuration_record_digest
            ),
            "deployment_configuration": dict(
                candidate.deployment_configuration.configuration
            ),
            "critical_files": [
                item.to_dict() for item in candidate.environment_manifest.critical_files
            ],
        }
    elif type(candidate) is NativeDarwinVerifierCandidateV2:
        kind = "native-darwin"
        deployment_digest = candidate.deployment_configuration_digest
        environment_digest = candidate.environment_manifest_digest
        closure_inventory_source = "candidate.environment_manifest.critical_files"
        deployment_evidence = {
            "deployment_configuration_record_digest": (
                candidate.deployment_configuration_record_digest
            ),
            "deployment_configuration": (
                candidate.deployment_configuration.to_dict()
            ),
            "runtime_closure_digest": candidate.runtime_closure_digest,
            "critical_files": [
                item.to_dict()
                for item in candidate.environment_manifest.critical_files
            ],
        }
    elif type(candidate) is MacHostedLinuxVMVerifierCandidateV2:
        kind = "mac-hosted-linux-vm"
        deployment_digest = candidate.host_configuration_digest
        environment_digest = candidate.image_manifest.environment_manifest_digest
        closure_inventory_source = candidate.critical_closure_inventory_source
        deployment_evidence = {
            "build_review_bundle_digest": candidate.build_review_bundle_digest,
            "image_manifest_digest": candidate.image_manifest.manifest_digest,
            "bootstrap_digest": candidate.guest_bootstrap.bootstrap_digest,
            "host_configuration": dict(candidate.host_configuration),
            "image_manifest": candidate.image_manifest.to_dict(),
            "guest_bootstrap": candidate.guest_bootstrap.to_dict(),
            "critical_files": [
                item.to_dict()
                for item in candidate.guest_bootstrap.environment_manifest.critical_files
            ],
        }
    else:  # The strict reader currently makes this unreachable.
        raise TypeError("unsupported verifier candidate type")
    return {
        "schema_version": 1,
        "artifact": "proofgraph.verifier-candidate-inspection/1",
        "authority_effect": "none",
        "kind": kind,
        "candidate_digest": candidate.candidate_digest,
        "profile_digest": candidate.profile.profile_digest,
        "profile_id": candidate.profile.profile_id,
        "profile_version": candidate.profile.profile_version,
        "operating_system": candidate.profile.operating_system.value,
        "architecture": candidate.profile.architecture,
        "isolation_backend": candidate.profile.isolation_backend,
        "deployment_configuration_digest": deployment_digest,
        **deployment_evidence,
        "environment_manifest_digest": environment_digest,
        "validator_registry_digest": candidate.validator_registry.digest,
        "verification_policy_digest": candidate.acceptance_policy.digest,
        "executor_interface_digest": candidate.profile.executor_interface_digest,
        "executor_implementation_digest": (
            candidate.profile.executor_implementation_digest
        ),
        "runner_implementation_digest": candidate.profile.runner_implementation_digest,
        "toolchain_manifest_digest": candidate.profile.toolchain_manifest_digest,
        "checker_identity_digests": list(candidate.profile.checker_identity_digests),
        "operational_corpus_digest": candidate.operational_corpus_digest,
        "operational_validator_checker_identity_digests": list(
            candidate.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": list(
            candidate.reproduction_only_checker_identity_digests
        ),
        "isolation_policy_digest": candidate.profile.isolation_policy_digest,
        "resource_policy_digest": candidate.profile.resource_policy_digest,
        "network_policy_digest": candidate.profile.network_policy_digest,
        "core_component_digests": list(candidate.core_component_digests),
        "domain_component_digests": list(candidate.domain_component_digests),
        "required_capabilities": list(candidate.profile.required_capabilities),
        "critical_closure_inventory_source": closure_inventory_source,
        "critical_closure_completeness_proven": False,
        "critical_closure_review_required": True,
        "qualification_created": False,
        "approval_created": False,
        "activation_created": False,
    }


def _qualification(path: Path):
    archive = read_qualification_bundle_archive_v2(path)
    bundle = import_qualification_bundle_archive_v2(archive)
    return archive, bundle


def _qualification_summary(path: Path) -> dict[str, object]:
    archive, bundle = _qualification(path)
    report = bundle.report
    return {
        "schema_version": 1,
        "artifact": "proofgraph.verifier-qualification-inspection/1",
        "authority_effect": "none",
        "bundle_kind": archive.bundle_kind,
        "archive_digest": archive.archive_digest,
        "archive_manifest_digest": archive.manifest_digest,
        "archive_size_bytes": archive.size_bytes,
        "report_digest": report.report_digest,
        "profile_digest": report.profile_digest,
        "environment_manifest_digest": report.environment_manifest_digest,
        "deployment_configuration_digest": report.deployment_configuration_digest,
        "toolchain_manifest_digest": report.toolchain_manifest_digest,
        "qualification_suite_digest": report.qualification_suite_digest,
        "operational_corpus_digest": report.operational_corpus_digest,
        "operational_qualification_report_digest": (
            report.operational_qualification_report_digest
        ),
        "operational_qualification_archive_digest": (
            report.operational_qualification_archive_digest
        ),
        "operational_validator_checker_identity_digests": list(
            report.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": list(
            report.reproduction_only_checker_identity_digests
        ),
        "verified_capabilities": list(report.verified_capabilities),
        "evidence_digests": list(report.evidence_digests),
        "qualification_created": False,
        "approval_created": False,
        "activation_created": False,
    }


def _read_bounded_regular_file(path: Path, *, maximum_bytes: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size <= 0
            or before.st_size > maximum_bytes
        ):
            raise ValueError("review artifact is not a bounded regular file")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise ValueError("review artifact ended before its declared size")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ValueError("review artifact grew while being read")
        after = os.fstat(descriptor)
        stable = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_uid",
            "st_gid",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, field) != getattr(after, field) for field in stable):
            raise ValueError("review artifact changed while being read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _build_review(path: Path):
    return review_build_review_bundle_v2(
        _read_bounded_regular_file(path, maximum_bytes=MAX_BUILD_REVIEW_BUNDLE_BYTES)
    )


def _build_review_summary(path: Path) -> dict[str, object]:
    bundle = _build_review(path)
    return {
        "schema_version": 1,
        "artifact": "proofgraph.verifier-build-review-inspection/1",
        "authority_effect": "none",
        "bundle_digest": bundle.bundle_digest,
        "image_manifest_digest": bundle.image_manifest_digest,
        "provisional_recipe_digest": bundle.provisional_recipe_digest,
        "candidate_observation_digest": bundle.candidate_observation_digest,
        "final_recipe_digest": bundle.final_recipe_digest,
        "final_build_binding_digest": bundle.final_build_binding_digest,
        "init_compile_plan_digest": bundle.init_compile_plan_digest,
        "root_assembly_plan_digest": bundle.root_assembly_plan_digest,
        "final_artifact_verification_digest": (
            bundle.final_artifact_verification_digest
        ),
        "blobs": [
            {
                "role": item.role,
                "payload_digest": item.payload_digest,
                "size_bytes": item.size_bytes,
            }
            for item in bundle.blobs
        ],
        "external_review_required": bundle.external_review_required,
        "qualification_created": bundle.qualification_created,
        "approval_created": bundle.approval_created,
        "activation_created": bundle.activation_created,
    }


def _review_set_summary(
    candidate_path: Path,
    qualification_path: Path,
    build_review_path: Path | None,
) -> dict[str, object]:
    candidate = _read_candidate(candidate_path)
    archive, qualification = _qualification(qualification_path)
    report = qualification.report
    expected = {
        "profile_digest": candidate.profile.profile_digest,
        "environment_manifest_digest": (
            candidate.environment_manifest.environment_manifest_digest
            if type(candidate) is NativeLinuxVerifierCandidateV2
            else (
                candidate.environment_manifest_digest
                if type(candidate) is NativeDarwinVerifierCandidateV2
                else candidate.image_manifest.environment_manifest_digest
            )
        ),
        "toolchain_manifest_digest": candidate.profile.toolchain_manifest_digest,
        "deployment_configuration_digest": (
            candidate.deployment_configuration_digest
            if type(candidate) in (
                NativeLinuxVerifierCandidateV2,
                NativeDarwinVerifierCandidateV2,
            )
            else candidate.host_configuration_digest
        ),
        "operational_corpus_digest": candidate.operational_corpus_digest,
        "operational_validator_checker_identity_digests": (
            candidate.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": (
            candidate.reproduction_only_checker_identity_digests
        ),
    }
    if type(candidate) is NativeDarwinVerifierCandidateV2:
        expected.update(
            {
                "candidate_digest": candidate.candidate_digest,
                "runtime_closure_digest": candidate.runtime_closure_digest,
            }
        )
    for field, wanted in expected.items():
        if getattr(report, field) != wanted:
            raise ValueError(f"qualification {field} differs from the candidate")
    build_digest: str | None = None
    if type(candidate) is MacHostedLinuxVMVerifierCandidateV2:
        if build_review_path is None:
            raise ValueError("Mac/VM review-set requires the exact build-review artifact")
        review = _build_review(build_review_path)
        if (
            review.bundle_digest != candidate.build_review_bundle_digest
            or review.image_manifest_digest != candidate.image_manifest.manifest_digest
            or report.image_manifest_digest != candidate.image_manifest.manifest_digest
            or report.bootstrap_digest != candidate.guest_bootstrap.bootstrap_digest
            or report.host_adapter_implementation_digest
            != candidate.host_configuration["adapter_implementation"]["digest"]
            or report.vm_runner_implementation_digest
            != candidate.image_manifest.vm_runner_implementation_digest
            or report.vm_runner_executable_digest
            != candidate.image_manifest.vm_runner_executable_digest
            or report.guest_agent_implementation_digest
            != candidate.image_manifest.guest_agent_implementation_digest
            or report.executor_implementation_digest
            != candidate.image_manifest.executor_implementation_digest
        ):
            raise ValueError("Mac/VM build or qualification evidence differs from candidate")
        build_digest = review.bundle_digest
    elif build_review_path is not None:
        raise ValueError("direct-host review-set must not include a VM build review")
    return {
        "schema_version": 1,
        "artifact": "proofgraph.verifier-deployment-review-set/1",
        "authority_effect": "none",
        "all_bindings_match": True,
        "candidate_digest": candidate.candidate_digest,
        "candidate_kind": (
            "native-darwin"
            if type(candidate) is NativeDarwinVerifierCandidateV2
            else (
                "native-linux"
                if type(candidate) is NativeLinuxVerifierCandidateV2
                else "mac-hosted-linux-vm"
            )
        ),
        "qualification_archive_digest": archive.archive_digest,
        "qualification_report_digest": report.report_digest,
        "operational_corpus_digest": report.operational_corpus_digest,
        "operational_qualification_report_digest": (
            report.operational_qualification_report_digest
        ),
        "operational_qualification_archive_digest": (
            report.operational_qualification_archive_digest
        ),
        "operational_validator_checker_identity_digests": list(
            report.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": list(
            report.reproduction_only_checker_identity_digests
        ),
        "build_review_bundle_digest": build_digest,
        "qualification_created": False,
        "approval_created": False,
        "activation_created": False,
    }


def _native_darwin_reviewed_deployment_summary(
    review: ReviewedNativeDarwinVerifierDeploymentV2,
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "artifact": (
            "proofgraph.reviewed-native-darwin-verifier-deployment-inspection/1"
        ),
        "source_record_type": review.record_type,
        "authority_effect": review.authority_effect,
        "deployment_review_digest": review.deployment_review_digest,
        "candidate_digest": review.candidate_digest,
        "candidate_kind": "native-darwin",
        "profile_digest": review.profile_digest,
        "assurance_tier": review.assurance_tier.value,
        "operating_system": review.operating_system.value,
        "architecture": review.architecture,
        "isolation_backend": review.isolation_backend,
        "deployment_configuration_digest": review.deployment_configuration_digest,
        "environment_manifest_digest": review.environment_manifest_digest,
        "toolchain_manifest_digest": review.toolchain_manifest_digest,
        "runtime_closure_digest": review.runtime_closure_digest,
        "runtime_closure_review_digest": review.runtime_closure_review_digest,
        "qualification_archive_kind": review.qualification_archive_kind,
        "qualification_archive_digest": review.qualification_archive_digest,
        "qualification_archive_manifest_digest": (
            review.qualification_archive_manifest_digest
        ),
        "qualification_output_manifest_digest": (
            review.qualification_output_manifest_digest
        ),
        "qualification_report_digest": review.qualification_report_digest,
        "operational_corpus_digest": review.operational_corpus_digest,
        "operational_qualification_report_digest": (
            review.operational_qualification_report_digest
        ),
        "operational_qualification_archive_digest": (
            review.operational_qualification_archive_digest
        ),
        "capability_report_digest": review.capability_report_digest,
        "qualification_suite_digest": review.qualification_suite_digest,
        "operational_validator_checker_identity_digests": list(
            review.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": list(
            review.reproduction_only_checker_identity_digests
        ),
        "qualification_evidence_digests": list(
            review.qualification_evidence_digests
        ),
        "qualification_identity_blob_digests": list(
            review.qualification_identity_blob_digests
        ),
        "verified_capabilities": list(review.verified_capabilities),
        "environment_evidence_digest": review.environment_evidence_digest,
        "toolchain_closure_evidence_digest": (
            review.toolchain_closure_evidence_digest
        ),
        "containment_evidence_digest": review.containment_evidence_digest,
        "runner_signing_evidence_digest": review.runner_signing_evidence_digest,
        "seatbelt_policy_review_evidence_digest": (
            review.seatbelt_policy_review_evidence_digest
        ),
        "operator_installation_execution_evidence_digest": (
            review.operator_installation_execution_evidence_digest
        ),
        "evidence_storage_durability_custody_digest": (
            review.evidence_storage_durability_custody_digest
        ),
        "lifecycle_cleanup_recovery_evidence_digest": (
            review.lifecycle_cleanup_recovery_evidence_digest
        ),
        "operational_monitoring_plan_digest": (
            review.operational_monitoring_plan_digest
        ),
        "runtime_closure_evidence_digests": list(
            review.runtime_closure_evidence_digests
        ),
        "retained_external_evidence_digests": list(
            review.retained_external_evidence_digests
        ),
        "reviewer_conclusion": review.reviewer_conclusion.value,
        "reviewed_by": review.reviewed_by,
        "reviewed_at": review.reviewed_at,
        "reviewer_statement": review.reviewer_statement,
        "completeness_is_external_reviewer_judgment": (
            review.completeness_is_external_reviewer_judgment
        ),
        "qualification_created": review.qualification_created,
        "approval_created": review.approval_created,
        "activation_created": review.activation_created,
        "trust_allowlist_modified": review.trust_allowlist_modified,
    }


def _reviewed_deployment_summary(path: Path) -> dict[str, object]:
    try:
        native_darwin = read_reviewed_native_darwin_verifier_deployment_v2(path)
    except ProofGraphError:
        native_darwin = None
    if native_darwin is not None:
        return _native_darwin_reviewed_deployment_summary(native_darwin)
    review = read_reviewed_verifier_deployment_v4(path)
    native_output_manifest_digest = (
        None
        if review.native_qualification_output_manifest is None
        else review.native_qualification_output_manifest["output_manifest_digest"]
    )
    mac_output_manifest_digest = (
        None
        if review.mac_qualification_output_manifest is None
        else review.mac_qualification_output_manifest["output_manifest_digest"]
    )
    containment = review.mac_host_containment_evidence
    return {
        "schema_version": 1,
        "artifact": "proofgraph.reviewed-verifier-deployment-inspection/4",
        "source_record_type": review.record_type,
        "authority_effect": review.authority_effect,
        "deployment_review_digest": review.deployment_review_digest,
        "candidate_digest": review.candidate_digest,
        "candidate_kind": review.candidate_kind.value,
        "profile_digest": review.profile_digest,
        "assurance_tier": review.assurance_tier.value,
        "operating_system": review.operating_system.value,
        "architecture": review.architecture,
        "isolation_backend": review.isolation_backend,
        "deployment_configuration_digest": (
            review.deployment_configuration_digest
        ),
        "environment_manifest_digest": review.environment_manifest_digest,
        "toolchain_manifest_digest": review.toolchain_manifest_digest,
        "qualification_archive_digest": review.qualification_archive_digest,
        "qualification_archive_manifest_digest": (
            review.qualification_archive_manifest_digest
        ),
        "qualification_report_digest": review.qualification_report_digest,
        "operational_corpus_digest": review.operational_corpus_digest,
        "operational_qualification_report_digest": (
            review.operational_qualification_report_digest
        ),
        "operational_qualification_archive_digest": (
            review.operational_qualification_archive_digest
        ),
        "operational_validator_checker_identity_digests": list(
            review.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": list(
            review.reproduction_only_checker_identity_digests
        ),
        "qualification_suite_digest": review.qualification_suite_digest,
        "runtime_closure_digest": review.runtime_closure_digest,
        "verified_capabilities": list(review.verified_capabilities),
        "qualification_evidence_digests": list(
            review.qualification_evidence_digests
        ),
        "retained_external_evidence_digests": list(
            review.retained_external_evidence_digests
        ),
        "reviewer_conclusion": review.reviewer_conclusion.value,
        "reviewed_by": review.reviewed_by,
        "reviewed_at": review.reviewed_at,
        "reviewer_statement": review.reviewer_statement,
        "host_attestation_digest": review.host_attestation_digest,
        "native_runtime_closure_review_digest": (
            None
            if review.native_runtime_closure_review is None
            else review.native_runtime_closure_review.runtime_closure_review_digest
        ),
        "native_host_environment_evidence_digest": (
            review.native_host_environment_evidence_digest
        ),
        "native_operator_installation_execution_evidence_digest": (
            review.native_operator_installation_execution_evidence_digest
        ),
        "native_evidence_storage_durability_custody_digest": (
            review.native_evidence_storage_durability_custody_digest
        ),
        "native_lifecycle_cleanup_recovery_evidence_digest": (
            review.native_lifecycle_cleanup_recovery_evidence_digest
        ),
        "native_operational_monitoring_plan_digest": (
            review.native_operational_monitoring_plan_digest
        ),
        "native_qualification_output_manifest_digest": (
            native_output_manifest_digest
        ),
        "mac_qualification_output_manifest_digest": mac_output_manifest_digest,
        "mac_build_review_bundle_digest": (
            None
            if review.mac_build_review_bundle is None
            else review.mac_build_review_bundle.bundle_digest
        ),
        "mac_host_containment_evidence": (
            None
            if containment is None
            else {
                "record_type": containment.record_type,
                "containment_evidence_digest": (
                    containment.containment_evidence_digest
                ),
                "service_credential_custody_evidence_digest": (
                    containment.service_credential_custody_evidence_digest
                ),
                "same_uid_process_isolation_evidence_digest": (
                    containment.same_uid_process_isolation_evidence_digest
                ),
                "private_apfs_storage_custody_evidence_digest": (
                    containment.private_apfs_storage_custody_evidence_digest
                ),
                "artifact_parent_chain_custody_evidence_digest": (
                    containment.artifact_parent_chain_custody_evidence_digest
                ),
            }
        ),
        "mac_host_environment_evidence_digest": (
            review.mac_host_environment_evidence_digest
        ),
        "mac_operator_installation_execution_evidence_digest": (
            review.mac_operator_installation_execution_evidence_digest
        ),
        "mac_evidence_storage_durability_custody_digest": (
            review.mac_evidence_storage_durability_custody_digest
        ),
        "mac_lifecycle_cleanup_recovery_evidence_digest": (
            review.mac_lifecycle_cleanup_recovery_evidence_digest
        ),
        "mac_operational_monitoring_plan_digest": (
            review.mac_operational_monitoring_plan_digest
        ),
        "mac_host_runtime_closure_evidence_digests": list(
            review.mac_host_runtime_closure_evidence_digests
        ),
        "mac_independent_build_replay_evidence_digests": list(
            review.mac_independent_build_replay_evidence_digests
        ),
        "mac_independent_boot_replay_evidence_digests": list(
            review.mac_independent_boot_replay_evidence_digests
        ),
        "completeness_is_external_reviewer_judgment": (
            review.completeness_is_external_reviewer_judgment
        ),
        "qualification_created": review.qualification_created,
        "approval_created": review.approval_created,
        "activation_created": review.activation_created,
        "trust_allowlist_modified": review.trust_allowlist_modified,
    }


def _authority_record_summary(path: Path) -> dict[str, object]:
    record = read_verifier_authority_record_v2(path)
    identity_fields = {
        VerifierProfileV2: "profile_digest",
        VerifierApprovalV3: "approval_digest",
        VerifierRevocationV3: "revocation_digest",
    }
    identity_field = identity_fields[type(record)]
    is_approval = type(record) is VerifierApprovalV3
    is_revocation = type(record) is VerifierRevocationV3
    return {
        "schema_version": 1,
        "artifact": "proofgraph.verifier-authority-record-inspection/2",
        "authority_effect": "none-by-file-presence",
        "record_type": record.record_type,
        "identity_field": identity_field,
        "record_digest": getattr(record, identity_field),
        "record": record.to_dict(),
        "external_trust_required": is_approval or is_revocation,
        "external_enablement_required": is_approval,
        "trusted_by_this_inspection": False,
        "enabled_by_this_inspection": False,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect exact authority-inert ProofGraph V2 verifier artifacts"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    candidate = commands.add_parser("candidate")
    candidate.add_argument("path", type=_absolute_path)
    qualification = commands.add_parser("qualification")
    qualification.add_argument("path", type=_absolute_path)
    build_review = commands.add_parser("build-review")
    build_review.add_argument("path", type=_absolute_path)
    review_set = commands.add_parser("review-set")
    review_set.add_argument("candidate_path", type=_absolute_path)
    review_set.add_argument("qualification_path", type=_absolute_path)
    review_set.add_argument("--build-review", type=_absolute_path)
    reviewed_deployment = commands.add_parser("reviewed-deployment")
    reviewed_deployment.add_argument("path", type=_absolute_path)
    authority_record = commands.add_parser("authority-record")
    authority_record.add_argument("path", type=_absolute_path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "candidate":
            summary = _candidate_summary(args.path)
        elif args.command == "qualification":
            summary = _qualification_summary(args.path)
        elif args.command == "build-review":
            summary = _build_review_summary(args.path)
        elif args.command == "review-set":
            summary = _review_set_summary(
                args.candidate_path,
                args.qualification_path,
                args.build_review,
            )
        elif args.command == "reviewed-deployment":
            summary = _reviewed_deployment_summary(args.path)
        else:
            summary = _authority_record_summary(args.path)
    except (OSError, ProofGraphError, TypeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    sys.stdout.buffer.write(canonical_json_bytes(summary) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
