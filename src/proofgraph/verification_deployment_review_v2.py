"""External, authority-inert review of exact verifier V2 deployments.

Candidate composition and qualification probes deliberately do not prove that
the complete pre-control runtime closure was inventoried.  This module records
that separate human/organizational review boundary.  Its records are sealed and
independently re-derive every machine-checkable binding, but the completeness
conclusion and the retained external evidence remain reviewer assertions.  A
record created here grants no verification authority; the V2 authority resolver
still requires a separately trusted approval and enabled activation.

For native Linux, only declarative image closure and package dependency closure
are accepted as completeness bases.  Runtime traces can be useful diagnostics,
but are intentionally not an accepted closure basis because absence from a
trace is not evidence that a dependency is unreachable.

For Darwin-hosted Linux VMs, the build-review bundle is only a structurally
consistent collection of records.  Its candidate receipt is unauthenticated and
its compile/root-assembly records are plans.  Baseline review therefore also
requires either independent build replay or reviewed signed-vendor provenance
plus direct binary/recipe review, the qualification archive's live boot and
lifecycle evidence, and an explicit reviewer conclusion.  A separate
independent boot replay and independent build replay are mandatory only for the
high-assurance tier.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, ClassVar, Final

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .executor_v2 import LocalExecutorV2Policy
from .errors import IntegrityError
from .models import StrictModel
from .verification_authority import (
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierQualificationV2,
)
from .verification_deployment_v2 import (
    MAX_VERIFIER_CANDIDATE_V2_BYTES,
    MacHostedLinuxVMVerifierCandidateV2,
    NativeLinuxVerifierCandidateV2,
    VerifierCandidateV2,
    parse_verifier_candidate_v2,
    verifier_candidate_v2_bytes,
)
from .verification_environment_v2 import CriticalToolchainFileV2
from .verification_qualification_archive_v2 import (
    LINUX_QUALIFICATION_BUNDLE_KIND_V2,
    MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
    import_linux_qualification_bundle_archive_v2,
    import_mac_vm_qualification_bundle_archive_v2,
)
from .verification_qualification_v2 import (
    QualificationEvidenceBlobV2,
    VerificationQualificationReportV2,
)
from .verification_operational_qualification_v2 import (
    OperationalQualificationArchiveV2,
    import_operational_qualification_archive_v2,
    review_operational_qualification_bundle_v2,
)
from .verification_vm_qualification_v2 import (
    MacHostedLinuxVMQualificationReportV2,
    mac_hosted_linux_vm_qualification_command_specs_v2,
)
from .verifier_vm import LinuxVerifierVMImageManifest, VerifierVMRunStage
from .verifier_vm_image_build_v2 import (
    MAX_BUILD_REVIEW_BUNDLE_BYTES,
    LinuxVerifierVMArtifactVerificationV2,
    LinuxVerifierVMBuildReviewBundleV2,
    LinuxVerifierVMRootAssemblyPlanV2,
    review_build_review_bundle_v2,
)


NATIVE_PRE_CONTROL_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE: Final = (
    "proofgraph.native-pre-control-runtime-closure-review/2"
)
REVIEWED_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE: Final = (
    "proofgraph.reviewed-verifier-deployment/2"
)
NATIVE_LINUX_LAUNCH_CONTRACT_V2_PROFILE: Final = (
    "proofgraph.native-linux-launch-contract/2"
)
MAC_VM_RUNTIME_CLOSURE_REVIEW_V2_PROFILE: Final = (
    "proofgraph.mac-hosted-linux-vm-runtime-closure-review/2"
)
DEPLOYMENT_REVIEW_V2_AUTHORITY_EFFECT: Final = "none"

_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_MAX_REVIEW_TEXT_BYTES: Final = 4096
MAX_REVIEWED_VERIFIER_DEPLOYMENT_V2_BYTES: Final = (
    MAX_VERIFIER_CANDIDATE_V2_BYTES + MAX_BUILD_REVIEW_BUNDLE_BYTES + 16 * 1024 * 1024
)
_MAX_REVIEW_JSON_DEPTH: Final = 64
_MAX_REVIEW_JSON_ITEMS: Final = 1_000_000
_REVIEW_READ_CHUNK_BYTES: Final = 1024 * 1024


class VerificationDeploymentReviewV2Error(IntegrityError):
    """A deployment review is incomplete, malformed, or misbound."""


class NativeRuntimeClosureBasisV2(str, Enum):
    """Closed non-trace bases accepted for native closure review."""

    DECLARATIVE_IMAGE_CLOSURE = "declarative-image-closure"
    PACKAGE_DEPENDENCY_CLOSURE = "package-dependency-closure"


class MacHostRuntimeClosureBasisV2(str, Enum):
    """Closed bases for the Darwin dependencies loaded before VM control."""

    EXACT_RUNTIME_FILE_INVENTORY = "exact-runtime-file-inventory"
    REVIEWED_APPLE_OS_BUILD_CLOSURE = "reviewed-apple-os-build-closure"


class MacBuildProvenanceBasisV2(str, Enum):
    """Closed baseline bases for the exact VM image artifact supply chain."""

    INDEPENDENT_REPRODUCIBLE_BUILD_REPLAY = (
        "independent-reproducible-build-replay"
    )
    REVIEWED_SIGNED_VENDOR_SUPPLY_CHAIN = (
        "reviewed-signed-vendor-supply-chain"
    )


class DeploymentReviewConclusionV2(str, Enum):
    """An explicit reviewer conclusion, not a conclusion made by this schema."""

    COMPLETE_FOR_BASELINE = "complete-for-baseline"
    COMPLETE_FOR_HIGH_ASSURANCE = "complete-for-high-assurance"


class VerifierCandidateKindV2(str, Enum):
    NATIVE_LINUX = "native-linux"
    MAC_HOSTED_LINUX_VM = "mac-hosted-linux-vm"


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_digest_tuple(
    values: object,
    *,
    field: str,
    nonempty: bool = True,
) -> None:
    if type(values) is not tuple:
        raise _schema_error(field, "must be an immutable digest array")
    if nonempty and not values:
        raise _schema_error(field, "must not be empty")
    if tuple(sorted(set(values))) != values:
        raise _schema_error(field, "must be sorted without duplicates")
    for value in values:
        _require_digest(value, field=field)


def _require_text(value: object, *, field: str) -> None:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value.encode("utf-8")) > _MAX_REVIEW_TEXT_BYTES
        or "\x00" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise _schema_error(field, "must be bounded, nonempty, and trimmed")


def _require_timestamp(value: object, *, field: str) -> None:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise _schema_error(field, "is not a valid timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise _schema_error(field, "must use UTC")


def _require_external_conclusion(
    *,
    assurance_tier: VerifierAssuranceTier,
    conclusion: DeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
    completeness_is_external_reviewer_judgment: bool,
    field: str,
) -> None:
    expected = {
        VerifierAssuranceTier.BASELINE: (
            DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
        ),
        VerifierAssuranceTier.HIGH_ASSURANCE: (
            DeploymentReviewConclusionV2.COMPLETE_FOR_HIGH_ASSURANCE
        ),
    }[assurance_tier]
    if conclusion is not expected:
        raise _schema_error(
            f"{field}.reviewer_conclusion",
            f"must be exactly {expected.value!r} for this assurance tier",
        )
    _require_text(reviewed_by, field=f"{field}.reviewed_by")
    _require_timestamp(reviewed_at, field=f"{field}.reviewed_at")
    _require_text(reviewer_statement, field=f"{field}.reviewer_statement")
    if completeness_is_external_reviewer_judgment is not True:
        raise _schema_error(
            field,
            "must disclose that completeness is an external reviewer judgment",
        )


def _exact_candidate(candidate: object) -> VerifierCandidateV2:
    if type(candidate) not in (
        NativeLinuxVerifierCandidateV2,
        MacHostedLinuxVMVerifierCandidateV2,
    ):
        raise VerificationDeploymentReviewV2Error(
            "deployment review requires one exact verifier V2 candidate"
        )
    try:
        parsed = parse_verifier_candidate_v2(verifier_candidate_v2_bytes(candidate))
    except Exception as exc:
        raise VerificationDeploymentReviewV2Error(
            "verifier candidate is malformed, mutated, or not canonical"
        ) from exc
    if type(parsed) is not type(candidate) or parsed != candidate:
        raise VerificationDeploymentReviewV2Error(
            "verifier candidate did not survive exact canonical review"
        )
    if type(candidate) is MacHostedLinuxVMVerifierCandidateV2:
        try:
            policy = LocalExecutorV2Policy(
                **dict(candidate.guest_bootstrap.executor_policy)
            )
            base = mac_hosted_linux_vm_qualification_command_specs_v2(
                executable_alias=candidate.qualification_probe_alias,
                executor_policy=policy,
            )
            observed = tuple(
                command
                for command in candidate.guest_bootstrap.command_registry.commands
                if command.stage is VerifierVMRunStage.QUALIFICATION_PROBE
            )
            timeout = next(
                command
                for command in observed
                if command.command_spec_digest
                == candidate.operational_timeout_command_spec_digest
            )
            expected = tuple(
                sorted((*base, timeout), key=lambda item: item.command_spec_digest)
            )
        except Exception as exc:
            raise VerificationDeploymentReviewV2Error(
                "Mac verifier candidate has an invalid retained qualification corpus"
            ) from exc
        bindings = {
            item.alias: item.digest
            for item in candidate.guest_bootstrap.executable_bindings
        }
        if (
            observed != expected
            or timeout.validator_command_spec_digest is not None
            or dict(timeout.declared_environment) != {}
            or timeout.command.count("timeout_control.py") != 1
            or not timeout.command
            or timeout.command[0]
            != candidate.operational_timeout_executable_alias
            or bindings.get(candidate.operational_timeout_executable_alias)
            not in candidate.profile.checker_identity_digests
        ):
            raise VerificationDeploymentReviewV2Error(
                "Mac verifier candidate differs from the fixed qualification and "
                "operational-timeout corpus"
            )
    return candidate


def _native_environment_inventory_digest(
    candidate: NativeLinuxVerifierCandidateV2,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-environment-inventory/2",
                "environment_manifest_digest": (
                    candidate.environment_manifest.environment_manifest_digest
                ),
                "critical_files": [
                    item.to_dict()
                    for item in candidate.environment_manifest.critical_files
                ],
            }
        )
    )


def _native_configuration_inventory_digest(
    candidate: NativeLinuxVerifierCandidateV2,
) -> str:
    configuration = candidate.deployment_configuration.configuration
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-configured-runtime-inventory/2",
                "deployment_configuration_digest": (
                    candidate.deployment_configuration_digest
                ),
                "launcher_python": configuration["launcher_python"],
                "worker": configuration["worker"],
                "system_read_paths": configuration["system_read_paths"],
                "execution_roots": configuration["execution_roots"],
                "executable_bindings": configuration["executable_bindings"],
            }
        )
    )


def _native_execution_roots_digest(
    candidate: NativeLinuxVerifierCandidateV2,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-execution-roots/2",
                "execution_roots": candidate.deployment_configuration.configuration[
                    "execution_roots"
                ],
            }
        )
    )


def _native_request_contract_digest(
    candidate: NativeLinuxVerifierCandidateV2,
) -> str:
    configuration = candidate.deployment_configuration.configuration
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-request-contract/2",
                "executor_implementation_digest": configuration[
                    "implementation_digest"
                ],
                "executor_policy_digest": configuration["policy_digest"],
                "working_directory": "descriptor-bound-request-directory",
                "working_directory_outer_launcher_cwd": "/",
                "execution_roots_digest": _native_execution_roots_digest(candidate),
                "request_environment": (
                    "bounded-validated-overlay-inside-isolated-worker"
                ),
                "outer_launcher_environment": dict(
                    NATIVE_LINUX_FIXED_LAUNCHER_ENVIRONMENT_V2
                ),
                "input_trees": "descriptor-bound-read-only-request-inventory",
                "output_tree": "fresh-descriptor-bound-write-only-root",
            }
        )
    )


NATIVE_LINUX_FIXED_LAUNCHER_ENVIRONMENT_V2: Mapping[str, str] = {
    "HOME": "/nonexistent",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "",
    "PYTHONHASHSEED": "0",
    "TZ": "UTC",
}


def _native_launcher_argv_template(
    candidate: NativeLinuxVerifierCandidateV2,
) -> tuple[str, ...]:
    python = candidate.deployment_configuration.configuration["launcher_python"]
    return (
        python["path"],
        "-I",
        "-S",
        "-B",
        "/proc/self/fd/{worker_fd}",
        "--config-fd",
        "{config_fd}",
        "--status-fd",
        "{status_fd}",
        "--config-digest",
        "{launch_configuration_digest}",
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeRuntimeClosureBasisEvidenceV2(StrictModel):
    """One retained declarative closure basis; trace-only is unrepresentable."""

    basis: NativeRuntimeClosureBasisV2
    closure_manifest_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(
            self.closure_manifest_digest,
            field=f"{type(self).__name__}.closure_manifest_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostRuntimeClosureBasisEvidenceV2(StrictModel):
    """Reviewed dyld/Swift/Foundation/Virtualization dependency closure basis."""

    basis: MacHostRuntimeClosureBasisV2
    closure_manifest_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(
            self.closure_manifest_digest,
            field=f"{type(self).__name__}.closure_manifest_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class MacBuildProvenanceBasisEvidenceV2(StrictModel):
    """Retained provenance plus independent binary/recipe review evidence.

    The signed-vendor basis is a baseline alternative to reproducing every
    upstream binary.  It still requires a separate direct review of the exact
    binary and recipe identities bound by the build-review bundle.
    """

    basis: MacBuildProvenanceBasisV2
    provenance_manifest_digest: str
    direct_binary_recipe_review_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        for field in (
            "provenance_manifest_digest",
            "direct_binary_recipe_review_digest",
        ):
            _require_digest(
                getattr(self, field), field=f"{type(self).__name__}.{field}"
            )
        if self.provenance_manifest_digest == self.direct_binary_recipe_review_digest:
            raise _schema_error(
                type(self).__name__,
                "must retain distinct provenance and direct-review evidence",
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class NativePreControlRuntimeClosureReviewV2(StrictModel):
    """Reviewer conclusion over one exact native pre-control runtime closure."""

    IDENTITY_FIELD: ClassVar[str] = "runtime_closure_review_digest"

    schema_version: int = SCHEMA_VERSION
    runtime_closure_review_digest: str = ""
    record_type: str = NATIVE_PRE_CONTROL_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE
    candidate: NativeLinuxVerifierCandidateV2
    candidate_digest: str
    profile_digest: str
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    environment_inventory: tuple[CriticalToolchainFileV2, ...]
    environment_inventory_digest: str
    configured_runtime_inventory_digest: str
    execution_roots_digest: str
    request_contract_digest: str
    launcher_argv_template: tuple[str, ...]
    launcher_executable_template: str
    launcher_environment: Mapping[str, str]
    launcher_cwd: str
    launcher_python_identity: Mapping[str, Any]
    worker_identity: Mapping[str, Any]
    closure_basis_evidence: tuple[NativeRuntimeClosureBasisEvidenceV2, ...]
    external_closure_evidence_digests: tuple[str, ...]
    reviewer_conclusion: DeploymentReviewConclusionV2
    reviewed_by: str
    reviewed_at: str
    reviewer_statement: str
    completeness_is_external_reviewer_judgment: bool = True
    trace_only_evidence_accepted: bool = False
    authority_effect: str = DEPLOYMENT_REVIEW_V2_AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_PRE_CONTROL_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(
            self.runtime_closure_review_digest,
            field=f"{name}.runtime_closure_review_digest",
            draft=True,
        )
        for field in (
            "candidate_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "environment_inventory_digest",
            "configured_runtime_inventory_digest",
            "execution_roots_digest",
            "request_contract_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        if type(self.candidate) is not NativeLinuxVerifierCandidateV2:
            raise _schema_error(f"{name}.candidate", "must be exact native candidate")
        self.candidate.require_valid_digest()
        candidate = self.candidate
        expected_scalars = {
            "candidate_digest": candidate.candidate_digest,
            "profile_digest": candidate.profile.profile_digest,
            "assurance_tier": candidate.profile.assurance_tier,
            "operating_system": candidate.profile.operating_system,
            "architecture": candidate.profile.architecture,
            "isolation_backend": candidate.profile.isolation_backend,
            "deployment_configuration_digest": candidate.deployment_configuration_digest,
            "environment_manifest_digest": (
                candidate.environment_manifest.environment_manifest_digest
            ),
            "environment_inventory_digest": _native_environment_inventory_digest(
                candidate
            ),
            "configured_runtime_inventory_digest": (
                _native_configuration_inventory_digest(candidate)
            ),
            "execution_roots_digest": _native_execution_roots_digest(candidate),
            "request_contract_digest": _native_request_contract_digest(candidate),
            "launcher_argv_template": _native_launcher_argv_template(candidate),
            "launcher_executable_template": "/proc/self/fd/{python_fd}",
            "launcher_cwd": "/",
        }
        for field, expected in expected_scalars.items():
            if getattr(self, field) != expected:
                raise _schema_error(
                    f"{name}.{field}", "differs from the exact native candidate"
                )
        if self.operating_system is not VerifierOperatingSystem.LINUX:
            raise _schema_error(f"{name}.operating_system", "must be native Linux")
        if self.environment_inventory != candidate.environment_manifest.critical_files:
            raise _schema_error(
                f"{name}.environment_inventory",
                "differs from the complete exact environment manifest inventory",
            )
        configuration = candidate.deployment_configuration.configuration
        if dict(self.launcher_python_identity) != dict(configuration["launcher_python"]):
            raise _schema_error(
                f"{name}.launcher_python_identity",
                "differs from the exact launcher Python identity",
            )
        if dict(self.worker_identity) != dict(configuration["worker"]):
            raise _schema_error(
                f"{name}.worker_identity",
                "differs from the exact worker identity",
            )
        if dict(self.launcher_environment) != dict(
            NATIVE_LINUX_FIXED_LAUNCHER_ENVIRONMENT_V2
        ):
            raise _schema_error(
                f"{name}.launcher_environment",
                "differs from the fixed pre-control launcher environment",
            )
        if (
            type(self.closure_basis_evidence) is not tuple
            or not self.closure_basis_evidence
            or any(
                type(item) is not NativeRuntimeClosureBasisEvidenceV2
                for item in self.closure_basis_evidence
            )
        ):
            raise _schema_error(
                f"{name}.closure_basis_evidence",
                "must contain exact declarative closure basis records",
            )
        bases = tuple(item.basis.value for item in self.closure_basis_evidence)
        if bases != tuple(sorted(set(bases))):
            raise _schema_error(
                f"{name}.closure_basis_evidence",
                "must be basis-sorted without duplicates",
            )
        _require_digest_tuple(
            self.external_closure_evidence_digests,
            field=f"{name}.external_closure_evidence_digests",
        )
        _require_external_conclusion(
            assurance_tier=self.assurance_tier,
            conclusion=self.reviewer_conclusion,
            reviewed_by=self.reviewed_by,
            reviewed_at=self.reviewed_at,
            reviewer_statement=self.reviewer_statement,
            completeness_is_external_reviewer_judgment=(
                self.completeness_is_external_reviewer_judgment
            ),
            field=name,
        )
        if self.trace_only_evidence_accepted is not False:
            raise _schema_error(
                f"{name}.trace_only_evidence_accepted",
                "must remain false because traces cannot establish closure",
            )
        if (
            self.authority_effect != DEPLOYMENT_REVIEW_V2_AUTHORITY_EFFECT
            or self.qualification_created
            or self.approval_created
            or self.activation_created
            or self.trust_allowlist_modified
        ):
            raise _schema_error(name, "must remain authority-inert")


def review_native_pre_control_runtime_closure_v2(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    closure_basis_evidence: tuple[NativeRuntimeClosureBasisEvidenceV2, ...],
    external_closure_evidence_digests: tuple[str, ...],
    reviewer_conclusion: DeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
) -> NativePreControlRuntimeClosureReviewV2:
    """Record external completeness review for an exact native candidate.

    This function re-derives candidate-controlled identities.  It cannot inspect
    the semantics of the caller's external evidence and does not itself prove
    that the declared closure is complete.
    """

    exact = _exact_candidate(candidate)
    if type(exact) is not NativeLinuxVerifierCandidateV2:
        raise VerificationDeploymentReviewV2Error(
            "native closure review requires an exact native Linux candidate"
        )
    if type(closure_basis_evidence) is not tuple or any(
        type(item) is not NativeRuntimeClosureBasisEvidenceV2
        for item in closure_basis_evidence
    ):
        raise VerificationDeploymentReviewV2Error(
            "closure basis must use exact declarative image/package records; "
            "trace-only evidence is rejected"
        )
    configuration = exact.deployment_configuration.configuration
    try:
        review = NativePreControlRuntimeClosureReviewV2(
            candidate=exact,
            candidate_digest=exact.candidate_digest,
            profile_digest=exact.profile.profile_digest,
            assurance_tier=exact.profile.assurance_tier,
            operating_system=exact.profile.operating_system,
            architecture=exact.profile.architecture,
            isolation_backend=exact.profile.isolation_backend,
            deployment_configuration_digest=exact.deployment_configuration_digest,
            environment_manifest_digest=(
                exact.environment_manifest.environment_manifest_digest
            ),
            environment_inventory=exact.environment_manifest.critical_files,
            environment_inventory_digest=_native_environment_inventory_digest(exact),
            configured_runtime_inventory_digest=(
                _native_configuration_inventory_digest(exact)
            ),
            execution_roots_digest=_native_execution_roots_digest(exact),
            request_contract_digest=_native_request_contract_digest(exact),
            launcher_argv_template=_native_launcher_argv_template(exact),
            launcher_executable_template="/proc/self/fd/{python_fd}",
            launcher_environment=NATIVE_LINUX_FIXED_LAUNCHER_ENVIRONMENT_V2,
            launcher_cwd="/",
            launcher_python_identity=configuration["launcher_python"],
            worker_identity=configuration["worker"],
            closure_basis_evidence=closure_basis_evidence,
            external_closure_evidence_digests=external_closure_evidence_digests,
            reviewer_conclusion=reviewer_conclusion,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            reviewer_statement=reviewer_statement,
        ).with_digest()
        # Exercise the persisted representation, including nested candidate parsing.
        reparsed = NativePreControlRuntimeClosureReviewV2.from_dict(review.to_dict())
    except Exception as exc:
        if isinstance(exc, VerificationDeploymentReviewV2Error):
            raise
        raise VerificationDeploymentReviewV2Error(
            "native runtime closure review is incomplete, invalid, or misbound"
        ) from exc
    if reparsed != review:
        raise VerificationDeploymentReviewV2Error(
            "native runtime closure review is not its canonical exact record"
        )
    return review


QualificationReportV2 = (
    VerificationQualificationReportV2 | MacHostedLinuxVMQualificationReportV2
)


def _report_expected_from_candidate(
    candidate: VerifierCandidateV2,
    report: QualificationReportV2,
) -> Mapping[str, object]:
    if type(candidate) is NativeLinuxVerifierCandidateV2:
        if type(report) is not VerificationQualificationReportV2:
            raise VerificationDeploymentReviewV2Error(
                "native candidate requires an exact native qualification report"
            )
        return {
            "profile_digest": candidate.profile.profile_digest,
            "assurance_tier": candidate.profile.assurance_tier,
            "operating_system": candidate.profile.operating_system,
            "architecture": candidate.profile.architecture,
            "isolation_backend": candidate.profile.isolation_backend,
            "deployment_configuration_digest": candidate.deployment_configuration_digest,
            "environment_manifest_digest": (
                candidate.environment_manifest.environment_manifest_digest
            ),
            "toolchain_manifest_digest": (
                candidate.environment_manifest.toolchain_manifest_digest
            ),
            "operational_corpus_digest": candidate.operational_corpus_digest,
            "operational_validator_checker_identity_digests": (
                candidate.operational_validator_checker_identity_digests
            ),
            "reproduction_only_checker_identity_digests": (
                candidate.reproduction_only_checker_identity_digests
            ),
        }
    if type(candidate) is not MacHostedLinuxVMVerifierCandidateV2 or type(
        report
    ) is not MacHostedLinuxVMQualificationReportV2:
        raise VerificationDeploymentReviewV2Error(
            "Mac candidate requires an exact Mac/Linux-VM qualification report"
        )
    host = candidate.host_configuration
    return {
        "profile_digest": candidate.profile.profile_digest,
        "assurance_tier": candidate.profile.assurance_tier,
        "operating_system": candidate.profile.operating_system,
        "architecture": candidate.profile.architecture,
        "isolation_backend": candidate.profile.isolation_backend,
        "deployment_configuration_digest": candidate.host_configuration_digest,
        "environment_manifest_digest": (
            candidate.image_manifest.environment_manifest_digest
        ),
        "toolchain_manifest_digest": candidate.image_manifest.toolchain_manifest_digest,
        "operational_corpus_digest": candidate.operational_corpus_digest,
        "operational_validator_checker_identity_digests": (
            candidate.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": (
            candidate.reproduction_only_checker_identity_digests
        ),
        "image_manifest_digest": candidate.image_manifest.manifest_digest,
        "bootstrap_digest": candidate.guest_bootstrap.bootstrap_digest,
        "host_adapter_implementation_digest": host["adapter_implementation"]["digest"],
        "vm_runner_implementation_digest": (
            candidate.image_manifest.vm_runner_implementation_digest
        ),
        "vm_runner_executable_digest": (
            candidate.image_manifest.vm_runner_executable_digest
        ),
        "guest_agent_implementation_digest": (
            candidate.image_manifest.guest_agent_implementation_digest
        ),
        "executor_implementation_digest": (
            candidate.image_manifest.executor_implementation_digest
        ),
    }


def _require_report_for_candidate(
    candidate: VerifierCandidateV2,
    report: QualificationReportV2,
) -> None:
    try:
        report.require_valid_digest()
    except Exception as exc:
        raise VerificationDeploymentReviewV2Error(
            "qualification report identity is invalid"
        ) from exc
    for field, expected in _report_expected_from_candidate(candidate, report).items():
        if getattr(report, field) != expected:
            raise VerificationDeploymentReviewV2Error(
                f"qualification report {field} differs from the exact candidate"
            )
def _require_mac_operational_timeout_binding(
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    qualification_bundle: object,
) -> None:
    """Reopen the retained operational archive and bind its timeout control.

    The Mac qualification archive importer has already reviewed the retained
    structural evidence, including this operational archive.  Deployment
    review nevertheless reopens the exact archive bytes here so the candidate's
    command-registry entry and resource fields cannot be substituted while
    retaining only the same high-level report fields.
    """

    report = getattr(qualification_bundle, "report", None)
    blobs = getattr(qualification_bundle, "blobs", None)
    if (
        type(report) is not MacHostedLinuxVMQualificationReportV2
        or type(blobs) is not tuple
    ):
        raise VerificationDeploymentReviewV2Error(
            "Mac qualification bundle is not exact"
        )
    retained = {
        getattr(item, "payload_digest", None): getattr(item, "payload", None)
        for item in blobs
    }
    payload = retained.get(report.operational_qualification_archive_digest)
    if type(payload) is not bytes:
        raise VerificationDeploymentReviewV2Error(
            "Mac qualification bundle lacks the retained operational archive"
        )
    try:
        archive = OperationalQualificationArchiveV2(
            archive_bytes=payload,
            archive_digest=report.operational_qualification_archive_digest,
            report_digest=report.operational_qualification_report_digest,
            corpus_digest=report.operational_corpus_digest,
            size_bytes=len(payload),
        )
        operational = import_operational_qualification_archive_v2(archive)
        reviewed = review_operational_qualification_bundle_v2(operational)
        corpus = operational.corpus
        timeout = next(
            command
            for command in candidate.guest_bootstrap.command_registry.commands
            if command.command_spec_digest
            == candidate.operational_timeout_command_spec_digest
        )
        expected_argv = tuple(
            "timeout_control.py" if item == "{timeout_driver}" else item
            for item in corpus.timeout_control_argv_template
        )
        bindings = {
            item.alias: item.digest
            for item in candidate.guest_bootstrap.executable_bindings
        }
    except Exception as exc:
        raise VerificationDeploymentReviewV2Error(
            "Mac operational timeout evidence is malformed or unavailable"
        ) from exc
    if (
        reviewed.report_digest != report.operational_qualification_report_digest
        or corpus.corpus_digest != candidate.operational_corpus_digest
        or corpus.timeout_control_executable_alias
        != candidate.operational_timeout_executable_alias
        or corpus.timeout_control_seconds != candidate.operational_timeout_seconds
        or corpus.timeout_control_memory_bytes
        != candidate.operational_timeout_memory_bytes
        or timeout.command != expected_argv
        or bindings.get(candidate.operational_timeout_executable_alias)
        != corpus.timeout_control_executable_digest
        or operational.timeout_evidence.executable_alias
        != candidate.operational_timeout_executable_alias
        or operational.timeout_evidence.timeout_seconds
        != candidate.operational_timeout_seconds
        or operational.timeout_evidence.memory_bytes
        != candidate.operational_timeout_memory_bytes
    ):
        raise VerificationDeploymentReviewV2Error(
            "Mac operational timeout evidence differs from the exact candidate"
        )


def _require_candidate_qualification_alias_binding(
    candidate: VerifierCandidateV2,
    qualification_bundle: object,
) -> None:
    """Bind retained qualification command aliases to the exact candidate."""

    report = getattr(qualification_bundle, "report", None)
    blobs = getattr(qualification_bundle, "blobs", None)
    if (
        type(report)
        not in (
            VerificationQualificationReportV2,
            MacHostedLinuxVMQualificationReportV2,
        )
        or type(blobs) is not tuple
        or any(type(item) is not QualificationEvidenceBlobV2 for item in blobs)
        or report.qualification_suite_digest not in report.identity_blob_digests
    ):
        raise VerificationDeploymentReviewV2Error(
            "qualification bundle lacks its exact retained suite identity"
        )
    matches = tuple(
        item
        for item in blobs
        if item.payload_digest == report.qualification_suite_digest
    )
    if len(matches) != 1:
        raise VerificationDeploymentReviewV2Error(
            "qualification bundle lacks one exact retained suite identity"
        )
    try:
        suite = json.loads(matches[0].payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise VerificationDeploymentReviewV2Error(
            "retained qualification suite identity is malformed"
        ) from exc
    if (
        type(suite) is not dict
        or canonical_json_bytes(suite) != matches[0].payload
        or suite.get("probe_executable_alias")
        != candidate.qualification_probe_alias
    ):
        raise VerificationDeploymentReviewV2Error(
            "retained qualification probe alias differs from the exact candidate"
        )
    if type(candidate) is NativeLinuxVerifierCandidateV2:
        if (
            suite.get("checker_executable_aliases")
            != list(candidate.checker_executable_aliases)
        ):
            raise VerificationDeploymentReviewV2Error(
                "retained qualification checker aliases differ from the exact candidate"
            )
        try:
            configured = candidate.deployment_configuration.configuration[
                "executable_bindings"
            ]
            required_aliases = sorted(
                {
                    *candidate.checker_executable_aliases,
                    candidate.qualification_probe_alias,
                }
            )
            expected_bindings = [
                {
                    "alias": alias,
                    "declared_digest": configured[alias]["declared_digest"],
                }
                for alias in required_aliases
            ]
            expected_probe_digest = configured[
                candidate.qualification_probe_alias
            ]["declared_digest"]
        except (KeyError, TypeError) as exc:
            raise VerificationDeploymentReviewV2Error(
                "native candidate lacks an exact executable alias binding"
            ) from exc
        if (
            suite.get("executable_alias_bindings") != expected_bindings
            or suite.get("probe_executable_digest") != expected_probe_digest
        ):
            raise VerificationDeploymentReviewV2Error(
                "retained qualification alias-to-digest bindings differ from the "
                "exact candidate"
            )


def _reviewed_mac_build_chain(
    bundle: LinuxVerifierVMBuildReviewBundleV2,
) -> tuple[
    LinuxVerifierVMBuildReviewBundleV2,
    LinuxVerifierVMRootAssemblyPlanV2,
    LinuxVerifierVMArtifactVerificationV2,
    LinuxVerifierVMImageManifest,
]:
    if type(bundle) is not LinuxVerifierVMBuildReviewBundleV2:
        raise VerificationDeploymentReviewV2Error(
            "Mac deployment review requires an exact build-review bundle"
        )
    try:
        reviewed = review_build_review_bundle_v2(bundle.to_bytes())
        by_role = {item.role: item for item in reviewed.blobs}
        root_plan = LinuxVerifierVMRootAssemblyPlanV2.from_bytes(
            by_role["root-assembly-plan"].payload
        )
        artifacts = LinuxVerifierVMArtifactVerificationV2.from_bytes(
            by_role["final-artifact-verification"].payload
        )
        image = LinuxVerifierVMImageManifest.from_bytes(
            by_role["image-manifest"].payload
        )
    except Exception as exc:
        raise VerificationDeploymentReviewV2Error(
            "Mac build-review bundle is malformed or internally inconsistent"
        ) from exc
    if reviewed != bundle:
        raise VerificationDeploymentReviewV2Error(
            "Mac build-review bundle is not its canonical exact record"
        )
    return reviewed, root_plan, artifacts, image


def mac_vm_runtime_closure_digest_v2(
    *,
    candidate_digest: str,
    build_review_bundle_digest: str,
    image_manifest_digest: str,
    final_recipe_digest: str,
    root_assembly_plan_digest: str,
    final_root_tree_digest: str,
    final_artifact_verification_digest: str,
    final_kernel_image_digest: str,
    final_initial_ramdisk_digest: str,
    final_root_filesystem_digest: str,
    host_runtime_closure_basis_evidence: tuple[
        MacHostRuntimeClosureBasisEvidenceV2, ...
    ],
    host_runtime_closure_evidence_digests: tuple[str, ...],
    build_provenance_basis_evidence: tuple[
        MacBuildProvenanceBasisEvidenceV2, ...
    ],
    independent_build_replay_evidence_digests: tuple[str, ...],
    independent_boot_replay_evidence_digests: tuple[str, ...],
    reviewer_conclusion: DeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
    host_attestation_digest: str | None = None,
) -> str:
    """Derive the exact reviewed Mac/VM runtime-closure identity."""

    payload: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "profile": MAC_VM_RUNTIME_CLOSURE_REVIEW_V2_PROFILE,
        "candidate_digest": candidate_digest,
        "build_review_bundle_digest": build_review_bundle_digest,
        "image_manifest_digest": image_manifest_digest,
        "final_recipe_digest": final_recipe_digest,
        "root_assembly_plan_digest": root_assembly_plan_digest,
        "final_root_tree_digest": final_root_tree_digest,
        "final_artifact_verification_digest": final_artifact_verification_digest,
        "final_kernel_image_digest": final_kernel_image_digest,
        "final_initial_ramdisk_digest": final_initial_ramdisk_digest,
        "final_root_filesystem_digest": final_root_filesystem_digest,
        "host_runtime_closure_basis_evidence": [
            item.to_dict() for item in host_runtime_closure_basis_evidence
        ],
        "host_runtime_closure_evidence_digests": list(
            host_runtime_closure_evidence_digests
        ),
        "build_provenance_basis_evidence": [
            item.to_dict() for item in build_provenance_basis_evidence
        ],
        "independent_build_replay_evidence_digests": list(
            independent_build_replay_evidence_digests
        ),
        "independent_boot_replay_evidence_digests": list(
            independent_boot_replay_evidence_digests
        ),
        "reviewer_conclusion": reviewer_conclusion.value,
        "reviewed_by": reviewed_by,
        "reviewed_at": reviewed_at,
        "reviewer_statement": reviewer_statement,
        "completeness_is_external_reviewer_judgment": True,
    }
    if host_attestation_digest is not None:
        payload["host_attestation_digest"] = host_attestation_digest
    return sha256_digest(canonical_json_bytes(payload))


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewedVerifierDeploymentV2(StrictModel):
    """Exact candidate + archive + external closure review; no authority grant."""

    IDENTITY_FIELD: ClassVar[str] = "deployment_review_digest"

    schema_version: int = SCHEMA_VERSION
    deployment_review_digest: str = ""
    record_type: str = REVIEWED_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE
    candidate: VerifierCandidateV2
    candidate_digest: str
    candidate_kind: VerifierCandidateKindV2
    profile_digest: str
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    qualification_archive_digest: str
    qualification_archive_manifest_digest: str
    qualification_archive_kind: str
    qualification_report: QualificationReportV2
    qualification_report_digest: str
    operational_corpus_digest: str
    operational_qualification_report_digest: str
    operational_qualification_archive_digest: str
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    capability_report_digest: str
    qualification_suite_digest: str
    qualification_evidence_digests: tuple[str, ...]
    verified_capabilities: tuple[str, ...]
    runtime_closure_digest: str
    retained_external_evidence_digests: tuple[str, ...]
    reviewer_conclusion: DeploymentReviewConclusionV2
    reviewed_by: str
    reviewed_at: str
    reviewer_statement: str
    native_runtime_closure_review: NativePreControlRuntimeClosureReviewV2 | None = None
    mac_build_review_bundle: LinuxVerifierVMBuildReviewBundleV2 | None = None
    mac_host_runtime_closure_basis_evidence: tuple[
        MacHostRuntimeClosureBasisEvidenceV2, ...
    ] = ()
    mac_host_runtime_closure_evidence_digests: tuple[str, ...] = ()
    mac_build_provenance_basis_evidence: tuple[
        MacBuildProvenanceBasisEvidenceV2, ...
    ] = ()
    mac_independent_build_replay_evidence_digests: tuple[str, ...] = ()
    mac_independent_boot_replay_evidence_digests: tuple[str, ...] = ()
    mac_image_manifest_digest: str | None = None
    mac_final_recipe_digest: str | None = None
    mac_root_assembly_plan_digest: str | None = None
    mac_final_root_tree_digest: str | None = None
    mac_final_artifact_verification_digest: str | None = None
    mac_final_kernel_image_digest: str | None = None
    mac_final_initial_ramdisk_digest: str | None = None
    mac_final_root_filesystem_digest: str | None = None
    host_attestation_digest: str | None = None
    completeness_is_external_reviewer_judgment: bool = True
    authority_effect: str = DEPLOYMENT_REVIEW_V2_AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != REVIEWED_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "deployment_review_digest",
            "candidate_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "qualification_archive_digest",
            "qualification_archive_manifest_digest",
            "qualification_report_digest",
            "operational_corpus_digest",
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
            "capability_report_digest",
            "qualification_suite_digest",
            "runtime_closure_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "deployment_review_digest",
            )
        _require_digest_tuple(
            self.qualification_evidence_digests,
            field=f"{name}.qualification_evidence_digests",
        )
        _require_digest_tuple(
            self.operational_validator_checker_identity_digests,
            field=f"{name}.operational_validator_checker_identity_digests",
            nonempty=False,
        )
        _require_digest_tuple(
            self.reproduction_only_checker_identity_digests,
            field=f"{name}.reproduction_only_checker_identity_digests",
            nonempty=False,
        )
        _require_digest_tuple(
            self.retained_external_evidence_digests,
            field=f"{name}.retained_external_evidence_digests",
        )
        candidate = self.candidate
        if type(candidate) not in (
            NativeLinuxVerifierCandidateV2,
            MacHostedLinuxVMVerifierCandidateV2,
        ):
            raise _schema_error(f"{name}.candidate", "has an inexact type")
        try:
            _exact_candidate(candidate)
        except VerificationDeploymentReviewV2Error as exc:
            raise _schema_error(
                f"{name}.candidate", "failed strict canonical candidate review"
            ) from exc
        profile = candidate.profile
        expected_candidate_kind = (
            VerifierCandidateKindV2.NATIVE_LINUX
            if type(candidate) is NativeLinuxVerifierCandidateV2
            else VerifierCandidateKindV2.MAC_HOSTED_LINUX_VM
        )
        expected_configuration = (
            candidate.deployment_configuration_digest
            if type(candidate) is NativeLinuxVerifierCandidateV2
            else candidate.host_configuration_digest
        )
        expected_environment = (
            candidate.environment_manifest.environment_manifest_digest
            if type(candidate) is NativeLinuxVerifierCandidateV2
            else candidate.image_manifest.environment_manifest_digest
        )
        expected_toolchain = (
            candidate.environment_manifest.toolchain_manifest_digest
            if type(candidate) is NativeLinuxVerifierCandidateV2
            else candidate.image_manifest.toolchain_manifest_digest
        )
        expected_scalars = {
            "candidate_digest": candidate.candidate_digest,
            "candidate_kind": expected_candidate_kind,
            "profile_digest": profile.profile_digest,
            "assurance_tier": profile.assurance_tier,
            "operating_system": profile.operating_system,
            "architecture": profile.architecture,
            "isolation_backend": profile.isolation_backend,
            "deployment_configuration_digest": expected_configuration,
            "environment_manifest_digest": expected_environment,
            "toolchain_manifest_digest": expected_toolchain,
            "operational_corpus_digest": candidate.operational_corpus_digest,
        }
        for field, expected in expected_scalars.items():
            if getattr(self, field) != expected:
                raise _schema_error(
                    f"{name}.{field}", "differs from the exact candidate"
                )
        report = self.qualification_report
        if type(report) not in (
            VerificationQualificationReportV2,
            MacHostedLinuxVMQualificationReportV2,
        ):
            raise _schema_error(
                f"{name}.qualification_report", "has an inexact type"
            )
        report.require_valid_digest()
        try:
            _require_report_for_candidate(candidate, report)
        except VerificationDeploymentReviewV2Error as exc:
            raise _schema_error(
                f"{name}.qualification_report", "differs from the candidate"
            ) from exc
        report_expected = {
            "qualification_report_digest": report.report_digest,
            "operational_qualification_report_digest": (
                report.operational_qualification_report_digest
            ),
            "operational_qualification_archive_digest": (
                report.operational_qualification_archive_digest
            ),
            "operational_validator_checker_identity_digests": (
                report.operational_validator_checker_identity_digests
            ),
            "reproduction_only_checker_identity_digests": (
                report.reproduction_only_checker_identity_digests
            ),
            "capability_report_digest": report.capability_report_digest,
            "qualification_suite_digest": report.qualification_suite_digest,
            "qualification_evidence_digests": report.evidence_digests,
            "verified_capabilities": report.verified_capabilities,
        }
        for field, expected in report_expected.items():
            if getattr(self, field) != expected:
                raise _schema_error(
                    f"{name}.{field}", "differs from the exact qualification report"
                )
        if self.qualification_archive_kind not in {
            LINUX_QUALIFICATION_BUNDLE_KIND_V2,
            MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
        }:
            raise _schema_error(
                f"{name}.qualification_archive_kind", "is unsupported"
            )
        _require_external_conclusion(
            assurance_tier=self.assurance_tier,
            conclusion=self.reviewer_conclusion,
            reviewed_by=self.reviewed_by,
            reviewed_at=self.reviewed_at,
            reviewer_statement=self.reviewer_statement,
            completeness_is_external_reviewer_judgment=(
                self.completeness_is_external_reviewer_judgment
            ),
            field=name,
        )
        if self.host_attestation_digest is not None:
            _require_digest(
                self.host_attestation_digest,
                field=f"{name}.host_attestation_digest",
            )
        if (
            self.assurance_tier is VerifierAssuranceTier.HIGH_ASSURANCE
            and self.host_attestation_digest is None
        ):
            raise _schema_error(
                f"{name}.host_attestation_digest",
                "is required for high-assurance deployment review",
            )
        if type(candidate) is NativeLinuxVerifierCandidateV2:
            self._require_native(candidate)
        else:
            self._require_mac(candidate)
        if (
            self.authority_effect != DEPLOYMENT_REVIEW_V2_AUTHORITY_EFFECT
            or self.qualification_created
            or self.approval_created
            or self.activation_created
            or self.trust_allowlist_modified
        ):
            raise _schema_error(name, "must remain authority-inert")

    def _require_native(self, candidate: NativeLinuxVerifierCandidateV2) -> None:
        name = type(self).__name__
        closure = self.native_runtime_closure_review
        if type(closure) is not NativePreControlRuntimeClosureReviewV2:
            raise _schema_error(
                f"{name}.native_runtime_closure_review",
                "must be present for a native candidate",
            )
        closure.require_valid_digest()
        if closure.candidate != candidate or closure.candidate_digest != candidate.candidate_digest:
            raise _schema_error(
                f"{name}.native_runtime_closure_review",
                "names a different exact candidate",
            )
        if self.runtime_closure_digest != closure.runtime_closure_review_digest:
            raise _schema_error(
                f"{name}.runtime_closure_digest",
                "differs from the native closure review",
            )
        if self.retained_external_evidence_digests != (
            closure.external_closure_evidence_digests
        ):
            raise _schema_error(
                f"{name}.retained_external_evidence_digests",
                "differs from the retained native closure evidence",
            )
        if self.qualification_archive_kind != LINUX_QUALIFICATION_BUNDLE_KIND_V2:
            raise _schema_error(
                f"{name}.qualification_archive_kind", "must be native Linux"
            )
        if self.mac_build_review_bundle is not None or any(
            value is not None
            for value in (
                self.mac_image_manifest_digest,
                self.mac_final_recipe_digest,
                self.mac_root_assembly_plan_digest,
                self.mac_final_root_tree_digest,
                self.mac_final_artifact_verification_digest,
                self.mac_final_kernel_image_digest,
                self.mac_final_initial_ramdisk_digest,
                self.mac_final_root_filesystem_digest,
            )
        ):
            raise _schema_error(name, "native review cannot contain a Mac build chain")
        if (
            self.mac_host_runtime_closure_basis_evidence
            or self.mac_host_runtime_closure_evidence_digests
            or self.mac_build_provenance_basis_evidence
            or self.mac_independent_build_replay_evidence_digests
            or self.mac_independent_boot_replay_evidence_digests
        ):
            raise _schema_error(name, "native review cannot contain Mac closure evidence")

    def _require_mac(self, candidate: MacHostedLinuxVMVerifierCandidateV2) -> None:
        name = type(self).__name__
        if self.native_runtime_closure_review is not None:
            raise _schema_error(
                f"{name}.native_runtime_closure_review",
                "cannot be present for a Mac candidate",
            )
        if self.qualification_archive_kind != MAC_VM_QUALIFICATION_BUNDLE_KIND_V2:
            raise _schema_error(
                f"{name}.qualification_archive_kind", "must be Mac/Linux-VM"
            )
        bundle = self.mac_build_review_bundle
        if type(bundle) is not LinuxVerifierVMBuildReviewBundleV2:
            raise _schema_error(
                f"{name}.mac_build_review_bundle", "must be present and exact"
            )
        try:
            reviewed, root_plan, artifacts, image = _reviewed_mac_build_chain(bundle)
        except VerificationDeploymentReviewV2Error as exc:
            raise _schema_error(
                f"{name}.mac_build_review_bundle", "is invalid"
            ) from exc
        if (
            candidate.build_review_bundle_digest != reviewed.bundle_digest
            or candidate.image_manifest != image
        ):
            raise _schema_error(
                f"{name}.mac_build_review_bundle",
                "differs from the candidate's exact bundle/image",
            )
        _require_digest_tuple(
            self.mac_host_runtime_closure_evidence_digests,
            field=f"{name}.mac_host_runtime_closure_evidence_digests",
        )
        _require_digest_tuple(
            self.mac_independent_build_replay_evidence_digests,
            field=f"{name}.mac_independent_build_replay_evidence_digests",
            nonempty=False,
        )
        _require_digest_tuple(
            self.mac_independent_boot_replay_evidence_digests,
            field=f"{name}.mac_independent_boot_replay_evidence_digests",
            nonempty=(
                self.assurance_tier is VerifierAssuranceTier.HIGH_ASSURANCE
            ),
        )
        if (
            type(self.mac_host_runtime_closure_basis_evidence) is not tuple
            or not self.mac_host_runtime_closure_basis_evidence
            or any(
                type(item) is not MacHostRuntimeClosureBasisEvidenceV2
                for item in self.mac_host_runtime_closure_basis_evidence
            )
        ):
            raise _schema_error(
                f"{name}.mac_host_runtime_closure_basis_evidence",
                "must retain an exact reviewed Darwin runtime closure basis",
            )
        host_bases = tuple(
            item.basis.value
            for item in self.mac_host_runtime_closure_basis_evidence
        )
        if host_bases != tuple(sorted(set(host_bases))):
            raise _schema_error(
                f"{name}.mac_host_runtime_closure_basis_evidence",
                "must be basis-sorted without duplicates",
            )
        if (
            type(self.mac_build_provenance_basis_evidence) is not tuple
            or not self.mac_build_provenance_basis_evidence
            or any(
                type(item) is not MacBuildProvenanceBasisEvidenceV2
                for item in self.mac_build_provenance_basis_evidence
            )
        ):
            raise _schema_error(
                f"{name}.mac_build_provenance_basis_evidence",
                "must retain an exact reviewed build-provenance basis",
            )
        build_bases = tuple(
            item.basis.value for item in self.mac_build_provenance_basis_evidence
        )
        if build_bases != tuple(sorted(set(build_bases))):
            raise _schema_error(
                f"{name}.mac_build_provenance_basis_evidence",
                "must be basis-sorted without duplicates",
            )
        has_replay_basis = (
            MacBuildProvenanceBasisV2.INDEPENDENT_REPRODUCIBLE_BUILD_REPLAY.value
            in build_bases
        )
        if has_replay_basis != bool(
            self.mac_independent_build_replay_evidence_digests
        ):
            raise _schema_error(
                f"{name}.mac_independent_build_replay_evidence_digests",
                "must be present exactly when independent build replay is claimed",
            )
        if (
            self.assurance_tier is VerifierAssuranceTier.HIGH_ASSURANCE
            and not has_replay_basis
        ):
            raise _schema_error(
                f"{name}.mac_build_provenance_basis_evidence",
                "high assurance requires independent reproducible-build replay",
            )
        provenance_evidence = {
            digest
            for item in self.mac_build_provenance_basis_evidence
            for digest in (
                item.provenance_manifest_digest,
                item.direct_binary_recipe_review_digest,
            )
        }
        if len(provenance_evidence) != 2 * len(
            self.mac_build_provenance_basis_evidence
        ):
            raise _schema_error(
                f"{name}.mac_build_provenance_basis_evidence",
                "must retain distinct provenance and direct-review artifacts",
            )
        evidence_groups = (
            set(self.mac_host_runtime_closure_evidence_digests),
            provenance_evidence,
            set(self.mac_independent_build_replay_evidence_digests),
            set(self.mac_independent_boot_replay_evidence_digests),
        )
        if any(
            left.intersection(right)
            for index, left in enumerate(evidence_groups)
            for right in evidence_groups[index + 1 :]
        ):
            raise _schema_error(
                name,
                "host closure, build provenance/replay, and boot replay evidence "
                "must use distinct artifacts",
            )
        combined = tuple(
            sorted(
                {
                    *self.mac_host_runtime_closure_evidence_digests,
                    *provenance_evidence,
                    *self.mac_independent_build_replay_evidence_digests,
                    *self.mac_independent_boot_replay_evidence_digests,
                }
            )
        )
        if self.retained_external_evidence_digests != combined:
            raise _schema_error(
                f"{name}.retained_external_evidence_digests",
                "differs from the exact retained host/build/boot review evidence",
            )
        expected = {
            "mac_image_manifest_digest": image.manifest_digest,
            "mac_final_recipe_digest": reviewed.final_recipe_digest,
            "mac_root_assembly_plan_digest": root_plan.plan_digest,
            "mac_final_root_tree_digest": root_plan.root_tree_digest,
            "mac_final_artifact_verification_digest": (
                artifacts.artifact_verification_digest
            ),
            "mac_final_kernel_image_digest": artifacts.kernel_image_digest,
            "mac_final_initial_ramdisk_digest": artifacts.initial_ramdisk_digest,
            "mac_final_root_filesystem_digest": artifacts.root_filesystem_digest,
        }
        for field, wanted in expected.items():
            if getattr(self, field) != wanted:
                raise _schema_error(
                    f"{name}.{field}", "differs from the reviewed final artifact chain"
                )
        if (
            root_plan.expected_output_digest != artifacts.root_filesystem_digest
            or image.root_filesystem_digest != artifacts.root_filesystem_digest
            or image.kernel_image_digest != artifacts.kernel_image_digest
            or image.initial_ramdisk_digest != artifacts.initial_ramdisk_digest
        ):
            raise _schema_error(name, "Mac final image/artifact chain is inconsistent")
        expected_runtime_closure = mac_vm_runtime_closure_digest_v2(
            candidate_digest=candidate.candidate_digest,
            build_review_bundle_digest=reviewed.bundle_digest,
            image_manifest_digest=image.manifest_digest,
            final_recipe_digest=reviewed.final_recipe_digest,
            root_assembly_plan_digest=root_plan.plan_digest,
            final_root_tree_digest=root_plan.root_tree_digest,
            final_artifact_verification_digest=(
                artifacts.artifact_verification_digest
            ),
            final_kernel_image_digest=artifacts.kernel_image_digest,
            final_initial_ramdisk_digest=artifacts.initial_ramdisk_digest,
            final_root_filesystem_digest=artifacts.root_filesystem_digest,
            host_runtime_closure_basis_evidence=(
                self.mac_host_runtime_closure_basis_evidence
            ),
            host_runtime_closure_evidence_digests=(
                self.mac_host_runtime_closure_evidence_digests
            ),
            build_provenance_basis_evidence=(
                self.mac_build_provenance_basis_evidence
            ),
            independent_build_replay_evidence_digests=(
                self.mac_independent_build_replay_evidence_digests
            ),
            independent_boot_replay_evidence_digests=(
                self.mac_independent_boot_replay_evidence_digests
            ),
            reviewer_conclusion=self.reviewer_conclusion,
            reviewed_by=self.reviewed_by,
            reviewed_at=self.reviewed_at,
            reviewer_statement=self.reviewer_statement,
            host_attestation_digest=self.host_attestation_digest,
        )
        if self.runtime_closure_digest != expected_runtime_closure:
            raise _schema_error(
                f"{name}.runtime_closure_digest",
                "differs from the exact reviewed Mac/VM closure",
            )


def review_verifier_deployment_v2(
    *,
    candidate: VerifierCandidateV2,
    qualification_archive: QualificationBundleArchiveV2,
    reviewer_conclusion: DeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
    native_runtime_closure_review: NativePreControlRuntimeClosureReviewV2 | None = None,
    mac_build_review_bundle: LinuxVerifierVMBuildReviewBundleV2 | None = None,
    mac_host_runtime_closure_basis_evidence: tuple[
        MacHostRuntimeClosureBasisEvidenceV2, ...
    ] = (),
    mac_host_runtime_closure_evidence_digests: tuple[str, ...] = (),
    mac_build_provenance_basis_evidence: tuple[
        MacBuildProvenanceBasisEvidenceV2, ...
    ] = (),
    mac_independent_build_replay_evidence_digests: tuple[str, ...] = (),
    mac_independent_boot_replay_evidence_digests: tuple[str, ...] = (),
    host_attestation_digest: str | None = None,
) -> ReviewedVerifierDeploymentV2:
    """Strictly import qualification evidence and record external review."""

    exact = _exact_candidate(candidate)
    if type(qualification_archive) is not QualificationBundleArchiveV2:
        raise VerificationDeploymentReviewV2Error(
            "deployment review requires the exact qualification archive wrapper"
        )
    try:
        # Reconstruct the wrapper to detect hostile post-construction mutation.
        archive = QualificationBundleArchiveV2(
            archive_bytes=qualification_archive.archive_bytes,
            archive_digest=qualification_archive.archive_digest,
            manifest_digest=qualification_archive.manifest_digest,
            bundle_kind=qualification_archive.bundle_kind,
            size_bytes=qualification_archive.size_bytes,
        )
        if type(exact) is NativeLinuxVerifierCandidateV2:
            bundle = import_linux_qualification_bundle_archive_v2(archive)
        else:
            bundle = import_mac_vm_qualification_bundle_archive_v2(archive)
        report = bundle.report
        _require_report_for_candidate(exact, report)
        if type(exact) is NativeLinuxVerifierCandidateV2:
            _require_candidate_qualification_alias_binding(exact, bundle)
        else:
            # The archive importer has already replayed the retained lifecycle
            # structural evidence whenever this digest is present.  Portable
            # and synthetic bundles intentionally omit it and may still be
            # inspected, but they cannot cross this authority-bearing review
            # boundary.
            if report.lifecycle_report_digest is None:
                raise VerificationDeploymentReviewV2Error(
                    "Mac deployment review requires retained live lifecycle evidence"
                )
            _require_candidate_qualification_alias_binding(exact, bundle)
            _require_mac_operational_timeout_binding(exact, bundle)
    except Exception as exc:
        if isinstance(exc, VerificationDeploymentReviewV2Error):
            raise
        raise VerificationDeploymentReviewV2Error(
            "qualification archive is malformed, mutated, or bound elsewhere"
        ) from exc

    common: dict[str, object] = {
        "candidate": exact,
        "candidate_digest": exact.candidate_digest,
        "candidate_kind": (
            VerifierCandidateKindV2.NATIVE_LINUX
            if type(exact) is NativeLinuxVerifierCandidateV2
            else VerifierCandidateKindV2.MAC_HOSTED_LINUX_VM
        ),
        "profile_digest": exact.profile.profile_digest,
        "assurance_tier": exact.profile.assurance_tier,
        "operating_system": exact.profile.operating_system,
        "architecture": exact.profile.architecture,
        "isolation_backend": exact.profile.isolation_backend,
        "qualification_archive_digest": archive.archive_digest,
        "qualification_archive_manifest_digest": archive.manifest_digest,
        "qualification_archive_kind": archive.bundle_kind,
        "qualification_report": report,
        "qualification_report_digest": report.report_digest,
        "operational_corpus_digest": report.operational_corpus_digest,
        "operational_qualification_report_digest": (
            report.operational_qualification_report_digest
        ),
        "operational_qualification_archive_digest": (
            report.operational_qualification_archive_digest
        ),
        "operational_validator_checker_identity_digests": (
            report.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": (
            report.reproduction_only_checker_identity_digests
        ),
        "capability_report_digest": report.capability_report_digest,
        "qualification_suite_digest": report.qualification_suite_digest,
        "qualification_evidence_digests": report.evidence_digests,
        "verified_capabilities": report.verified_capabilities,
        "reviewer_conclusion": reviewer_conclusion,
        "reviewed_by": reviewed_by,
        "reviewed_at": reviewed_at,
        "reviewer_statement": reviewer_statement,
        "host_attestation_digest": host_attestation_digest,
    }
    if type(exact) is NativeLinuxVerifierCandidateV2:
        closure = native_runtime_closure_review
        if type(closure) is not NativePreControlRuntimeClosureReviewV2:
            raise VerificationDeploymentReviewV2Error(
                "native deployment review requires an exact runtime closure review"
            )
        common.update(
            {
                "deployment_configuration_digest": (
                    exact.deployment_configuration_digest
                ),
                "environment_manifest_digest": (
                    exact.environment_manifest.environment_manifest_digest
                ),
                "toolchain_manifest_digest": (
                    exact.environment_manifest.toolchain_manifest_digest
                ),
                "runtime_closure_digest": closure.runtime_closure_review_digest,
                "retained_external_evidence_digests": (
                    closure.external_closure_evidence_digests
                ),
                "native_runtime_closure_review": closure,
            }
        )
    else:
        if native_runtime_closure_review is not None:
            raise VerificationDeploymentReviewV2Error(
                "Mac deployment review cannot use a native closure review"
            )
        reviewed, root_plan, artifacts, image = _reviewed_mac_build_chain(
            mac_build_review_bundle  # type: ignore[arg-type]
        )
        build_evidence = tuple(mac_independent_build_replay_evidence_digests)
        boot_evidence = tuple(mac_independent_boot_replay_evidence_digests)
        host_closure_evidence = tuple(mac_host_runtime_closure_evidence_digests)
        runtime_closure = mac_vm_runtime_closure_digest_v2(
            candidate_digest=exact.candidate_digest,
            build_review_bundle_digest=reviewed.bundle_digest,
            image_manifest_digest=image.manifest_digest,
            final_recipe_digest=reviewed.final_recipe_digest,
            root_assembly_plan_digest=root_plan.plan_digest,
            final_root_tree_digest=root_plan.root_tree_digest,
            final_artifact_verification_digest=(
                artifacts.artifact_verification_digest
            ),
            final_kernel_image_digest=artifacts.kernel_image_digest,
            final_initial_ramdisk_digest=artifacts.initial_ramdisk_digest,
            final_root_filesystem_digest=artifacts.root_filesystem_digest,
            host_runtime_closure_basis_evidence=(
                mac_host_runtime_closure_basis_evidence
            ),
            host_runtime_closure_evidence_digests=host_closure_evidence,
            build_provenance_basis_evidence=(
                mac_build_provenance_basis_evidence
            ),
            independent_build_replay_evidence_digests=build_evidence,
            independent_boot_replay_evidence_digests=boot_evidence,
            reviewer_conclusion=reviewer_conclusion,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            reviewer_statement=reviewer_statement,
            host_attestation_digest=host_attestation_digest,
        )
        common.update(
            {
                "deployment_configuration_digest": exact.host_configuration_digest,
                "environment_manifest_digest": (
                    exact.image_manifest.environment_manifest_digest
                ),
                "toolchain_manifest_digest": (
                    exact.image_manifest.toolchain_manifest_digest
                ),
                "runtime_closure_digest": runtime_closure,
                "retained_external_evidence_digests": tuple(
                    sorted(
                        {
                            *host_closure_evidence,
                            *(
                                digest
                                for item in mac_build_provenance_basis_evidence
                                for digest in (
                                    item.provenance_manifest_digest,
                                    item.direct_binary_recipe_review_digest,
                                )
                            ),
                            *build_evidence,
                            *boot_evidence,
                        }
                    )
                ),
                "mac_build_review_bundle": reviewed,
                "mac_host_runtime_closure_basis_evidence": (
                    mac_host_runtime_closure_basis_evidence
                ),
                "mac_host_runtime_closure_evidence_digests": (
                    host_closure_evidence
                ),
                "mac_build_provenance_basis_evidence": (
                    mac_build_provenance_basis_evidence
                ),
                "mac_independent_build_replay_evidence_digests": build_evidence,
                "mac_independent_boot_replay_evidence_digests": boot_evidence,
                "mac_image_manifest_digest": image.manifest_digest,
                "mac_final_recipe_digest": reviewed.final_recipe_digest,
                "mac_root_assembly_plan_digest": root_plan.plan_digest,
                "mac_final_root_tree_digest": root_plan.root_tree_digest,
                "mac_final_artifact_verification_digest": (
                    artifacts.artifact_verification_digest
                ),
                "mac_final_kernel_image_digest": artifacts.kernel_image_digest,
                "mac_final_initial_ramdisk_digest": (
                    artifacts.initial_ramdisk_digest
                ),
                "mac_final_root_filesystem_digest": artifacts.root_filesystem_digest,
            }
        )
    try:
        review = ReviewedVerifierDeploymentV2(**common).with_digest()
        reparsed = ReviewedVerifierDeploymentV2.from_dict(review.to_dict())
    except Exception as exc:
        if isinstance(exc, VerificationDeploymentReviewV2Error):
            raise
        raise VerificationDeploymentReviewV2Error(
            "deployment review is incomplete, invalid, or misbound"
        ) from exc
    if reparsed != review:
        raise VerificationDeploymentReviewV2Error(
            "deployment review is not its canonical exact record"
        )
    return review


def _review_json_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate reviewed-deployment JSON key")
        result[key] = value
    return result


def _review_bounded_int(value: str) -> int:
    if len(value) > 32:
        raise ValueError("reviewed-deployment integer exceeds its boundary")
    return int(value)


def _review_reject_float(value: str) -> float:
    raise ValueError(f"reviewed-deployment JSON cannot contain float {value!r}")


def _review_reject_constant(value: str) -> None:
    raise ValueError(f"reviewed-deployment JSON constant is invalid: {value!r}")


def _require_raw_review_json_bounds(payload: bytes) -> None:
    depth = 0
    structural_tokens = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            structural_tokens += 1
            if depth > _MAX_REVIEW_JSON_DEPTH + 1:
                raise VerificationDeploymentReviewV2Error(
                    "reviewed-deployment JSON exceeds its depth boundary"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                return
        elif byte in (0x3A, 0x2C):
            structural_tokens += 1
        if structural_tokens > 2 * _MAX_REVIEW_JSON_ITEMS:
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment JSON exceeds its structural boundary"
            )


def _require_review_json_bounds(value: object) -> None:
    items = 0

    def visit(current: object, depth: int) -> None:
        nonlocal items
        if depth > _MAX_REVIEW_JSON_DEPTH:
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment JSON exceeds its depth boundary"
            )
        items += 1
        if items > _MAX_REVIEW_JSON_ITEMS:
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment JSON exceeds its item boundary"
            )
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str:
                    raise VerificationDeploymentReviewV2Error(
                        "reviewed-deployment JSON contains a non-string key"
                    )
                visit(item, depth + 1)
        elif type(current) is list:
            for item in current:
                visit(item, depth + 1)
        elif current is not None and type(current) not in (str, int, bool):
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment JSON contains an unsupported scalar"
            )

    visit(value, 0)


def reviewed_verifier_deployment_v2_bytes(
    review: ReviewedVerifierDeploymentV2,
) -> bytes:
    """Serialize one exact authority-inert review to bounded canonical JSON."""

    if type(review) is not ReviewedVerifierDeploymentV2:
        raise VerificationDeploymentReviewV2Error(
            "review serialization requires an exact reviewed deployment"
        )
    try:
        review.require_valid_digest()
        _exact_candidate(review.candidate)
        decoded = review.to_dict()
        _require_review_json_bounds(decoded)
        payload = canonical_json_bytes(decoded)
    except Exception as exc:
        if isinstance(exc, VerificationDeploymentReviewV2Error):
            raise
        raise VerificationDeploymentReviewV2Error(
            "reviewed deployment cannot be serialized safely"
        ) from exc
    if not payload or len(payload) > MAX_REVIEWED_VERIFIER_DEPLOYMENT_V2_BYTES:
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment serialization exceeds its byte boundary"
        )
    return payload


def parse_reviewed_verifier_deployment_v2(
    payload: bytes,
) -> ReviewedVerifierDeploymentV2:
    """Strictly parse one bounded canonical reviewed-deployment record."""

    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_REVIEWED_VERIFIER_DEPLOYMENT_V2_BYTES
    ):
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment payload is absent or excessive"
        )
    _require_raw_review_json_bounds(payload)
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_review_json_object,
            parse_int=_review_bounded_int,
            parse_float=_review_reject_float,
            parse_constant=_review_reject_constant,
        )
    except (
        UnicodeError,
        json.JSONDecodeError,
        MemoryError,
        OverflowError,
        RecursionError,
        TypeError,
        ValueError,
    ) as exc:
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment payload is not strict UTF-8 JSON"
        ) from exc
    _require_review_json_bounds(decoded)
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment payload is not one canonical JSON object"
        )
    try:
        review = ReviewedVerifierDeploymentV2.from_dict(decoded)
        _exact_candidate(review.candidate)
    except Exception as exc:
        if isinstance(exc, VerificationDeploymentReviewV2Error):
            raise
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment record is malformed or misbound"
        ) from exc
    return review


def _review_file_path(path: object) -> tuple[Path, str, int]:
    if type(path) is not type(Path()) or not path.is_absolute() or path.name in {
        "",
        ".",
        "..",
    }:
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment path must be one exact absolute pathlib.Path"
        )
    try:
        parent = path.parent.resolve(strict=True)
        metadata = parent.stat(follow_symlinks=False)
        if not stat.S_ISDIR(metadata.st_mode):
            raise OSError("parent is not a directory")
        descriptor = os.open(
            parent,
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
    except OSError as exc:
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment parent directory is unavailable"
        ) from exc
    return parent, path.name, descriptor


def _review_stat_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def write_reviewed_verifier_deployment_v2(
    path: Path, review: ReviewedVerifierDeploymentV2
) -> Path:
    """Exclusively persist one canonical mode-0400 reviewed deployment."""

    payload = reviewed_verifier_deployment_v2_bytes(review)
    parent, name, parent_fd = _review_file_path(path)
    descriptor: int | None = None
    created: tuple[int, int] | None = None
    completed = False
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(name, flags, 0o600, dir_fd=parent_fd)
        initial = os.fstat(descriptor)
        if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1:
            raise VerificationDeploymentReviewV2Error(
                "new reviewed-deployment target has an unsafe identity"
            )
        created = initial.st_dev, initial.st_ino
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("reviewed-deployment write made no progress")
            view = view[written:]
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o400)
        os.fsync(descriptor)
        written = os.fstat(descriptor)
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(written.st_mode)
            or written.st_nlink != 1
            or written.st_size != len(payload)
            or stat.S_IMODE(written.st_mode) != 0o400
            or _review_stat_identity(named) != _review_stat_identity(written)
        ):
            raise VerificationDeploymentReviewV2Error(
                "written reviewed-deployment target has an unsafe identity"
            )
        os.fsync(parent_fd)
        completed = True
    except FileExistsError as exc:
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment target already exists"
        ) from exc
    except VerificationDeploymentReviewV2Error:
        raise
    except OSError as exc:
        raise VerificationDeploymentReviewV2Error(
            "reviewed deployment could not be written durably"
        ) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if not completed and created is not None:
            try:
                observed = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                if (observed.st_dev, observed.st_ino) == created:
                    os.unlink(name, dir_fd=parent_fd)
                    os.fsync(parent_fd)
            except OSError:
                pass
        os.close(parent_fd)
    return parent / name


def read_reviewed_verifier_deployment_v2(path: Path) -> ReviewedVerifierDeploymentV2:
    """Boundedly read, stability-check, and parse one review file."""

    _parent, name, parent_fd = _review_file_path(path)
    descriptor: int | None = None
    try:
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(named.st_mode):
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment path is not a regular file"
            )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_fd)
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino)
            or not 0 < before.st_size <= MAX_REVIEWED_VERIFIER_DEPLOYMENT_V2_BYTES
        ):
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment file identity or size is unsafe"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _REVIEW_READ_CHUNK_BYTES))
            if not chunk:
                raise VerificationDeploymentReviewV2Error(
                    "reviewed-deployment file ended early"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment file grew while being read"
            )
        after = os.fstat(descriptor)
        if _review_stat_identity(before) != _review_stat_identity(after):
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment file changed while being read"
            )
        review = parse_reviewed_verifier_deployment_v2(b"".join(chunks))
        final_named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if _review_stat_identity(final_named) != _review_stat_identity(after):
            raise VerificationDeploymentReviewV2Error(
                "reviewed-deployment path changed while being parsed"
            )
        return review
    except VerificationDeploymentReviewV2Error:
        raise
    except OSError as exc:
        raise VerificationDeploymentReviewV2Error(
            "reviewed-deployment file cannot be read safely"
        ) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent_fd)


def qualify_reviewed_verifier_deployment_v2(
    review: ReviewedVerifierDeploymentV2,
    *,
    qualified_by: str,
    qualified_at: str,
) -> VerifierQualificationV2:
    """Issue a qualification that transitively binds one reviewed deployment.

    The result is still not active authority.  A distinct approval digest must
    be placed in an external trusted allowlist and an activation must be enabled
    before the resolver can issue an ``ActiveVerifierV2`` capability.
    """

    if type(review) is not ReviewedVerifierDeploymentV2:
        raise VerificationDeploymentReviewV2Error(
            "qualification requires an exact reviewed deployment"
        )
    try:
        review.require_valid_digest()
        reparsed = ReviewedVerifierDeploymentV2.from_dict(review.to_dict())
        if reparsed != review:
            raise VerificationDeploymentReviewV2Error(
                "reviewed deployment is not its canonical exact record"
            )
        return VerifierQualificationV2(
            profile_digest=review.profile_digest,
            assurance_tier=review.assurance_tier,
            operating_system=review.operating_system,
            architecture=review.architecture,
            isolation_backend=review.isolation_backend,
            deployment_review_digest=review.deployment_review_digest,
            candidate_digest=review.candidate_digest,
            deployment_configuration_digest=review.deployment_configuration_digest,
            environment_manifest_digest=review.environment_manifest_digest,
            qualification_archive_digest=review.qualification_archive_digest,
            qualification_archive_manifest_digest=(
                review.qualification_archive_manifest_digest
            ),
            qualification_report_digest=review.qualification_report_digest,
            operational_corpus_digest=review.operational_corpus_digest,
            operational_qualification_report_digest=(
                review.operational_qualification_report_digest
            ),
            operational_qualification_archive_digest=(
                review.operational_qualification_archive_digest
            ),
            operational_validator_checker_identity_digests=(
                review.operational_validator_checker_identity_digests
            ),
            reproduction_only_checker_identity_digests=(
                review.reproduction_only_checker_identity_digests
            ),
            runtime_closure_digest=review.runtime_closure_digest,
            capability_report_digest=review.capability_report_digest,
            qualification_suite_digest=review.qualification_suite_digest,
            evidence_digests=review.qualification_evidence_digests,
            verified_capabilities=review.verified_capabilities,
            qualified_by=qualified_by,
            qualified_at=qualified_at,
        ).with_digest()
    except Exception as exc:
        if isinstance(exc, VerificationDeploymentReviewV2Error):
            raise
        raise VerificationDeploymentReviewV2Error(
            "reviewed deployment could not issue a bound qualification"
        ) from exc


__all__ = [
    "DEPLOYMENT_REVIEW_V2_AUTHORITY_EFFECT",
    "DeploymentReviewConclusionV2",
    "MAC_VM_RUNTIME_CLOSURE_REVIEW_V2_PROFILE",
    "MAX_REVIEWED_VERIFIER_DEPLOYMENT_V2_BYTES",
    "MacBuildProvenanceBasisEvidenceV2",
    "MacBuildProvenanceBasisV2",
    "MacHostRuntimeClosureBasisEvidenceV2",
    "MacHostRuntimeClosureBasisV2",
    "NATIVE_LINUX_FIXED_LAUNCHER_ENVIRONMENT_V2",
    "NATIVE_LINUX_LAUNCH_CONTRACT_V2_PROFILE",
    "NATIVE_PRE_CONTROL_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE",
    "NativePreControlRuntimeClosureReviewV2",
    "NativeRuntimeClosureBasisEvidenceV2",
    "NativeRuntimeClosureBasisV2",
    "REVIEWED_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE",
    "ReviewedVerifierDeploymentV2",
    "VerificationDeploymentReviewV2Error",
    "VerifierCandidateKindV2",
    "mac_vm_runtime_closure_digest_v2",
    "parse_reviewed_verifier_deployment_v2",
    "qualify_reviewed_verifier_deployment_v2",
    "review_native_pre_control_runtime_closure_v2",
    "review_verifier_deployment_v2",
    "reviewed_verifier_deployment_v2_bytes",
    "read_reviewed_verifier_deployment_v2",
    "write_reviewed_verifier_deployment_v2",
]
