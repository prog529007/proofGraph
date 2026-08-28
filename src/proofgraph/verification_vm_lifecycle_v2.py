"""Tiered lifecycle evidence for the Mac-hosted Linux verifier VM.

Portable source/unit gates exercise deterministic runner and host-adapter logic
without booting a production image.  They must never be confused with live
qualification.  Baseline live evidence is limited to outcomes naturally
exercised by the exact production adapter and immutable image: a successful
request, a target wall timeout, and an ordinary verifier failure.  Each exact
host-adapter return also means the VM stop was confirmed and the runner process
group, scratch image, and private workspace were absent.

Injected start/connect/crash/corruption faults are useful runner regressions,
but an immutable healthy production image cannot honestly trigger all of them.
Those cases are explicitly portable (or optional live-fault) evidence.  Host
sleep/update/power-loss exercises remain optional high assurance.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar, Final, Mapping

from .canonical import SCHEMA_VERSION, SchemaValidationError, validate_digest
from .errors import IntegrityError
from .models import StrictModel
from .verification_qualification_v2 import QualificationEvidenceBlobV2
from .verifier_vm_runner import (
    MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS,
)


MAC_VM_LIFECYCLE_CASE_EVIDENCE_V2_RECORD_TYPE: Final = (
    "proofgraph.mac-linux-vm-lifecycle-case-evidence/2"
)
MAC_VM_LIFECYCLE_REPORT_V2_RECORD_TYPE: Final = (
    "proofgraph.mac-linux-vm-lifecycle-report/2"
)
MAC_VM_LIFECYCLE_BASELINE_SCOPE: Final = "natural-production-job-lifecycle"
MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS: Final = "exact-production-deployment"
MAC_VM_LIFECYCLE_SYNTHETIC_EXECUTION_CLASS: Final = "synthetic-portable-fixture"

# These are the only baseline cases naturally executable through an exact,
# healthy production deployment. Keep sorted: order is part of the record.
BASELINE_MAC_VM_LIFECYCLE_CASES: Final = (
    "success.confirmed-stop",
    "target.wall-timeout-cleanup",
    "verifier.process-failure-cleanup",
)

# These failure paths belong to the portable runner-regression tier. The host
# adapter's timeout/residual/error paths are executable with its fake runner;
# framework-only start/connect/late-close/crash behavior is strict-built and
# review-required until it is factored behind a safe test seam. Any of them may
# additionally use a dedicated reviewed fault image, but none is a healthy
# production-image baseline gate.
MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES: Final = (
    "connect.failure-cleanup",
    "connect.timeout-late-close-cleanup",
    "guest.crash-cleanup",
    "response.corruption-cleanup",
    "start.failure-cleanup",
    "start.timeout-cleanup",
)
MAC_VM_OPTIONAL_LIVE_FAULT_CASES: Final = MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES

MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES: Final = (
    "host.power-loss-recovery",
    "host.sleep-resume",
    "host.update-rollback",
)
# Compatibility spelling for callers that used this name before the live-fault
# and whole-host tiers were separated explicitly.
MAC_VM_HIGH_ASSURANCE_LIFECYCLE_CASES: Final = (
    MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES
)

_CASE_OUTCOMES: Final = {
    "success.confirmed-stop": ("success", True),
    "target.wall-timeout-cleanup": ("target-wall-timeout", True),
    "verifier.process-failure-cleanup": ("verifier-process-failed", True),
}

_MAX_LIFECYCLE_BLOBS = 256
_MAX_LIFECYCLE_BYTES = 256 * 1024 * 1024


class MacHostedLinuxVMLifecycleV2Error(IntegrityError):
    """Lifecycle evidence is incomplete, misbound, or overstated."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, field: str, *, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_sorted_digests(
    value: object,
    field: str,
    *,
    nonempty: bool = True,
) -> None:
    if type(value) is not tuple or (nonempty and not value):
        raise _schema_error(field, "must be an immutable digest tuple")
    if value != tuple(sorted(set(value))):
        raise _schema_error(field, "must be sorted and unique")
    for digest in value:
        _require_digest(digest, field)


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMLifecycleCaseEvidenceV2(StrictModel):
    """One exact live observation or one explicitly unobserved fixture case."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"
    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = MAC_VM_LIFECYCLE_CASE_EVIDENCE_V2_RECORD_TYPE
    case_id: str
    observed_outcome: str
    profile_digest: str
    deployment_configuration_digest: str
    image_manifest_digest: str
    bootstrap_digest: str
    host_adapter_implementation_digest: str
    vm_runner_implementation_digest: str
    vm_runner_executable_digest: str
    runner_startup_timeout_seconds: int
    runner_response_grace_seconds: int
    runner_cleanup_grace_seconds: int
    trigger_evidence_blob_digest: str
    observation_evidence_blob_digests: tuple[str, ...]
    retained_blob_digests: tuple[str, ...]
    execution_class: str
    response_published: bool | None = None
    termination_confirmed: bool | None = None
    runner_process_absent: bool | None = None
    scratch_absent: bool | None = None
    workspace_absent: bool | None = None
    residual_process_count: int | None = None
    residual_vm_count: int | None = None
    passed: bool = False
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MAC_VM_LIFECYCLE_CASE_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact record type")
        expected = _CASE_OUTCOMES.get(self.case_id)
        if expected is None:
            raise _schema_error(f"{name}.case_id", "is not a baseline lifecycle case")
        outcome, response_published = expected
        if self.observed_outcome != outcome:
            raise _schema_error(name, "does not describe the exact case outcome")
        for field in (
            "evidence_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "image_manifest_digest",
            "bootstrap_digest",
            "host_adapter_implementation_digest",
            "vm_runner_implementation_digest",
            "vm_runner_executable_digest",
            "trigger_evidence_blob_digest",
        ):
            _require_digest(
                getattr(self, field),
                f"{name}.{field}",
                draft=field == "evidence_digest",
            )
        _require_sorted_digests(
            self.observation_evidence_blob_digests,
            f"{name}.observation_evidence_blob_digests",
        )
        _require_sorted_digests(
            self.retained_blob_digests,
            f"{name}.retained_blob_digests",
        )
        required = {
            self.trigger_evidence_blob_digest,
            *self.observation_evidence_blob_digests,
        }
        if not required.issubset(self.retained_blob_digests):
            raise _schema_error(f"{name}.retained_blob_digests", "omits evidence")
        if self.trigger_evidence_blob_digest in self.observation_evidence_blob_digests:
            raise _schema_error(name, "must retain distinct trigger and observation bytes")
        if (
            self.runner_startup_timeout_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
            or self.runner_response_grace_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
            or
            self.runner_cleanup_grace_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
        ):
            raise _schema_error(name, "uses different fixed runner phase budgets")

        observations = (
            self.response_published,
            self.termination_confirmed,
            self.runner_process_absent,
            self.scratch_absent,
            self.workspace_absent,
            self.residual_process_count,
            self.residual_vm_count,
        )
        if self.execution_class == MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS:
            if (
                self.response_published is not response_published
                or self.termination_confirmed is not True
                or self.runner_process_absent is not True
                or self.scratch_absent is not True
                or self.workspace_absent is not True
                or self.residual_process_count != 0
                or self.residual_vm_count != 0
                or self.passed is not True
            ):
                raise _schema_error(name, "does not prove bounded live per-job cleanup")
        elif self.execution_class == MAC_VM_LIFECYCLE_SYNTHETIC_EXECUTION_CLASS:
            if any(item is not None for item in observations) or self.passed is not False:
                raise _schema_error(
                    name,
                    "synthetic fixtures cannot assert live lifecycle observations",
                )
        else:
            raise _schema_error(f"{name}.execution_class", "is unsupported")
        if (
            self.authority_effect != "none"
            or self.qualification_created
            or self.approval_created
            or self.activation_created
        ):
            raise _schema_error(name, "must remain authority-inert")


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMLifecycleReportV2(StrictModel):
    """Tiered baseline report with portable and high-assurance exclusions."""

    IDENTITY_FIELD: ClassVar[str] = "report_digest"
    schema_version: int = SCHEMA_VERSION
    report_digest: str = ""
    record_type: str = MAC_VM_LIFECYCLE_REPORT_V2_RECORD_TYPE
    profile_digest: str
    deployment_configuration_digest: str
    image_manifest_digest: str
    bootstrap_digest: str
    host_adapter_implementation_digest: str
    vm_runner_implementation_digest: str
    vm_runner_executable_digest: str
    runner_startup_timeout_seconds: int
    runner_response_grace_seconds: int
    runner_cleanup_grace_seconds: int
    case_ids: tuple[str, ...]
    case_evidence_digests: tuple[str, ...]
    portable_regression_evidence_digests: tuple[str, ...]
    retained_blob_digests: tuple[str, ...]
    evidence_class: str
    live_image_booted: bool
    baseline_scope: str = MAC_VM_LIFECYCLE_BASELINE_SCOPE
    portable_runner_regression_case_ids: tuple[str, ...] = (
        MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES
    )
    optional_live_fault_case_ids: tuple[str, ...] = MAC_VM_OPTIONAL_LIVE_FAULT_CASES
    excluded_high_assurance_host_cases: tuple[str, ...] = (
        MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES
    )
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MAC_VM_LIFECYCLE_REPORT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact record type")
        for field in (
            "report_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "image_manifest_digest",
            "bootstrap_digest",
            "host_adapter_implementation_digest",
            "vm_runner_implementation_digest",
            "vm_runner_executable_digest",
        ):
            _require_digest(
                getattr(self, field),
                f"{name}.{field}",
                draft=field == "report_digest",
            )
        if (
            self.runner_startup_timeout_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
            or self.runner_response_grace_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
            or
            self.runner_cleanup_grace_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
        ):
            raise _schema_error(name, "uses different fixed runner phase budgets")
        if self.case_ids != BASELINE_MAC_VM_LIFECYCLE_CASES:
            raise _schema_error(f"{name}.case_ids", "must exactly cover the live baseline")
        _require_sorted_digests(
            self.case_evidence_digests,
            f"{name}.case_evidence_digests",
        )
        if len(self.case_evidence_digests) != len(self.case_ids):
            raise _schema_error(name, "does not bind one record per lifecycle case")
        _require_sorted_digests(
            self.portable_regression_evidence_digests,
            f"{name}.portable_regression_evidence_digests",
            nonempty=False,
        )
        _require_sorted_digests(
            self.retained_blob_digests,
            f"{name}.retained_blob_digests",
        )
        if not set(self.portable_regression_evidence_digests).issubset(
            self.retained_blob_digests
        ):
            raise _schema_error(name, "omits portable regression evidence bytes")
        if (
            self.baseline_scope != MAC_VM_LIFECYCLE_BASELINE_SCOPE
            or self.portable_runner_regression_case_ids
            != MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES
            or self.optional_live_fault_case_ids != MAC_VM_OPTIONAL_LIVE_FAULT_CASES
            or self.excluded_high_assurance_host_cases
            != MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES
        ):
            raise _schema_error(name, "misstates lifecycle evidence tiers")
        if self.evidence_class == MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS:
            if self.live_image_booted is not True:
                raise _schema_error(name, "live evidence must bind an actual image boot")
        elif self.evidence_class == MAC_VM_LIFECYCLE_SYNTHETIC_EXECUTION_CLASS:
            if self.live_image_booted is not False:
                raise _schema_error(name, "synthetic evidence cannot claim an image boot")
        else:
            raise _schema_error(f"{name}.evidence_class", "is unsupported")
        if (
            self.authority_effect != "none"
            or self.qualification_created
            or self.approval_created
            or self.activation_created
        ):
            raise _schema_error(name, "must remain authority-inert")


@dataclass(frozen=True, slots=True)
class MacHostedLinuxVMLifecycleBundleV2:
    report: MacHostedLinuxVMLifecycleReportV2
    cases: tuple[MacHostedLinuxVMLifecycleCaseEvidenceV2, ...]
    blobs: tuple[QualificationEvidenceBlobV2, ...]


def _capture_blob(
    payload: bytes,
    blobs: dict[str, QualificationEvidenceBlobV2],
) -> str:
    if type(payload) is not bytes or not payload:
        raise MacHostedLinuxVMLifecycleV2Error(
            "lifecycle evidence payload must be nonempty exact bytes"
        )
    blob = QualificationEvidenceBlobV2.capture(payload)
    existing = blobs.get(blob.payload_digest)
    if existing is not None and existing.payload != payload:
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle evidence digest collision")
    blobs[blob.payload_digest] = blob
    if (
        len(blobs) > _MAX_LIFECYCLE_BLOBS
        or sum(item.size_bytes for item in blobs.values()) > _MAX_LIFECYCLE_BYTES
    ):
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle evidence exceeds its cap")
    return blob.payload_digest


def _assemble_lifecycle_evidence(
    *,
    profile_digest: str,
    deployment_configuration_digest: str,
    image_manifest_digest: str,
    bootstrap_digest: str,
    host_adapter_implementation_digest: str,
    vm_runner_implementation_digest: str,
    vm_runner_executable_digest: str,
    case_evidence_payloads: Mapping[str, tuple[bytes, ...]],
    portable_regression_evidence_payloads: tuple[bytes, ...],
    execution_class: str,
) -> MacHostedLinuxVMLifecycleBundleV2:
    if type(case_evidence_payloads) is not dict or tuple(
        sorted(case_evidence_payloads)
    ) != BASELINE_MAC_VM_LIFECYCLE_CASES:
        raise MacHostedLinuxVMLifecycleV2Error(
            "lifecycle payloads must exactly cover the natural live baseline"
        )
    if type(portable_regression_evidence_payloads) is not tuple:
        raise MacHostedLinuxVMLifecycleV2Error(
            "portable regression evidence payloads must be an exact tuple"
        )
    if execution_class not in {
        MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS,
        MAC_VM_LIFECYCLE_SYNTHETIC_EXECUTION_CLASS,
    }:
        raise MacHostedLinuxVMLifecycleV2Error("unsupported lifecycle execution class")
    live = execution_class == MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS
    common = {
        "profile_digest": profile_digest,
        "deployment_configuration_digest": deployment_configuration_digest,
        "image_manifest_digest": image_manifest_digest,
        "bootstrap_digest": bootstrap_digest,
        "host_adapter_implementation_digest": host_adapter_implementation_digest,
        "vm_runner_implementation_digest": vm_runner_implementation_digest,
        "vm_runner_executable_digest": vm_runner_executable_digest,
        "runner_startup_timeout_seconds": (
            MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
        ),
        "runner_response_grace_seconds": (
            MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
        ),
        "runner_cleanup_grace_seconds": (
            MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
        ),
    }
    blobs: dict[str, QualificationEvidenceBlobV2] = {}
    portable = tuple(
        sorted(
            _capture_blob(payload, blobs)
            for payload in portable_regression_evidence_payloads
        )
    )
    if len(portable) != len(set(portable)):
        raise MacHostedLinuxVMLifecycleV2Error(
            "portable regression evidence payloads must be distinct"
        )
    cases: list[MacHostedLinuxVMLifecycleCaseEvidenceV2] = []
    for case_id in BASELINE_MAC_VM_LIFECYCLE_CASES:
        payloads = case_evidence_payloads[case_id]
        if type(payloads) is not tuple or len(payloads) < 2:
            raise MacHostedLinuxVMLifecycleV2Error(
                f"lifecycle case {case_id} needs trigger and observation bytes"
            )
        trigger = _capture_blob(payloads[0], blobs)
        observations = tuple(
            sorted(_capture_blob(payload, blobs) for payload in payloads[1:])
        )
        retained = tuple(sorted({trigger, *observations}))
        if len(retained) != len(payloads):
            raise MacHostedLinuxVMLifecycleV2Error(
                f"lifecycle case {case_id} evidence payloads must be distinct"
            )
        outcome, response_published = _CASE_OUTCOMES[case_id]
        observed_fields: dict[str, object]
        if live:
            observed_fields = {
                "response_published": response_published,
                "termination_confirmed": True,
                "runner_process_absent": True,
                "scratch_absent": True,
                "workspace_absent": True,
                "residual_process_count": 0,
                "residual_vm_count": 0,
                "passed": True,
            }
        else:
            # Deliberately omit every observed field. Synthetic payloads can
            # validate schema/digest binding, never a live outcome.
            observed_fields = {}
        cases.append(
            MacHostedLinuxVMLifecycleCaseEvidenceV2(
                case_id=case_id,
                observed_outcome=outcome,
                trigger_evidence_blob_digest=trigger,
                observation_evidence_blob_digests=observations,
                retained_blob_digests=retained,
                execution_class=execution_class,
                **observed_fields,  # type: ignore[arg-type]
                **common,  # type: ignore[arg-type]
            ).with_digest()
        )
    cases_tuple = tuple(cases)
    report = MacHostedLinuxVMLifecycleReportV2(
        case_ids=BASELINE_MAC_VM_LIFECYCLE_CASES,
        case_evidence_digests=tuple(
            sorted(item.evidence_digest for item in cases_tuple)
        ),
        portable_regression_evidence_digests=portable,
        retained_blob_digests=tuple(sorted(blobs)),
        evidence_class=execution_class,
        live_image_booted=live,
        **common,  # type: ignore[arg-type]
    ).with_digest()
    bundle = MacHostedLinuxVMLifecycleBundleV2(
        report=report,
        cases=cases_tuple,
        blobs=tuple(blobs[digest] for digest in sorted(blobs)),
    )
    review_mac_hosted_linux_vm_lifecycle_evidence_v2(bundle)
    return bundle


def assemble_retained_mac_hosted_linux_vm_lifecycle_evidence_v2(
    *,
    profile_digest: str,
    deployment_configuration_digest: str,
    image_manifest_digest: str,
    bootstrap_digest: str,
    host_adapter_implementation_digest: str,
    vm_runner_implementation_digest: str,
    vm_runner_executable_digest: str,
    case_evidence_payloads: Mapping[str, tuple[bytes, ...]],
    portable_regression_evidence_payloads: tuple[bytes, ...] = (),
) -> MacHostedLinuxVMLifecycleBundleV2:
    """Assemble an explicitly synthetic, authority-inert schema fixture.

    This public helper cannot set live-image or cleanup-observation fields.
    Live evidence is assembled only inside exact qualification execution from
    transcripts returned by the production adapter.
    """

    return _assemble_lifecycle_evidence(
        profile_digest=profile_digest,
        deployment_configuration_digest=deployment_configuration_digest,
        image_manifest_digest=image_manifest_digest,
        bootstrap_digest=bootstrap_digest,
        host_adapter_implementation_digest=host_adapter_implementation_digest,
        vm_runner_implementation_digest=vm_runner_implementation_digest,
        vm_runner_executable_digest=vm_runner_executable_digest,
        case_evidence_payloads=case_evidence_payloads,
        portable_regression_evidence_payloads=portable_regression_evidence_payloads,
        execution_class=MAC_VM_LIFECYCLE_SYNTHETIC_EXECUTION_CLASS,
    )


def _assemble_observed_mac_hosted_linux_vm_lifecycle_evidence_v2(
    *,
    profile_digest: str,
    deployment_configuration_digest: str,
    image_manifest_digest: str,
    bootstrap_digest: str,
    host_adapter_implementation_digest: str,
    vm_runner_implementation_digest: str,
    vm_runner_executable_digest: str,
    case_evidence_payloads: Mapping[str, tuple[bytes, ...]],
    portable_regression_evidence_payloads: tuple[bytes, ...] = (),
) -> MacHostedLinuxVMLifecycleBundleV2:
    """Internal constructor used only after exact production-adapter returns."""

    return _assemble_lifecycle_evidence(
        profile_digest=profile_digest,
        deployment_configuration_digest=deployment_configuration_digest,
        image_manifest_digest=image_manifest_digest,
        bootstrap_digest=bootstrap_digest,
        host_adapter_implementation_digest=host_adapter_implementation_digest,
        vm_runner_implementation_digest=vm_runner_implementation_digest,
        vm_runner_executable_digest=vm_runner_executable_digest,
        case_evidence_payloads=case_evidence_payloads,
        portable_regression_evidence_payloads=portable_regression_evidence_payloads,
        execution_class=MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS,
    )


def review_mac_hosted_linux_vm_lifecycle_evidence_v2(
    bundle: object,
) -> MacHostedLinuxVMLifecycleReportV2:
    """Validate exact retained content without upgrading its evidence class."""

    if type(bundle) is not MacHostedLinuxVMLifecycleBundleV2:
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle bundle has an inexact type")
    report = bundle.report
    if type(report) is not MacHostedLinuxVMLifecycleReportV2:
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle report has an inexact type")
    try:
        report.require_valid_digest()
    except Exception as exc:
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle report identity is invalid") from exc
    if (
        type(bundle.cases) is not tuple
        or tuple(item.case_id for item in bundle.cases)
        != BASELINE_MAC_VM_LIFECYCLE_CASES
        or any(
            type(item) is not MacHostedLinuxVMLifecycleCaseEvidenceV2
            for item in bundle.cases
        )
    ):
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle case set is incomplete")
    common = (
        report.profile_digest,
        report.deployment_configuration_digest,
        report.image_manifest_digest,
        report.bootstrap_digest,
        report.host_adapter_implementation_digest,
        report.vm_runner_implementation_digest,
        report.vm_runner_executable_digest,
        report.runner_startup_timeout_seconds,
        report.runner_response_grace_seconds,
        report.runner_cleanup_grace_seconds,
    )
    for item in bundle.cases:
        try:
            item.require_valid_digest()
        except Exception as exc:
            raise MacHostedLinuxVMLifecycleV2Error(
                "lifecycle case identity is invalid"
            ) from exc
        if (
            item.profile_digest,
            item.deployment_configuration_digest,
            item.image_manifest_digest,
            item.bootstrap_digest,
            item.host_adapter_implementation_digest,
            item.vm_runner_implementation_digest,
            item.vm_runner_executable_digest,
            item.runner_startup_timeout_seconds,
            item.runner_response_grace_seconds,
            item.runner_cleanup_grace_seconds,
        ) != common:
            raise MacHostedLinuxVMLifecycleV2Error(
                "lifecycle case differs from the report deployment"
            )
        if item.execution_class != report.evidence_class:
            raise MacHostedLinuxVMLifecycleV2Error(
                "lifecycle case evidence class differs from its report"
            )
    if tuple(sorted(item.evidence_digest for item in bundle.cases)) != (
        report.case_evidence_digests
    ):
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle report case index differs")
    if type(bundle.blobs) is not tuple or any(
        type(item) is not QualificationEvidenceBlobV2 for item in bundle.blobs
    ):
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle blobs have inexact types")
    blob_digests = tuple(item.payload_digest for item in bundle.blobs)
    if (
        blob_digests != tuple(sorted(set(blob_digests)))
        or blob_digests != report.retained_blob_digests
    ):
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle retained blob set differs")
    required = set(report.portable_regression_evidence_digests)
    case_required: set[str] = set()
    for item in bundle.cases:
        if case_required.intersection(item.retained_blob_digests):
            raise MacHostedLinuxVMLifecycleV2Error(
                "one lifecycle payload cannot satisfy multiple baseline cases"
            )
        case_required.update(item.retained_blob_digests)
    if set(report.portable_regression_evidence_digests) & case_required:
        raise MacHostedLinuxVMLifecycleV2Error(
            "portable regression bytes cannot satisfy a lifecycle case"
        )
    required.update(case_required)
    if required != set(blob_digests):
        raise MacHostedLinuxVMLifecycleV2Error(
            "lifecycle records do not reference the exact retained blob set"
        )
    if (
        len(bundle.blobs) > _MAX_LIFECYCLE_BLOBS
        or sum(item.size_bytes for item in bundle.blobs) > _MAX_LIFECYCLE_BYTES
    ):
        raise MacHostedLinuxVMLifecycleV2Error("lifecycle evidence exceeds its cap")
    return report


def require_mac_hosted_linux_vm_lifecycle_evidence_for_deployment_v2(
    bundle: object,
    *,
    profile_digest: str,
    deployment_configuration_digest: str,
    image_manifest_digest: str,
    bootstrap_digest: str,
    host_adapter_implementation_digest: str,
    vm_runner_implementation_digest: str,
    vm_runner_executable_digest: str,
) -> MacHostedLinuxVMLifecycleReportV2:
    """Require live baseline evidence bound to one exact candidate deployment."""

    report = review_mac_hosted_linux_vm_lifecycle_evidence_v2(bundle)
    if (
        report.evidence_class != MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS
        or report.live_image_booted is not True
        or any(
            item.execution_class != MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS
            or item.passed is not True
            for item in bundle.cases
        )
    ):
        raise MacHostedLinuxVMLifecycleV2Error(
            "deployment lifecycle evidence was not observed through a live image"
        )
    expected = (
        profile_digest,
        deployment_configuration_digest,
        image_manifest_digest,
        bootstrap_digest,
        host_adapter_implementation_digest,
        vm_runner_implementation_digest,
        vm_runner_executable_digest,
    )
    observed = (
        report.profile_digest,
        report.deployment_configuration_digest,
        report.image_manifest_digest,
        report.bootstrap_digest,
        report.host_adapter_implementation_digest,
        report.vm_runner_implementation_digest,
        report.vm_runner_executable_digest,
    )
    if observed != expected:
        raise MacHostedLinuxVMLifecycleV2Error(
            "lifecycle report differs from the exact candidate deployment"
        )
    return report


__all__ = [
    "BASELINE_MAC_VM_LIFECYCLE_CASES",
    "MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES",
    "MAC_VM_HIGH_ASSURANCE_LIFECYCLE_CASES",
    "MAC_VM_LIFECYCLE_BASELINE_SCOPE",
    "MAC_VM_LIFECYCLE_CASE_EVIDENCE_V2_RECORD_TYPE",
    "MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS",
    "MAC_VM_LIFECYCLE_REPORT_V2_RECORD_TYPE",
    "MAC_VM_LIFECYCLE_SYNTHETIC_EXECUTION_CLASS",
    "MAC_VM_OPTIONAL_LIVE_FAULT_CASES",
    "MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES",
    "MacHostedLinuxVMLifecycleBundleV2",
    "MacHostedLinuxVMLifecycleCaseEvidenceV2",
    "MacHostedLinuxVMLifecycleReportV2",
    "MacHostedLinuxVMLifecycleV2Error",
    "assemble_retained_mac_hosted_linux_vm_lifecycle_evidence_v2",
    "require_mac_hosted_linux_vm_lifecycle_evidence_for_deployment_v2",
    "review_mac_hosted_linux_vm_lifecycle_evidence_v2",
]
