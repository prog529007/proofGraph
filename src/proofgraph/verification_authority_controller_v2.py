"""Offline, non-installing authoring for V2 verifier authority records.

The functions in this module turn explicit human/controller decisions into
canonical records while deriving every transitive platform and deployment
field from exact dependencies.  They do not trust an approval, enable an
activation, construct a resolver, install authority state, execute a verifier,
or modify any external allowlist.

Authority-state authoring is similarly separate from authority-state use.  It
returns inert snapshot bytes plus a detached authenticated checkpoint.  The
caller must retain the checkpoint in an independent rollback domain and a
verifier must later acquire and verify both byte strings through its trusted
bootstrap before any authority capability can exist.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TypeVar

from .errors import IntegrityError
from .models import StrictModel
from .verification_authority import (
    VerifierActivationV2,
    VerifierApprovalV2,
    VerifierQualificationV2,
    VerifierRevocationV2,
)
from .verification_authority_state_v2 import author_verifier_authority_state_v2
from .verification_deployment_review_v2 import (
    ReviewedVerifierDeploymentV4,
    qualify_reviewed_verifier_deployment_v4,
)
from .verification_runtime_v2 import VerifierRunConfigurationV2


class VerificationAuthorityControllerV2Error(IntegrityError):
    """An offline authority decision is malformed, misbound, or self-issued."""


_RecordT = TypeVar("_RecordT", bound=StrictModel)


def _exact_record(
    value: object,
    expected_type: type[_RecordT],
    *,
    label: str,
) -> _RecordT:
    if type(value) is not expected_type:
        raise VerificationAuthorityControllerV2Error(
            f"{label} must have exact type {expected_type.__name__}"
        )
    try:
        value.require_valid_digest()  # type: ignore[union-attr]
        rebuilt = expected_type.from_dict(value.to_dict())  # type: ignore[union-attr]
    except Exception as exc:
        raise VerificationAuthorityControllerV2Error(
            f"{label} is malformed, mutated, or has an invalid digest"
        ) from exc
    if type(rebuilt) is not expected_type or rebuilt != value:
        raise VerificationAuthorityControllerV2Error(
            f"{label} is not its exact canonical record"
        )
    return value


def _timestamp(value: str, *, label: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except (AttributeError, ValueError) as exc:
        raise VerificationAuthorityControllerV2Error(
            f"{label} is not a valid canonical UTC timestamp"
        ) from exc
    if (
        type(value) is not str
        or not value.endswith("Z")
        or parsed.tzinfo != timezone.utc
    ):
        raise VerificationAuthorityControllerV2Error(
            f"{label} is not a valid canonical UTC timestamp"
        )
    return parsed


def _require_pairwise_roles(**roles: str) -> None:
    values = tuple(roles.values())
    if len(set(values)) != len(values):
        duplicates = sorted(
            name
            for name, value in roles.items()
            if values.count(value) > 1
        )
        raise VerificationAuthorityControllerV2Error(
            "authority roles must be pairwise distinct: " + ", ".join(duplicates)
        )


def issue_verifier_qualification_v2(
    review: ReviewedVerifierDeploymentV4,
    *,
    qualified_by: str,
    qualified_at: str,
) -> VerifierQualificationV2:
    """Derive a qualification from one exact V4 deployment review."""

    exact_review = _exact_record(
        review,
        ReviewedVerifierDeploymentV4,
        label="reviewed deployment",
    )
    try:
        qualification = qualify_reviewed_verifier_deployment_v4(
            exact_review,
            qualified_by=qualified_by,
            qualified_at=qualified_at,
        )
    except Exception as exc:
        raise VerificationAuthorityControllerV2Error(
            "reviewed deployment could not issue an exact qualification"
        ) from exc
    _require_pairwise_roles(
        reviewer=exact_review.reviewed_by,
        qualifier=qualification.qualified_by,
    )
    if _timestamp(
        qualification.qualified_at,
        label="qualification.qualified_at",
    ) < _timestamp(exact_review.reviewed_at, label="review.reviewed_at"):
        raise VerificationAuthorityControllerV2Error(
            "qualification cannot predate its deployment review"
        )
    return qualification


def _require_bound_qualification(
    review: ReviewedVerifierDeploymentV4,
    qualification: VerifierQualificationV2,
) -> VerifierQualificationV2:
    exact = _exact_record(
        qualification,
        VerifierQualificationV2,
        label="verifier qualification",
    )
    expected = issue_verifier_qualification_v2(
        review,
        qualified_by=exact.qualified_by,
        qualified_at=exact.qualified_at,
    )
    if exact != expected:
        raise VerificationAuthorityControllerV2Error(
            "verifier qualification differs from the exact reviewed deployment"
        )
    return exact


def issue_verifier_approval_v2(
    review: ReviewedVerifierDeploymentV4,
    qualification: VerifierQualificationV2,
    *,
    certification_scope_digest: str,
    approved_by: str,
    approved_at: str,
    valid_from: str,
    valid_until: str,
) -> VerifierApprovalV2:
    """Derive a scoped approval from one exact review and qualification."""

    exact_review = _exact_record(
        review,
        ReviewedVerifierDeploymentV4,
        label="reviewed deployment",
    )
    exact_qualification = _require_bound_qualification(
        exact_review,
        qualification,
    )
    try:
        approval = VerifierApprovalV2(
            profile_digest=exact_qualification.profile_digest,
            qualification_digest=exact_qualification.qualification_digest,
            assurance_tier=exact_qualification.assurance_tier,
            operating_system=exact_qualification.operating_system,
            architecture=exact_qualification.architecture,
            isolation_backend=exact_qualification.isolation_backend,
            certification_scope_digest=certification_scope_digest,
            approved_by=approved_by,
            approved_at=approved_at,
            valid_from=valid_from,
            valid_until=valid_until,
        ).with_digest()
    except Exception as exc:
        raise VerificationAuthorityControllerV2Error(
            "approval decision is malformed"
        ) from exc
    _require_pairwise_roles(
        reviewer=exact_review.reviewed_by,
        qualifier=exact_qualification.qualified_by,
        approver=approval.approved_by,
    )
    if _timestamp(approval.approved_at, label="approval.approved_at") < _timestamp(
        exact_qualification.qualified_at,
        label="qualification.qualified_at",
    ):
        raise VerificationAuthorityControllerV2Error(
            "approval cannot predate its qualification"
        )
    return approval


def _require_bound_approval(
    review: ReviewedVerifierDeploymentV4,
    qualification: VerifierQualificationV2,
    approval: VerifierApprovalV2,
) -> VerifierApprovalV2:
    exact = _exact_record(
        approval,
        VerifierApprovalV2,
        label="verifier approval",
    )
    expected = issue_verifier_approval_v2(
        review,
        qualification,
        certification_scope_digest=exact.certification_scope_digest,
        approved_by=exact.approved_by,
        approved_at=exact.approved_at,
        valid_from=exact.valid_from,
        valid_until=exact.valid_until,
    )
    if exact != expected:
        raise VerificationAuthorityControllerV2Error(
            "verifier approval differs from the exact review and qualification"
        )
    return exact


def _exact_run_configuration(
    value: object,
) -> VerifierRunConfigurationV2:
    if type(value) is not VerifierRunConfigurationV2:
        raise VerificationAuthorityControllerV2Error(
            "run configuration must have exact type VerifierRunConfigurationV2"
        )
    try:
        rebuilt = VerifierRunConfigurationV2(
            command=value.command,
            timeout_seconds=value.timeout_seconds,
            memory_bytes=value.memory_bytes,
            process_limit=value.process_limit,
            network_policy=value.network_policy,
            max_stdout_bytes=value.max_stdout_bytes,
            max_stderr_bytes=value.max_stderr_bytes,
            max_output_file_bytes=value.max_output_file_bytes,
            max_aggregate_output_bytes=value.max_aggregate_output_bytes,
            max_output_entries=value.max_output_entries,
            request_environment=value.request_environment,
            cache_policy=value.cache_policy,
            fresh_nonce_required=value.fresh_nonce_required,
        )
    except Exception as exc:
        raise VerificationAuthorityControllerV2Error(
            "run configuration is malformed or mutated"
        ) from exc
    if rebuilt != value or rebuilt.digest != value.digest:
        raise VerificationAuthorityControllerV2Error(
            "run configuration is not its exact canonical value"
        )
    return value


def issue_verifier_activation_v2(
    review: ReviewedVerifierDeploymentV4,
    qualification: VerifierQualificationV2,
    approval: VerifierApprovalV2,
    run_configuration: VerifierRunConfigurationV2,
    *,
    activated_by: str,
    activated_at: str,
) -> VerifierActivationV2:
    """Derive one exact deployment/run activation without enabling it."""

    exact_review = _exact_record(
        review,
        ReviewedVerifierDeploymentV4,
        label="reviewed deployment",
    )
    exact_qualification = _require_bound_qualification(
        exact_review,
        qualification,
    )
    exact_approval = _require_bound_approval(
        exact_review,
        exact_qualification,
        approval,
    )
    exact_run = _exact_run_configuration(run_configuration)
    try:
        activation = VerifierActivationV2(
            profile_digest=exact_qualification.profile_digest,
            qualification_digest=exact_qualification.qualification_digest,
            approval_digest=exact_approval.approval_digest,
            assurance_tier=exact_qualification.assurance_tier,
            operating_system=exact_qualification.operating_system,
            architecture=exact_qualification.architecture,
            isolation_backend=exact_qualification.isolation_backend,
            certification_scope_digest=(
                exact_approval.certification_scope_digest
            ),
            deployment_configuration_digest=(
                exact_qualification.deployment_configuration_digest
            ),
            environment_manifest_digest=(
                exact_qualification.environment_manifest_digest
            ),
            run_configuration_digest=exact_run.digest,
            activated_by=activated_by,
            activated_at=activated_at,
        ).with_digest()
    except Exception as exc:
        raise VerificationAuthorityControllerV2Error(
            "activation decision is malformed"
        ) from exc
    _require_pairwise_roles(
        reviewer=exact_review.reviewed_by,
        qualifier=exact_qualification.qualified_by,
        approver=exact_approval.approved_by,
        activator=activation.activated_by,
    )
    activation_time = _timestamp(
        activation.activated_at,
        label="activation.activated_at",
    )
    if not (
        _timestamp(exact_approval.valid_from, label="approval.valid_from")
        <= activation_time
        < _timestamp(exact_approval.valid_until, label="approval.valid_until")
    ):
        raise VerificationAuthorityControllerV2Error(
            "activation is outside the approval validity interval"
        )
    return activation


def _require_bound_activation(
    review: ReviewedVerifierDeploymentV4,
    qualification: VerifierQualificationV2,
    approval: VerifierApprovalV2,
    activation: VerifierActivationV2,
) -> VerifierActivationV2:
    exact = _exact_record(
        activation,
        VerifierActivationV2,
        label="verifier activation",
    )
    expected = {
        "profile_digest": qualification.profile_digest,
        "qualification_digest": qualification.qualification_digest,
        "approval_digest": approval.approval_digest,
        "assurance_tier": qualification.assurance_tier,
        "operating_system": qualification.operating_system,
        "architecture": qualification.architecture,
        "isolation_backend": qualification.isolation_backend,
        "certification_scope_digest": approval.certification_scope_digest,
        "deployment_configuration_digest": (
            qualification.deployment_configuration_digest
        ),
        "environment_manifest_digest": qualification.environment_manifest_digest,
    }
    for field, wanted in expected.items():
        if getattr(exact, field) != wanted:
            raise VerificationAuthorityControllerV2Error(
                f"verifier activation {field} differs from its exact authority chain"
            )
    _require_pairwise_roles(
        reviewer=review.reviewed_by,
        qualifier=qualification.qualified_by,
        approver=approval.approved_by,
        activator=exact.activated_by,
    )
    activation_time = _timestamp(exact.activated_at, label="activation.activated_at")
    if not (
        _timestamp(approval.valid_from, label="approval.valid_from")
        <= activation_time
        < _timestamp(approval.valid_until, label="approval.valid_until")
    ):
        raise VerificationAuthorityControllerV2Error(
            "activation is outside the approval validity interval"
        )
    return exact


def issue_verifier_revocation_v2(
    review: ReviewedVerifierDeploymentV4,
    qualification: VerifierQualificationV2,
    approval: VerifierApprovalV2,
    *,
    activation: VerifierActivationV2 | None,
    reason: str,
    revoked_by: str,
    revoked_at: str,
    effective_at: str,
    retroactive: bool = False,
) -> VerifierRevocationV2:
    """Derive an approval-wide or activation-specific inert revocation."""

    exact_review = _exact_record(
        review,
        ReviewedVerifierDeploymentV4,
        label="reviewed deployment",
    )
    exact_qualification = _require_bound_qualification(
        exact_review,
        qualification,
    )
    exact_approval = _require_bound_approval(
        exact_review,
        exact_qualification,
        approval,
    )
    exact_activation = (
        None
        if activation is None
        else _require_bound_activation(
            exact_review,
            exact_qualification,
            exact_approval,
            activation,
        )
    )
    try:
        revocation = VerifierRevocationV2(
            approval_digest=exact_approval.approval_digest,
            activation_digest=(
                None
                if exact_activation is None
                else exact_activation.activation_digest
            ),
            reason=reason,
            revoked_by=revoked_by,
            revoked_at=revoked_at,
            effective_at=effective_at,
            retroactive=retroactive,
        ).with_digest()
    except Exception as exc:
        raise VerificationAuthorityControllerV2Error(
            "revocation decision is malformed"
        ) from exc
    revocation_time = _timestamp(
        revocation.revoked_at,
        label="revocation.revoked_at",
    )
    minimum_time = _timestamp(
        exact_approval.approved_at,
        label="approval.approved_at",
    )
    if exact_activation is not None:
        minimum_time = max(
            minimum_time,
            _timestamp(
                exact_activation.activated_at,
                label="activation.activated_at",
            ),
        )
    if revocation_time < minimum_time:
        raise VerificationAuthorityControllerV2Error(
            "revocation predates the authority decision it revokes"
        )
    return revocation


def author_verifier_authority_state_genesis_v2(
    *,
    authentication_key: bytes,
    authority_id: str,
    issued_at: str,
    valid_from: str,
    valid_until: str,
    trusted_approval_digests: tuple[str, ...],
    enabled_activation_digests: tuple[str, ...],
    ever_enabled_activation_digests: tuple[str, ...],
    trusted_revocation_digests: tuple[str, ...],
) -> tuple[bytes, bytes]:
    """Author inert genesis bytes from one explicit complete selection."""

    return author_verifier_authority_state_v2(
        authentication_key=authentication_key,
        authority_id=authority_id,
        issued_at=issued_at,
        valid_from=valid_from,
        valid_until=valid_until,
        trusted_approval_digests=trusted_approval_digests,
        enabled_activation_digests=enabled_activation_digests,
        ever_enabled_activation_digests=ever_enabled_activation_digests,
        trusted_revocation_digests=trusted_revocation_digests,
    )


def author_verifier_authority_state_successor_v2(
    *,
    authentication_key: bytes,
    previous_snapshot_bytes: bytes,
    previous_checkpoint_bytes: bytes,
    issued_at: str,
    valid_from: str,
    valid_until: str,
    trusted_approval_digests: tuple[str, ...],
    enabled_activation_digests: tuple[str, ...],
    ever_enabled_activation_digests: tuple[str, ...],
    trusted_revocation_digests: tuple[str, ...],
) -> tuple[bytes, bytes]:
    """Author one exact linked successor without trusting or installing it."""

    return author_verifier_authority_state_v2(
        authentication_key=authentication_key,
        previous_snapshot_bytes=previous_snapshot_bytes,
        previous_checkpoint_bytes=previous_checkpoint_bytes,
        issued_at=issued_at,
        valid_from=valid_from,
        valid_until=valid_until,
        trusted_approval_digests=trusted_approval_digests,
        enabled_activation_digests=enabled_activation_digests,
        ever_enabled_activation_digests=ever_enabled_activation_digests,
        trusted_revocation_digests=trusted_revocation_digests,
    )


__all__ = [
    "VerificationAuthorityControllerV2Error",
    "author_verifier_authority_state_genesis_v2",
    "author_verifier_authority_state_successor_v2",
    "issue_verifier_activation_v2",
    "issue_verifier_approval_v2",
    "issue_verifier_qualification_v2",
    "issue_verifier_revocation_v2",
]
