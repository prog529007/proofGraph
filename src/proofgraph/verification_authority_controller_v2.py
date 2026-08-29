"""Offline authoring for the simplified verifier authority chain.

One exact, generation-separated reviewed deployment is the complete,
authority-inert deployment record.  This module can bind that record and one
exact run configuration into an owner-issued approval, or revoke that approval.
It does not create a second qualification decision or activation record, trust
or enable an approval, construct a resolver, execute a verifier, or install
authority state.

Authority-state authoring is similarly authority-inert.  It returns canonical
snapshot bytes plus a detached authenticated checkpoint.  Enabling, disabling,
and revoking approvals are direct state transitions, not separate authority
record stages or principals.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TypeAlias, TypeVar

from .errors import IntegrityError
from .models import StrictModel
from .verification_authority import VerifierApprovalV3, VerifierRevocationV3
from .verification_authority_state_v2 import author_verifier_authority_state_v3
from .verification_deployment_review_v2 import ReviewedVerifierDeploymentV4
from .verification_native_darwin_deployment_v2 import (
    ReviewedNativeDarwinVerifierDeploymentV1,
)
from .verification_runtime_v2 import VerifierRunConfigurationV2


class VerificationAuthorityControllerV2Error(IntegrityError):
    """An offline authority decision is malformed or misbound."""


_RecordT = TypeVar("_RecordT", bound=StrictModel)
ReviewedVerifierDeploymentV2: TypeAlias = (
    ReviewedVerifierDeploymentV4 | ReviewedNativeDarwinVerifierDeploymentV1
)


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


def _exact_review(value: object) -> ReviewedVerifierDeploymentV2:
    expected = type(value)
    if expected not in (
        ReviewedVerifierDeploymentV4,
        ReviewedNativeDarwinVerifierDeploymentV1,
    ):
        raise VerificationAuthorityControllerV2Error(
            "reviewed deployment has an unsupported exact generation"
        )
    return _exact_record(value, expected, label="reviewed deployment")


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


def _exact_run_configuration(value: object) -> VerifierRunConfigurationV2:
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


def issue_verifier_approval_v3(
    review: ReviewedVerifierDeploymentV2,
    run_configuration: VerifierRunConfigurationV2,
    *,
    certification_scope_digest: str,
    approved_by: str,
    approved_at: str,
    valid_from: str,
    valid_until: str,
) -> VerifierApprovalV3:
    """Bind one exact reviewed deployment and run configuration for approval."""

    exact_review = _exact_review(review)
    exact_run = _exact_run_configuration(run_configuration)
    try:
        approval = VerifierApprovalV3(
            profile_digest=exact_review.profile_digest,
            deployment_review_digest=exact_review.deployment_review_digest,
            certification_scope_digest=certification_scope_digest,
            run_configuration_digest=exact_run.digest,
            approved_by=approved_by,
            approved_at=approved_at,
            valid_from=valid_from,
            valid_until=valid_until,
        ).with_digest()
    except Exception as exc:
        raise VerificationAuthorityControllerV2Error(
            "approval decision is malformed"
        ) from exc
    if _timestamp(approval.approved_at, label="approval.approved_at") < _timestamp(
        exact_review.reviewed_at,
        label="review.reviewed_at",
    ):
        raise VerificationAuthorityControllerV2Error(
            "approval cannot predate its deployment review"
        )
    return approval


def _require_bound_approval(
    review: ReviewedVerifierDeploymentV2,
    approval: VerifierApprovalV3,
) -> VerifierApprovalV3:
    exact = _exact_record(
        approval,
        VerifierApprovalV3,
        label="verifier approval",
    )
    expected = {
        "profile_digest": review.profile_digest,
        "deployment_review_digest": review.deployment_review_digest,
    }
    for field, wanted in expected.items():
        if getattr(exact, field) != wanted:
            raise VerificationAuthorityControllerV2Error(
                f"verifier approval {field} differs from its reviewed deployment"
            )
    if _timestamp(exact.approved_at, label="approval.approved_at") < _timestamp(
        review.reviewed_at,
        label="review.reviewed_at",
    ):
        raise VerificationAuthorityControllerV2Error(
            "approval predates its deployment review"
        )
    return exact


def issue_verifier_revocation_v3(
    review: ReviewedVerifierDeploymentV2,
    approval: VerifierApprovalV3,
    *,
    reason: str,
    revoked_by: str,
    revoked_at: str,
    effective_at: str,
    retroactive: bool = False,
) -> VerifierRevocationV3:
    """Derive one approval-wide revocation from the exact deployment chain."""

    exact_review = _exact_review(review)
    exact_approval = _require_bound_approval(exact_review, approval)
    try:
        revocation = VerifierRevocationV3(
            approval_digest=exact_approval.approval_digest,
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
    if _timestamp(revocation.revoked_at, label="revocation.revoked_at") < _timestamp(
        exact_approval.approved_at,
        label="approval.approved_at",
    ):
        raise VerificationAuthorityControllerV2Error(
            "revocation predates the approval it revokes"
        )
    return revocation


def author_verifier_authority_state_genesis_v3(
    *,
    authentication_key: bytes,
    authority_id: str,
    issued_at: str,
    valid_from: str,
    valid_until: str,
    enabled_approval_digests: tuple[str, ...],
    trusted_revocation_digests: tuple[str, ...],
) -> tuple[bytes, bytes]:
    """Author inert genesis bytes from one explicit complete selection."""

    return author_verifier_authority_state_v3(
        authentication_key=authentication_key,
        authority_id=authority_id,
        issued_at=issued_at,
        valid_from=valid_from,
        valid_until=valid_until,
        enabled_approval_digests=enabled_approval_digests,
        trusted_revocation_digests=trusted_revocation_digests,
    )


def author_verifier_authority_state_successor_v3(
    *,
    authentication_key: bytes,
    previous_snapshot_bytes: bytes,
    previous_checkpoint_bytes: bytes,
    issued_at: str,
    valid_from: str,
    valid_until: str,
    enabled_approval_digests: tuple[str, ...],
    trusted_revocation_digests: tuple[str, ...],
) -> tuple[bytes, bytes]:
    """Author one exact linked successor without trusting or installing it."""

    return author_verifier_authority_state_v3(
        authentication_key=authentication_key,
        previous_snapshot_bytes=previous_snapshot_bytes,
        previous_checkpoint_bytes=previous_checkpoint_bytes,
        issued_at=issued_at,
        valid_from=valid_from,
        valid_until=valid_until,
        enabled_approval_digests=enabled_approval_digests,
        trusted_revocation_digests=trusted_revocation_digests,
    )


__all__ = [
    "VerificationAuthorityControllerV2Error",
    "author_verifier_authority_state_genesis_v3",
    "author_verifier_authority_state_successor_v3",
    "issue_verifier_approval_v3",
    "issue_verifier_revocation_v3",
]
