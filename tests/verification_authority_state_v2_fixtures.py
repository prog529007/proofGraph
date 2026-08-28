"""External-writer fixtures for authenticated V3 verifier authority state.

The product module intentionally has no checkpoint-signing API.  Tests use
this separate writer to model the trusted single-writer coordinator without
letting authority records or the resolver manufacture their own trust state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import uuid

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.verification_authority_state_v2 import (
    TrustedVerifierAuthorityStateStoreV3,
    TrustedVerifierAuthorityStateV3,
    VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM,
    VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT,
    VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE,
    VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
    VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE,
    VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT,
    VERIFIER_AUTHORITY_STATE_V3_SEMANTICS,
    VerifierApprovalLifecycleV3,
    create_trusted_verifier_authority_state_store_v3,
    parse_verifier_authority_state_checkpoint_v3,
    verify_verifier_authority_state_v3,
)


_CHECKPOINT_KEY_DOMAIN = (
    b"proofgraph.verifier-authority-state-checkpoint-key/3\x00"
)
_CHECKPOINT_AUTHENTICATION_DOMAIN = (
    b"proofgraph.verifier-authority-state-checkpoint/3\x00"
)


def _timestamp(value: datetime) -> str:
    if value.tzinfo != timezone.utc:
        raise AssertionError("fixture authority time must be UTC")
    timespec = "microseconds" if value.microsecond else "seconds"
    return value.isoformat(timespec=timespec).removesuffix("+00:00") + "Z"


@dataclass(slots=True)
class ExternalAuthorityStateWriterV3:
    """Test-only model of the external authenticated state writer."""

    label: str
    authentication_key: bytes = field(
        default_factory=lambda: b"proofgraph-authority-test-writer:" + b"k" * 40
    )
    authority_id: str = field(init=False)
    last_state: TrustedVerifierAuthorityStateV3 | None = field(
        init=False, default=None
    )

    def __post_init__(self) -> None:
        self.authority_id = sha256_digest(
            f"{self.label}:{uuid.uuid4().hex}".encode("utf-8")
        ).removeprefix("sha256:")

    def issue(
        self,
        *,
        enabled: tuple[str, ...],
        revocations: tuple[str, ...] = (),
        observed_at: datetime | None = None,
    ) -> TrustedVerifierAuthorityStateV3:
        """Author and authenticate one exact complete-replacement snapshot."""

        now = (
            datetime.now(timezone.utc)
            if observed_at is None
            else observed_at
        )
        if now.tzinfo != timezone.utc:
            raise AssertionError("fixture authority observation must be UTC")
        previous = self.last_state
        sequence = 0 if previous is None else previous.sequence + 1
        previous_digest = None if previous is None else previous.snapshot_digest
        valid_from = _timestamp(now - timedelta(minutes=1))
        prior_lifecycles = (
            () if previous is None else previous.approval_lifecycles
        )
        prior_by_digest = {
            item.approval_digest: item for item in prior_lifecycles
        }
        enabled_values = tuple(sorted(enabled))
        enabled_set = set(enabled_values)
        lifecycles: list[VerifierApprovalLifecycleV3] = []
        for digest, prior in prior_by_digest.items():
            if prior.disabled_at is not None and digest in enabled_set:
                raise AssertionError("fixture cannot re-enable a disabled approval")
            lifecycles.append(
                prior
                if prior.disabled_at is not None or digest in enabled_set
                else VerifierApprovalLifecycleV3(
                    approval_digest=digest,
                    enabled_at=prior.enabled_at,
                    disabled_at=valid_from,
                )
            )
        for digest in enabled_values:
            if digest not in prior_by_digest:
                lifecycles.append(
                    VerifierApprovalLifecycleV3(
                        approval_digest=digest,
                        enabled_at=valid_from,
                    )
                )
        lifecycles.sort(key=lambda item: item.approval_digest)
        identity = {
            "schema_version": 1,
            "record_type": VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE,
            "format_profile": VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
            "authority_id": self.authority_id,
            "sequence": sequence,
            "previous_snapshot_digest": previous_digest,
            "issued_at": _timestamp(now - timedelta(minutes=1)),
            "valid_from": valid_from,
            "valid_until": _timestamp(now + timedelta(hours=6)),
            "state_semantics": VERIFIER_AUTHORITY_STATE_V3_SEMANTICS,
            "complete": True,
            "enabled_approval_digests": list(enabled_values),
            "approval_lifecycles": [item.to_dict() for item in lifecycles],
            "trusted_revocation_digests": list(tuple(sorted(revocations))),
            "authority_effect": VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT,
        }
        snapshot_bytes = canonical_json_bytes(
            {
                **identity,
                "snapshot_digest": sha256_digest(canonical_json_bytes(identity)),
            }
        )
        snapshot_digest = sha256_digest(canonical_json_bytes(identity))
        checkpoint_identity = {
            "schema_version": 1,
            "record_type": VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE,
            "format_profile": VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
            "authority_id": self.authority_id,
            "sequence": sequence,
            "snapshot_digest": snapshot_digest,
            "authentication_algorithm": (
                VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM
            ),
            "rollback_requirement": VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT,
            "external_retention_required": True,
        }
        checkpoint_digest = sha256_digest(
            canonical_json_bytes(checkpoint_identity)
        )
        authenticated = {
            **checkpoint_identity,
            "checkpoint_digest": checkpoint_digest,
        }
        derived_key = hmac.new(
            self.authentication_key,
            _CHECKPOINT_KEY_DOMAIN + self.authority_id.encode("ascii"),
            hashlib.sha256,
        ).digest()
        authentication_tag = "hmac-sha256:" + hmac.new(
            derived_key,
            _CHECKPOINT_AUTHENTICATION_DOMAIN + canonical_json_bytes(authenticated),
            hashlib.sha256,
        ).hexdigest()
        checkpoint_bytes = canonical_json_bytes(
            {**authenticated, "authentication_tag": authentication_tag}
        )
        checkpoint = parse_verifier_authority_state_checkpoint_v3(
            checkpoint_bytes,
            authentication_key=self.authentication_key,
        )
        state = verify_verifier_authority_state_v3(
            snapshot_bytes,
            authentication_key=self.authentication_key,
            trusted_checkpoint=checkpoint,
        )
        self.last_state = state
        return state

    def new_store(
        self,
        *,
        enabled: tuple[str, ...],
        revocations: tuple[str, ...] = (),
        observed_at: datetime | None = None,
    ) -> TrustedVerifierAuthorityStateStoreV3:
        state = self.issue(
            enabled=enabled,
            revocations=revocations,
            observed_at=observed_at,
        )
        return create_trusted_verifier_authority_state_store_v3(state)

    def advance(
        self,
        store: TrustedVerifierAuthorityStateStoreV3,
        *,
        enabled: tuple[str, ...],
        revocations: tuple[str, ...] = (),
        observed_at: datetime | None = None,
    ) -> TrustedVerifierAuthorityStateV3:
        state = self.issue(
            enabled=enabled,
            revocations=revocations,
            observed_at=observed_at,
        )
        store.advance(state)
        return state


def make_authority_state_store_v3(
    *,
    enabled: tuple[str, ...],
    revocations: tuple[str, ...] = (),
    label: str = "authority-fixture",
) -> TrustedVerifierAuthorityStateStoreV3:
    """Convenience wrapper for tests that do not need to advance the state."""

    return ExternalAuthorityStateWriterV3(label).new_store(
        enabled=enabled,
        revocations=revocations,
    )


__all__ = [
    "ExternalAuthorityStateWriterV3",
    "make_authority_state_store_v3",
]
