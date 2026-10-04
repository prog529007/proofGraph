from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph import verification_authority_state_v2 as authority_state
from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.verification_authority import (
    ActiveVerifierV2,
    BASELINE_VERIFIER_CAPABILITIES,
    HIGH_ASSURANCE_VERIFIER_CAPABILITIES,
    VerifierApprovalV3,
    VerifierAssuranceTier,
    VerifierAuthorityError,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
    VerifierRevocationV3,
    claim_resolver_issued_live_active_verifier,
    finalize_claimed_live_active_verifier,
    require_resolver_issued_active_verifier,
    spend_claimed_live_active_verifier,
)
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
    issue_verifier_revocation_v3,
)
from proofgraph.verification_runtime_v2 import VerifierRunConfigurationV2
from tests.verification_authority_state_v2_fixtures import (
    ExternalAuthorityStateWriterV3,
)
from tests.verification_deployment_review_v2_fixtures import (
    make_fixture_native_candidate_v2,
    make_reviewed_native_deployment_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _timestamp(value: datetime) -> str:
    timespec = "microseconds" if value.microsecond else "seconds"
    return value.isoformat(timespec=timespec).removesuffix("+00:00") + "Z"


class VerificationAuthorityV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        # Approval, state-transition, and expiry fixtures share a controlled
        # clock.  Real calendar time must not silently expire this test's
        # historical approval or obscure the revocation assertions.
        self.now = datetime(2026, 8, 28, 11, 0, 0, tzinfo=timezone.utc)
        clock_patch = mock.patch.object(
            authority_state, "_utc_now", return_value=self.now
        )
        clock_patch.start()
        self.addCleanup(clock_patch.stop)
        candidate = make_fixture_native_candidate_v2(
            operational_case_namespace=f"authority:{self.id()}",
        )
        self.review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=_digest(f"capability:{self.id()}"),
            qualification_suite_digest=_digest(f"suite:{self.id()}"),
            evidence_digests=(_digest(f"evidence:{self.id()}"),),
            label=f"authority:{self.id()}",
            reviewed_by="proofgraph-owner",
            reviewed_at="2026-08-27T00:00:00Z",
        )
        self.profile = self.review.candidate.profile
        self.run = VerifierRunConfigurationV2(
            command=("checker", "candidate.json"),
            timeout_seconds=10,
            memory_bytes=128 * 1024 * 1024,
            process_limit=1,
            network_policy="disabled",
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
            max_output_file_bytes=4096,
            max_aggregate_output_bytes=8192,
            max_output_entries=8,
            request_environment=(),
            cache_policy="disabled",
            fresh_nonce_required=True,
        )
        self.approval = self._approval("primary")
        self.writer = ExternalAuthorityStateWriterV3(f"authority:{self.id()}")
        self.store = self.writer.new_store(
            enabled=(self.approval.approval_digest,),
            observed_at=self.now,
        )

    def _approval(self, label: str) -> VerifierApprovalV3:
        return issue_verifier_approval_v3(
            self.review,
            self.run,
            certification_scope_digest=_digest("authority-scope"),
            approved_by=f"proofgraph-owner:{label}",
            approved_at="2026-08-27T01:00:00Z",
            valid_from="2026-08-27T01:00:00Z",
            valid_until="2026-10-01T00:00:00Z",
        )

    def _revocation(
        self,
        *,
        effective_at: str,
        revoked_at: str | None = None,
        retroactive: bool = False,
    ) -> VerifierRevocationV3:
        return issue_verifier_revocation_v3(
            self.review,
            self.approval,
            reason="authority test revocation",
            revoked_by="proofgraph-owner",
            revoked_at=effective_at if revoked_at is None else revoked_at,
            effective_at=effective_at,
            retroactive=retroactive,
        )

    def _resolver(
        self,
        *,
        approvals: tuple[VerifierApprovalV3, ...] | None = None,
        revocations: tuple[VerifierRevocationV3, ...] = (),
        authority_state_store: object | None = None,
    ) -> VerifierAuthorityResolverV2:
        return VerifierAuthorityResolverV2(
            profiles=(self.profile,),
            deployment_reviews=(self.review,),
            approvals=(self.approval,) if approvals is None else approvals,
            revocations=revocations,
            authority_state_store=(
                self.store
                if authority_state_store is None
                else authority_state_store
            ),
        )

    def _resolve_keywords(self) -> dict[str, object]:
        return {
            "minimum_assurance_tier": VerifierAssuranceTier.BASELINE,
            "certification_scope_digest": self.approval.certification_scope_digest,
            "operating_system": VerifierOperatingSystem.LINUX,
            "architecture": self.profile.architecture,
            "isolation_backend": self.profile.isolation_backend,
            "deployment_configuration_digest": (
                self.review.deployment_configuration_digest
            ),
            "environment_manifest_digest": self.review.environment_manifest_digest,
            "run_configuration_digest": self.run.digest,
        }

    def test_approval_and_revocation_are_the_only_authority_records(self) -> None:
        revocation = self._revocation(effective_at="2026-08-28T12:00:00Z")
        approval_fields = self.approval.to_dict()
        revocation_fields = revocation.to_dict()
        self.assertEqual(self.approval.record_type, "proofgraph.verifier-approval/3")
        self.assertEqual(
            self.approval.deployment_review_digest,
            self.review.deployment_review_digest,
        )
        self.assertEqual(self.approval.run_configuration_digest, self.run.digest)
        self.assertNotIn("qualification_digest", approval_fields)
        self.assertNotIn("activation_digest", approval_fields)
        self.assertNotIn("activation_digest", revocation_fields)
        self.assertEqual(revocation.record_type, "proofgraph.verifier-revocation/3")

    def test_authority_records_are_exact_canonical_and_immutable(self) -> None:
        revocation = self._revocation(effective_at="2026-08-28T12:00:00Z")
        for record in (self.profile, self.approval, revocation):
            with self.subTest(record=type(record).__name__):
                self.assertTrue(record.verify_digest())
                self.assertEqual(type(record).from_dict(record.to_dict()), record)
                hostile = record.to_dict()
                hostile["unknown"] = True
                with self.assertRaises(SchemaValidationError):
                    type(record).from_dict(hostile)

        with self.assertRaises(FrozenInstanceError):
            self.approval.approved_by = "attacker"  # type: ignore[misc]
        mutated = replace(self.approval, approved_by="attacker")
        with self.assertRaisesRegex(
            VerifierAuthorityError, "invalid persisted VerifierApprovalV3"
        ):
            self._resolver(approvals=(mutated,))

    def test_profile_remains_stable_and_enforces_capability_tiers(self) -> None:
        fields = self.profile.to_dict()
        self.assertNotIn("deployment_configuration_digest", fields)
        self.assertNotIn("environment_manifest_digest", fields)
        self.assertNotIn("run_configuration_digest", fields)
        self.assertEqual(
            BASELINE_VERIFIER_CAPABILITIES,
            tuple(sorted(set(BASELINE_VERIFIER_CAPABILITIES))),
        )
        self.assertGreater(
            set(HIGH_ASSURANCE_VERIFIER_CAPABILITIES),
            set(BASELINE_VERIFIER_CAPABILITIES),
        )
        for capability in BASELINE_VERIFIER_CAPABILITIES:
            with self.subTest(capability=capability), self.assertRaisesRegex(
                SchemaValidationError, "missing baseline requirements"
            ):
                replace(
                    self.profile,
                    profile_digest="",
                    required_capabilities=tuple(
                        item
                        for item in BASELINE_VERIFIER_CAPABILITIES
                        if item != capability
                    ),
                )
        with self.assertRaisesRegex(
            SchemaValidationError, "missing high-assurance requirements"
        ):
            replace(
                self.profile,
                profile_digest="",
                assurance_tier=VerifierAssuranceTier.HIGH_ASSURANCE,
                required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
            )
        high = replace(
            self.profile,
            profile_digest="",
            assurance_tier=VerifierAssuranceTier.HIGH_ASSURANCE,
            required_capabilities=HIGH_ASSURANCE_VERIFIER_CAPABILITIES,
        ).with_digest()
        self.assertEqual(high.assurance_tier, VerifierAssuranceTier.HIGH_ASSURANCE)

    def test_profile_rejects_platform_wildcards_and_logical_substitution(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "for linux"):
            replace(self.profile, profile_digest="", architecture="arm64")
        with self.assertRaises(SchemaValidationError):
            replace(self.profile, profile_digest="", isolation_backend="*")
        alternate = replace(
            self.profile,
            profile_digest="",
            runner_implementation_digest=_digest("alternate-runner"),
        ).with_digest()
        empty_store = ExternalAuthorityStateWriterV3(
            f"logical-profile:{self.id()}"
        ).new_store(enabled=(), observed_at=self.now)
        with self.assertRaisesRegex(
            VerifierAuthorityError, "cannot substitute multiple"
        ):
            VerifierAuthorityResolverV2(
                profiles=(self.profile, alternate),
                deployment_reviews=(),
                approvals=(),
                authority_state_store=empty_store,
            )

    def test_live_resolution_returns_only_profile_review_and_approval(self) -> None:
        active = self._resolver().resolve_for_issuance(
            self.approval.approval_digest,
            **self._resolve_keywords(),
        )
        self.assertIs(type(active), ActiveVerifierV2)
        self.assertIs(active.profile, self.profile)
        self.assertIs(active.deployment_review, self.review)
        self.assertIs(active.approval, self.approval)
        self.assertFalse(hasattr(active, "qualification"))
        self.assertFalse(hasattr(active, "activation"))
        with self.assertRaises(VerifierAuthorityError):
            require_resolver_issued_active_verifier(active)
        claim_resolver_issued_live_active_verifier(active)
        finalized = finalize_claimed_live_active_verifier(active)
        self.assertIs(require_resolver_issued_active_verifier(finalized), active)

    def test_baseline_profile_cannot_satisfy_high_assurance_resolution(self) -> None:
        keywords = self._resolve_keywords()
        keywords["minimum_assurance_tier"] = VerifierAssuranceTier.HIGH_ASSURANCE
        with self.assertRaisesRegex(
            VerifierAuthorityError, "does not satisfy the high-assurance"
        ):
            self._resolver().resolve_historical(
                self.approval.approval_digest,
                evidence_issued_at=(
                    self.store.current_state.approval_lifecycles[0].enabled_at
                ),
                **keywords,
            )

    def test_live_capability_is_one_shot_and_explicit_failure_spends_it(self) -> None:
        active = self._resolver().resolve_for_issuance(
            self.approval.approval_digest,
            **self._resolve_keywords(),
        )
        claim_resolver_issued_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "already claimed"):
            claim_resolver_issued_live_active_verifier(active)
        spend_claimed_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "already claimed"):
            claim_resolver_issued_live_active_verifier(active)

    def test_historical_capability_is_reusable_but_cannot_issue_execution(self) -> None:
        active = self._resolver().resolve_historical(
            self.approval.approval_digest,
            evidence_issued_at=(
                self.store.current_state.approval_lifecycles[0].enabled_at
            ),
            **self._resolve_keywords(),
        )
        self.assertIs(require_resolver_issued_active_verifier(active), active)
        self.assertIs(require_resolver_issued_active_verifier(active), active)
        with self.assertRaisesRegex(VerifierAuthorityError, "historical"):
            claim_resolver_issued_live_active_verifier(active)

    def test_live_issuance_exposes_no_caller_timestamp(self) -> None:
        with self.assertRaisesRegex(TypeError, "issued_at"):
            self._resolver().resolve_for_issuance(
                self.approval.approval_digest,
                issued_at="2026-08-27T02:00:00Z",  # type: ignore[call-arg]
                **self._resolve_keywords(),
            )

    def test_exact_execution_binding_comes_from_review_and_approval(self) -> None:
        active = self._resolver().resolve_historical(
            self.approval.approval_digest,
            evidence_issued_at=(
                self.store.current_state.approval_lifecycles[0].enabled_at
            ),
            **self._resolve_keywords(),
        )
        active.require_execution_binding(
            operating_system=self.profile.operating_system,
            architecture=self.profile.architecture,
            isolation_backend=self.profile.isolation_backend,
            deployment_configuration_digest=self.review.deployment_configuration_digest,
            environment_manifest_digest=self.review.environment_manifest_digest,
            run_configuration_digest=self.approval.run_configuration_digest,
        )
        with self.assertRaises(VerifierAuthorityError):
            active.require_execution_binding(
                operating_system=self.profile.operating_system,
                architecture=self.profile.architecture,
                isolation_backend=self.profile.isolation_backend,
                deployment_configuration_digest=(
                    self.review.deployment_configuration_digest
                ),
                environment_manifest_digest=self.review.environment_manifest_digest,
                run_configuration_digest=_digest("substituted-run"),
            )

    def test_disabled_approval_cannot_resolve_live(self) -> None:
        resolver = self._resolver()
        self.writer.advance(
            self.store,
            enabled=(),
            observed_at=self.now + timedelta(seconds=10),
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "not enabled"):
            resolver.resolve_for_issuance(
                self.approval.approval_digest,
                **self._resolve_keywords(),
            )

    def test_historical_resolution_requires_the_exact_enabled_interval(self) -> None:
        resolver = self._resolver()
        enabled_at = self.store.current_state.approval_lifecycles[0].enabled_at
        self.writer.advance(
            self.store,
            enabled=(),
            observed_at=self.now + timedelta(seconds=10),
        )
        disabled_at = self.store.current_state.approval_lifecycles[0].disabled_at
        assert disabled_at is not None
        active = resolver.resolve_historical(
            self.approval.approval_digest,
            evidence_issued_at=enabled_at,
            **self._resolve_keywords(),
        )
        self.assertTrue(active.historical_resolution)
        with self.assertRaisesRegex(VerifierAuthorityError, "not enabled"):
            resolver.resolve_historical(
                self.approval.approval_digest,
                evidence_issued_at=disabled_at,
                **self._resolve_keywords(),
            )

    def test_live_finalization_observes_concurrent_deactivation(self) -> None:
        active = self._resolver().resolve_for_issuance(
            self.approval.approval_digest,
            **self._resolve_keywords(),
        )
        claim_resolver_issued_live_active_verifier(active)
        self.writer.advance(
            self.store,
            enabled=(),
            observed_at=self.now + timedelta(seconds=10),
        )
        with self.assertRaises(VerifierAuthorityError):
            finalize_claimed_live_active_verifier(active)

    def test_finalized_evidence_precedes_later_state_transition(self) -> None:
        active = self._resolver().resolve_for_issuance(
            self.approval.approval_digest,
            **self._resolve_keywords(),
        )
        claim_resolver_issued_live_active_verifier(active)
        finalize_claimed_live_active_verifier(active)
        retained_timestamp = active.authority_timestamp
        self.writer.advance(
            self.store,
            enabled=(),
            observed_at=self.now + timedelta(seconds=10),
        )
        self.assertIs(require_resolver_issued_active_verifier(active), active)
        self.assertEqual(active.authority_timestamp, retained_timestamp)
        with self.assertRaises(VerifierAuthorityError):
            finalize_claimed_live_active_verifier(active)

    def test_nonretroactive_revocation_has_temporal_effect(self) -> None:
        revoked_at = self.now + timedelta(minutes=5)
        effective_at = revoked_at + timedelta(minutes=5)
        revocation = self._revocation(
            revoked_at=_timestamp(revoked_at),
            effective_at=_timestamp(effective_at),
        )
        resolver = self._resolver(revocations=(revocation,))
        self.writer.advance(
            self.store,
            enabled=(self.approval.approval_digest,),
            revocations=(revocation.revocation_digest,),
            observed_at=self.now + timedelta(minutes=1),
        )
        before = resolver.resolve_historical(
            self.approval.approval_digest,
            evidence_issued_at=_timestamp(self.now + timedelta(minutes=2)),
            **self._resolve_keywords(),
        )
        self.assertTrue(before.historical_resolution)
        with self.assertRaisesRegex(VerifierAuthorityError, "revoked"):
            resolver.resolve_historical(
                self.approval.approval_digest,
                evidence_issued_at=_timestamp(effective_at),
                **self._resolve_keywords(),
            )

    def test_untrusted_revocation_record_has_no_effect(self) -> None:
        revocation = self._revocation(effective_at="2026-08-28T12:00:00Z")
        active = self._resolver(revocations=(revocation,)).resolve_historical(
            self.approval.approval_digest,
            evidence_issued_at=(
                self.store.current_state.approval_lifecycles[0].enabled_at
            ),
            **self._resolve_keywords(),
        )
        self.assertIs(active.approval, self.approval)

    def test_trusted_revocation_must_be_materialized(self) -> None:
        missing = _digest("missing-trusted-revocation")
        self.writer.advance(
            self.store,
            enabled=(self.approval.approval_digest,),
            revocations=(missing,),
            observed_at=self.now + timedelta(seconds=10),
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "revocation record"):
            self._resolver()

    def test_revocation_added_during_execution_blocks_finalization(self) -> None:
        revocation = self._revocation(effective_at=_timestamp(self.now))
        resolver = self._resolver(revocations=(revocation,))
        active = resolver.resolve_for_issuance(
            self.approval.approval_digest,
            **self._resolve_keywords(),
        )
        claim_resolver_issued_live_active_verifier(active)
        self.writer.advance(
            self.store,
            enabled=(self.approval.approval_digest,),
            revocations=(revocation.revocation_digest,),
            observed_at=self.now + timedelta(seconds=10),
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "revoked"):
            finalize_claimed_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)

    def test_approval_expiry_during_execution_blocks_finalization(self) -> None:
        before_expiry = datetime(2026, 9, 30, 23, 59, 59, tzinfo=timezone.utc)
        at_expiry = datetime(2026, 10, 1, 0, 0, 0, tzinfo=timezone.utc)
        writer = ExternalAuthorityStateWriterV3(f"expiry:{self.id()}")
        store = writer.new_store(
            enabled=(self.approval.approval_digest,),
            observed_at=before_expiry,
        )
        resolver = self._resolver(authority_state_store=store)
        with mock.patch.object(
            authority_state,
            "_utc_now",
            side_effect=(before_expiry, at_expiry),
        ):
            active = resolver.resolve_for_issuance(
                self.approval.approval_digest,
                **self._resolve_keywords(),
            )
            claim_resolver_issued_live_active_verifier(active)
            with self.assertRaisesRegex(VerifierAuthorityError, "validity"):
                finalize_claimed_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)

    def test_retroactive_revocation_rejects_earlier_evidence(self) -> None:
        revocation = self._revocation(
            revoked_at=_timestamp(self.now + timedelta(minutes=5)),
            effective_at="2026-08-27T02:00:00Z",
            retroactive=True,
        )
        resolver = self._resolver(revocations=(revocation,))
        self.writer.advance(
            self.store,
            enabled=(self.approval.approval_digest,),
            revocations=(revocation.revocation_digest,),
            observed_at=self.now + timedelta(minutes=1),
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "revoked"):
            resolver.resolve_historical(
                self.approval.approval_digest,
                evidence_issued_at=(
                    self.store.current_state.approval_lifecycles[0].enabled_at
                ),
                **self._resolve_keywords(),
            )

    def test_missing_selected_approval_fails_at_resolver_construction(self) -> None:
        with self.assertRaisesRegex(VerifierAuthorityError, "approval record"):
            VerifierAuthorityResolverV2(
                profiles=(self.profile,),
                deployment_reviews=(self.review,),
                approvals=(),
                authority_state_store=self.store,
            )

    def test_misbound_selected_approval_fails_closed(self) -> None:
        hostile = replace(
            self.approval,
            approval_digest="",
            deployment_review_digest=_digest("missing-review"),
        ).with_digest()
        writer = ExternalAuthorityStateWriterV3(f"hostile:{self.id()}")
        store = writer.new_store(
            enabled=(hostile.approval_digest,),
            observed_at=self.now,
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(self.profile,),
            deployment_reviews=(self.review,),
            approvals=(hostile,),
            authority_state_store=store,
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "deployment-review"):
            resolver.resolve_for_issuance(
                hostile.approval_digest,
                **self._resolve_keywords(),
            )

    def test_resolution_rejects_context_substitution_and_expiry(self) -> None:
        resolver = self._resolver()
        wrong = self._resolve_keywords()
        wrong["environment_manifest_digest"] = _digest("wrong-environment")
        with self.assertRaises(VerifierAuthorityError):
            resolver.resolve_for_issuance(self.approval.approval_digest, **wrong)
        with self.assertRaisesRegex(VerifierAuthorityError, "validity"):
            resolver.resolve_historical(
                self.approval.approval_digest,
                evidence_issued_at="2026-10-01T00:00:00Z",
                **self._resolve_keywords(),
            )
        with self.assertRaisesRegex(VerifierAuthorityError, "authority_timestamp"):
            resolver.resolve_historical(
                self.approval.approval_digest,
                evidence_issued_at="not-a-time",
                **self._resolve_keywords(),
            )

    def test_structural_or_mutated_active_context_is_rejected(self) -> None:
        with self.assertRaises(TypeError):
            ActiveVerifierV2(
                _factory_token=object(),
                profile=self.profile,
                deployment_review=self.review,
                approval=self.approval,
                authority_timestamp="",
                historical_resolution=False,
            )
        active = self._resolver().resolve_for_issuance(
            self.approval.approval_digest,
            **self._resolve_keywords(),
        )
        object.__setattr__(active, "approval", self._approval("substituted"))
        with self.assertRaisesRegex(VerifierAuthorityError, "identity was mutated"):
            claim_resolver_issued_live_active_verifier(active)

        valid = self._resolver().resolve_for_issuance(
            self.approval.approval_digest,
            **self._resolve_keywords(),
        )
        forged = object.__new__(ActiveVerifierV2)
        for field in (
            "profile",
            "deployment_review",
            "approval",
            "authority_timestamp",
            "historical_resolution",
        ):
            object.__setattr__(forged, field, getattr(valid, field))
        with self.assertRaisesRegex(VerifierAuthorityError, "identity was not issued"):
            require_resolver_issued_active_verifier(forged)

        copied_approval = VerifierApprovalV3.from_dict(valid.approval.to_dict())
        self.assertEqual(copied_approval, valid.approval)
        self.assertIsNot(copied_approval, valid.approval)
        object.__setattr__(valid, "approval", copied_approval)
        with self.assertRaisesRegex(VerifierAuthorityError, "identity was mutated"):
            claim_resolver_issued_live_active_verifier(valid)


if __name__ == "__main__":
    unittest.main()
