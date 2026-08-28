from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.verification_authority import (
    ActiveVerifierV2,
    BASELINE_VERIFIER_CAPABILITIES,
    HIGH_ASSURANCE_VERIFIER_CAPABILITIES,
    VerifierActivationV2,
    VerifierApprovalV2,
    VerifierAssuranceTier,
    VerifierAuthorityError,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
    VerifierProfileV2,
    VerifierQualificationV2,
    VerifierRevocationV2,
    claim_resolver_issued_live_active_verifier,
    finalize_claimed_live_active_verifier,
    require_resolver_issued_active_verifier,
    spend_claimed_live_active_verifier,
)
import proofgraph.verification_authority_state_v2 as authority_state
from tests.verification_authority_state_v2_fixtures import (
    ExternalAuthorityStateWriterV2,
    make_authority_state_store_v2,
)
from tests.verification_deployment_review_v2_fixtures import (
    fixture_digest,
    make_fixture_native_candidate_v2,
    make_qualification_for_review_v2,
    make_reviewed_native_deployment_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _digests(*labels: str) -> tuple[str, ...]:
    return tuple(sorted(_digest(label) for label in labels))


class VerifierAuthorityV2Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.candidate = make_fixture_native_candidate_v2()
        self.deployment_reviews = {}

    def make_profile(
        self,
        *,
        tier: VerifierAssuranceTier = VerifierAssuranceTier.BASELINE,
        operating_system: VerifierOperatingSystem = VerifierOperatingSystem.LINUX,
        architecture: str | None = None,
        isolation_backend: str | None = None,
        profile_id: str | None = None,
        required_capabilities: tuple[str, ...] | None = None,
    ) -> VerifierProfileV2:
        if (
            tier is VerifierAssuranceTier.BASELINE
            and operating_system is VerifierOperatingSystem.LINUX
            and architecture is None
            and isolation_backend is None
            and profile_id is None
            and required_capabilities is None
        ):
            return self.candidate.profile
        if architecture is None:
            architecture = (
                "x86_64"
                if operating_system is VerifierOperatingSystem.LINUX
                else "arm64"
            )
        if isolation_backend is None:
            isolation_backend = (
                "linux-landlock-seccomp/2"
                if operating_system is VerifierOperatingSystem.LINUX
                else "darwin-seatbelt/2"
            )
        if profile_id is None:
            profile_id = f"{operating_system.value}-{architecture}-verifier"
        if required_capabilities is None:
            required_capabilities = (
                BASELINE_VERIFIER_CAPABILITIES
                if tier is VerifierAssuranceTier.BASELINE
                else HIGH_ASSURANCE_VERIFIER_CAPABILITIES
            )
        return VerifierProfileV2(
            profile_id=profile_id,
            profile_version=1,
            assurance_tier=tier,
            operating_system=operating_system,
            architecture=architecture,
            isolation_backend=isolation_backend,
            executor_interface_digest=_digest("executor-interface"),
            executor_implementation_digest=_digest("executor-implementation"),
            runner_implementation_digest=_digest("runner-implementation"),
            critical_component_digests=_digests("component-a", "component-b"),
            toolchain_manifest_digest=_digest("toolchain"),
            checker_identity_digests=_digests("checker-a", "checker-b"),
            validator_registry_digest=_digest("validator-registry"),
            verification_policy_digest=_digest("verification-policy"),
            isolation_policy_digest=_digest("isolation-policy"),
            resource_policy_digest=_digest("resource-policy"),
            network_policy_digest=_digest("network-policy"),
            required_capabilities=required_capabilities,
        ).with_digest()

    def make_qualification(
        self,
        profile: VerifierProfileV2,
        *,
        verified_capabilities: tuple[str, ...] | None = None,
    ) -> VerifierQualificationV2:
        if profile != self.candidate.profile:
            raise AssertionError("qualification fixture requires the exact candidate profile")
        review = make_reviewed_native_deployment_v2(
            candidate=self.candidate,
            capability_report_digest=_digest("capability-report"),
            qualification_suite_digest=_digest("qualification-suite"),
            evidence_digests=_digests("qualification-evidence-a", "evidence-b"),
            reviewed_at="2026-08-27T09:00:00Z",
        )
        qualification = make_qualification_for_review_v2(
            review,
            qualified_by="qualification-service",
            qualified_at="2026-08-27T10:00:00Z",
        )
        if verified_capabilities is not None:
            qualification = replace(
                qualification,
                qualification_digest="",
                verified_capabilities=verified_capabilities,
            ).with_digest()
        self.deployment_reviews[review.deployment_review_digest] = review
        return qualification

    def make_approval(
        self,
        profile: VerifierProfileV2,
        qualification: VerifierQualificationV2,
    ) -> VerifierApprovalV2:
        return VerifierApprovalV2(
            profile_digest=profile.profile_digest,
            qualification_digest=qualification.qualification_digest,
            assurance_tier=profile.assurance_tier,
            operating_system=profile.operating_system,
            architecture=profile.architecture,
            isolation_backend=profile.isolation_backend,
            certification_scope_digest=_digest("claim-verification-scope"),
            approved_by="proofgraph-owner",
            approved_at="2026-08-27T11:00:00Z",
            valid_from="2026-08-27T11:00:00Z",
            valid_until="2026-09-27T11:00:00Z",
        ).with_digest()

    def make_activation(
        self,
        profile: VerifierProfileV2,
        qualification: VerifierQualificationV2,
        approval: VerifierApprovalV2,
    ) -> VerifierActivationV2:
        return VerifierActivationV2(
            profile_digest=profile.profile_digest,
            qualification_digest=qualification.qualification_digest,
            approval_digest=approval.approval_digest,
            assurance_tier=profile.assurance_tier,
            operating_system=profile.operating_system,
            architecture=profile.architecture,
            isolation_backend=profile.isolation_backend,
            certification_scope_digest=approval.certification_scope_digest,
            deployment_configuration_digest=(
                qualification.deployment_configuration_digest
            ),
            environment_manifest_digest=qualification.environment_manifest_digest,
            run_configuration_digest=_digest("run-configuration"),
            activated_by="deployment-operator",
            activated_at="2026-08-27T12:00:00Z",
        ).with_digest()

    def make_chain(
        self,
        *,
        tier: VerifierAssuranceTier = VerifierAssuranceTier.BASELINE,
        operating_system: VerifierOperatingSystem = VerifierOperatingSystem.LINUX,
    ) -> tuple[
        VerifierProfileV2,
        VerifierQualificationV2,
        VerifierApprovalV2,
        VerifierActivationV2,
    ]:
        profile = self.make_profile(tier=tier, operating_system=operating_system)
        qualification = self.make_qualification(profile)
        approval = self.make_approval(profile, qualification)
        activation = self.make_activation(profile, qualification, approval)
        return profile, qualification, approval, activation

    def resolver(
        self,
        chain: tuple[
            VerifierProfileV2,
            VerifierQualificationV2,
            VerifierApprovalV2,
            VerifierActivationV2,
        ],
        *,
        trust_approval: bool = True,
        enable_activation: bool = True,
        revocations: tuple[VerifierRevocationV2, ...] = (),
        trusted_revocations: tuple[str, ...] = (),
        authority_writer: ExternalAuthorityStateWriterV2 | None = None,
        authority_observed_at: datetime | None = None,
    ) -> VerifierAuthorityResolverV2:
        profile, qualification, approval, activation = chain
        writer = (
            ExternalAuthorityStateWriterV2(f"authority:{self.id()}")
            if authority_writer is None
            else authority_writer
        )
        store = writer.new_store(
            approvals=(approval.approval_digest,) if trust_approval else (),
            enabled=(activation.activation_digest,) if enable_activation else (),
            ever_enabled=(activation.activation_digest,),
            revocations=trusted_revocations,
            observed_at=authority_observed_at,
        )
        self.authority_writer = writer
        self.authority_state_store = store
        return VerifierAuthorityResolverV2(
            profiles=(profile,),
            deployment_reviews=(
                self.deployment_reviews[qualification.deployment_review_digest],
            ),
            qualifications=(qualification,),
            approvals=(approval,),
            activations=(activation,),
            authority_state_store=store,
            revocations=revocations,
        )

    def resolve_keywords(
        self,
        chain: tuple[
            VerifierProfileV2,
            VerifierQualificationV2,
            VerifierApprovalV2,
            VerifierActivationV2,
        ],
        *,
        minimum_tier: VerifierAssuranceTier = VerifierAssuranceTier.BASELINE,
    ) -> dict[str, object]:
        profile, qualification, approval, activation = chain
        return {
            "minimum_assurance_tier": minimum_tier,
            "certification_scope_digest": approval.certification_scope_digest,
            "operating_system": profile.operating_system,
            "architecture": profile.architecture,
            "isolation_backend": profile.isolation_backend,
            "deployment_configuration_digest": (
                qualification.deployment_configuration_digest
            ),
            "environment_manifest_digest": qualification.environment_manifest_digest,
            "run_configuration_digest": activation.run_configuration_digest,
        }

    def finalize_live(self, active: ActiveVerifierV2) -> ActiveVerifierV2:
        claim_resolver_issued_live_active_verifier(active)
        return finalize_claimed_live_active_verifier(active)


class VerifierAuthorityV2RecordTests(VerifierAuthorityV2Fixture):
    def test_records_are_exact_canonical_strict_models(self) -> None:
        chain = self.make_chain()
        for record in chain:
            with self.subTest(record=type(record).__name__):
                self.assertTrue(record.verify_digest())
                self.assertEqual(type(record).from_dict(record.to_dict()), record)
                hostile = record.to_dict()
                hostile["unknown"] = True
                with self.assertRaises(SchemaValidationError):
                    type(record).from_dict(hostile)

    def test_profile_contains_stable_identity_not_deployment_or_run_config(self) -> None:
        profile = self.make_profile()
        fields = profile.to_dict()
        self.assertNotIn("deployment_configuration_digest", fields)
        self.assertNotIn("environment_manifest_digest", fields)
        self.assertNotIn("run_configuration_digest", fields)

    def test_each_mandatory_baseline_capability_is_required(self) -> None:
        self.assertEqual(
            BASELINE_VERIFIER_CAPABILITIES,
            tuple(sorted(set(BASELINE_VERIFIER_CAPABILITIES))),
        )
        for capability in BASELINE_VERIFIER_CAPABILITIES:
            with self.subTest(capability=capability):
                remaining = tuple(
                    value
                    for value in BASELINE_VERIFIER_CAPABILITIES
                    if value != capability
                )
                with self.assertRaisesRegex(
                    SchemaValidationError, "is missing baseline requirements"
                ):
                    self.make_profile(required_capabilities=remaining)

    def test_high_assurance_is_a_strict_superset_and_is_enforced(self) -> None:
        self.assertIn(
            "resource.declared-memory-budget-enforced",
            BASELINE_VERIFIER_CAPABILITIES,
        )
        self.assertNotIn(
            "memory.aggregate-kernel-enforced",
            BASELINE_VERIFIER_CAPABILITIES,
        )
        self.assertIn(
            "memory.aggregate-kernel-enforced",
            HIGH_ASSURANCE_VERIFIER_CAPABILITIES,
        )
        self.assertGreater(
            set(HIGH_ASSURANCE_VERIFIER_CAPABILITIES),
            set(BASELINE_VERIFIER_CAPABILITIES),
        )
        with self.assertRaisesRegex(
            SchemaValidationError, "is missing high-assurance requirements"
        ):
            self.make_profile(
                tier=VerifierAssuranceTier.HIGH_ASSURANCE,
                required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
            )

    def test_platform_architecture_pairs_and_wildcards_are_rejected(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "for linux"):
            self.make_profile(architecture="arm64")
        with self.assertRaises(SchemaValidationError):
            self.make_profile(isolation_backend="*")
        darwin = self.make_profile(
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
        )
        self.assertEqual(darwin.operating_system, VerifierOperatingSystem.DARWIN)

    def test_approval_window_is_well_ordered_at_record_issuance(self) -> None:
        profile, qualification, _, _ = self.make_chain()
        with self.assertRaisesRegex(
            SchemaValidationError, "approved_at <= valid_from < valid_until"
        ):
            replace(
                self.make_approval(profile, qualification),
                valid_until="2026-08-27T10:59:59Z",
            )

    def test_records_are_immutable_and_digest_mutation_is_rejected(self) -> None:
        chain = self.make_chain()
        approval = chain[2]
        with self.assertRaises(FrozenInstanceError):
            approval.approved_by = "attacker"  # type: ignore[misc]
        mutated = replace(approval, approved_by="attacker")
        store = make_authority_state_store_v2(
            approvals=(approval.approval_digest,),
            enabled=(chain[3].activation_digest,),
            label=f"mutated-record:{self.id()}",
        )
        with self.assertRaisesRegex(
            VerifierAuthorityError, "invalid persisted VerifierApprovalV2"
        ):
            VerifierAuthorityResolverV2(
                profiles=(chain[0],),
                deployment_reviews=(
                    self.deployment_reviews[chain[1].deployment_review_digest],
                ),
                qualifications=(chain[1],),
                approvals=(mutated,),
                activations=(chain[3],),
                authority_state_store=store,
            )


class VerifierAuthorityV2ResolutionTests(VerifierAuthorityV2Fixture):
    def test_valid_exact_chain_returns_factory_sealed_context(self) -> None:
        chain = self.make_chain()
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        self.assertIsInstance(active, ActiveVerifierV2)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)
        self.finalize_live(active)
        self.assertIs(require_resolver_issued_active_verifier(active), active)
        self.assertEqual(active.profile, chain[0])
        self.assertFalse(active.historical_resolution)
        self.assertNotEqual(active.authority_timestamp, "")
        with self.assertRaisesRegex(TypeError, "can only be created"):
            ActiveVerifierV2(
                _factory_token=object(),
                profile=chain[0],
                deployment_review=self.deployment_reviews[
                    chain[1].deployment_review_digest
                ],
                qualification=chain[1],
                approval=chain[2],
                activation=chain[3],
                authority_timestamp="2026-08-27T13:00:00Z",
                historical_resolution=False,
            )

    def test_object_new_forgery_with_copied_fields_is_not_resolver_issued(self) -> None:
        chain = self.make_chain()
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        forged = object.__new__(ActiveVerifierV2)
        for field in (
            "profile",
            "deployment_review",
            "qualification",
            "approval",
            "activation",
            "authority_timestamp",
            "historical_resolution",
        ):
            object.__setattr__(forged, field, getattr(active, field))
        with self.assertRaisesRegex(VerifierAuthorityError, "identity was not issued"):
            require_resolver_issued_active_verifier(forged)

    def test_object_setattr_mutation_of_issued_context_breaks_its_seal(self) -> None:
        chain = self.make_chain()
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        object.__setattr__(active, "authority_timestamp", "2026-08-27T14:00:00Z")
        with self.assertRaisesRegex(VerifierAuthorityError, "was mutated"):
            require_resolver_issued_active_verifier(active)

    def test_copied_equal_records_cannot_replace_issued_record_identities(self) -> None:
        chain = self.make_chain()
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        copied_profile = VerifierProfileV2.from_dict(active.profile.to_dict())
        self.assertEqual(copied_profile, active.profile)
        self.assertIsNot(copied_profile, active.profile)
        object.__setattr__(active, "profile", copied_profile)
        with self.assertRaisesRegex(VerifierAuthorityError, "profile identity was mutated"):
            require_resolver_issued_active_verifier(active)

    def test_approval_record_cannot_self_authorize(self) -> None:
        chain = self.make_chain()
        with self.assertRaisesRegex(
            VerifierAuthorityError, "complete authority state"
        ):
            self.resolver(chain, trust_approval=False).resolve_for_issuance(
                chain[3].activation_digest, **self.resolve_keywords(chain)
            )

    def test_activation_record_cannot_self_enable(self) -> None:
        chain = self.make_chain()
        with self.assertRaisesRegex(
            VerifierAuthorityError, "complete authority state"
        ):
            self.resolver(chain, enable_activation=False).resolve_for_issuance(
                chain[3].activation_digest, **self.resolve_keywords(chain)
            )

    def test_missing_exact_deployment_review_fails_closed(self) -> None:
        chain = self.make_chain()
        store = make_authority_state_store_v2(
            approvals=(chain[2].approval_digest,),
            enabled=(chain[3].activation_digest,),
            label=f"missing-review:{self.id()}",
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(chain[0],),
            deployment_reviews=(),
            qualifications=(chain[1],),
            approvals=(chain[2],),
            activations=(chain[3],),
            authority_state_store=store,
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "review.*unavailable"):
            resolver.resolve_for_issuance(
                chain[3].activation_digest, **self.resolve_keywords(chain)
            )

    def test_qualification_cannot_substitute_reviewed_candidate_or_archive(self) -> None:
        original = self.make_chain()
        for field in (
            "candidate_digest",
            "qualification_archive_digest",
            "qualification_archive_manifest_digest",
            "qualification_report_digest",
            "operational_corpus_digest",
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
            "operational_validator_checker_identity_digests",
            "reproduction_only_checker_identity_digests",
            "runtime_closure_digest",
        ):
            with self.subTest(field=field):
                substituted_value: object = _digest(f"substituted-{field}")
                if field.endswith("checker_identity_digests"):
                    substituted_value = (substituted_value,)
                qualification = replace(
                    original[1],
                    qualification_digest="",
                    **{field: substituted_value},
                ).with_digest()
                approval = self.make_approval(original[0], qualification)
                activation = self.make_activation(
                    original[0], qualification, approval
                )
                chain = original[0], qualification, approval, activation
                with self.assertRaisesRegex(VerifierAuthorityError, field):
                    self.resolver(chain).resolve_for_issuance(
                        activation.activation_digest,
                        **self.resolve_keywords(chain),
                    )

    def test_authority_decision_roles_must_be_pairwise_distinct(self) -> None:
        original = self.make_chain()
        review = self.deployment_reviews[original[1].deployment_review_digest]
        cases = (
            ("reviewer-qualifier", review.reviewed_by, None, None),
            ("reviewer-approver", None, review.reviewed_by, None),
            ("reviewer-activator", None, None, review.reviewed_by),
            (
                "qualifier-approver",
                None,
                original[1].qualified_by,
                None,
            ),
            (
                "qualifier-activator",
                None,
                None,
                original[1].qualified_by,
            ),
            ("approver-activator", None, None, original[2].approved_by),
        )
        for label, qualified_by, approved_by, activated_by in cases:
            with self.subTest(pair=label):
                qualification = original[1]
                if qualified_by is not None:
                    qualification = replace(
                        qualification,
                        qualification_digest="",
                        qualified_by=qualified_by,
                    ).with_digest()
                approval = self.make_approval(original[0], qualification)
                if approved_by is not None:
                    approval = replace(
                        approval,
                        approval_digest="",
                        approved_by=approved_by,
                    ).with_digest()
                activation = self.make_activation(
                    original[0], qualification, approval
                )
                if activated_by is not None:
                    activation = replace(
                        activation,
                        activation_digest="",
                        activated_by=activated_by,
                    ).with_digest()
                chain = original[0], qualification, approval, activation
                with self.assertRaisesRegex(
                    VerifierAuthorityError, "roles must be pairwise distinct"
                ):
                    self.resolver(chain).resolve_for_issuance(
                        activation.activation_digest,
                        **self.resolve_keywords(chain),
                    )

    def test_four_distinct_authority_decision_roles_resolve(self) -> None:
        chain = self.make_chain()
        review = self.deployment_reviews[chain[1].deployment_review_digest]
        self.assertEqual(
            len(
                {
                    review.reviewed_by,
                    chain[1].qualified_by,
                    chain[2].approved_by,
                    chain[3].activated_by,
                }
            ),
            4,
        )
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest,
            **self.resolve_keywords(chain),
        )
        self.assertEqual(active.activation, chain[3])

    def test_issued_context_seals_deployment_review_identity(self) -> None:
        chain = self.make_chain()
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        copied = type(active.deployment_review).from_dict(
            active.deployment_review.to_dict()
        )
        object.__setattr__(active, "deployment_review", copied)
        with self.assertRaisesRegex(
            VerifierAuthorityError, "deployment_review identity was mutated"
        ):
            require_resolver_issued_active_verifier(active)

    def test_multiple_exact_deployment_reviews_remain_independently_selectable(self) -> None:
        first = self.make_chain()
        second_review = make_reviewed_native_deployment_v2(
            candidate=self.candidate,
            capability_report_digest=_digest("second-capability-report"),
            qualification_suite_digest=_digest("second-qualification-suite"),
            evidence_digests=(_digest("second-qualification-evidence"),),
            label="second-deployment",
            reviewed_by="second-independent-reviewer",
            reviewed_at="2026-08-27T09:00:00Z",
        )
        second_qualification = make_qualification_for_review_v2(
            second_review,
            qualified_by="second-qualification-service",
            qualified_at="2026-08-27T10:00:00Z",
        )
        second_approval = self.make_approval(first[0], second_qualification)
        second_activation = self.make_activation(
            first[0], second_qualification, second_approval
        )
        store = make_authority_state_store_v2(
            approvals=tuple(
                sorted((first[2].approval_digest, second_approval.approval_digest))
            ),
            enabled=tuple(
                sorted(
                    (first[3].activation_digest, second_activation.activation_digest)
                )
            ),
            label=f"multiple-deployments:{self.id()}",
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(first[0],),
            deployment_reviews=(
                self.deployment_reviews[first[1].deployment_review_digest],
                second_review,
            ),
            qualifications=(first[1], second_qualification),
            approvals=(first[2], second_approval),
            activations=(first[3], second_activation),
            authority_state_store=store,
        )
        second_chain = (
            first[0],
            second_qualification,
            second_approval,
            second_activation,
        )
        active = resolver.resolve_for_issuance(
            second_activation.activation_digest,
            **self.resolve_keywords(second_chain),
        )
        self.assertEqual(active.deployment_review, second_review)

    def test_redigested_activation_mutation_is_not_enabled(self) -> None:
        chain = self.make_chain()
        substituted = replace(
            chain[3],
            run_configuration_digest=_digest("hostile-run-config"),
        ).with_digest()
        store = make_authority_state_store_v2(
            approvals=(chain[2].approval_digest,),
            enabled=(chain[3].activation_digest,),
            label=f"redigested-activation:{self.id()}",
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(chain[0],),
            deployment_reviews=(
                self.deployment_reviews[chain[1].deployment_review_digest],
            ),
            qualifications=(chain[1],),
            approvals=(chain[2],),
            activations=(chain[3], substituted),
            authority_state_store=store,
        )
        with self.assertRaisesRegex(
            VerifierAuthorityError, "complete authority state"
        ):
            resolver.resolve_for_issuance(
                substituted.activation_digest, **self.resolve_keywords(chain)
            )

    def test_scope_substitution_fails(self) -> None:
        chain = self.make_chain()
        keywords = self.resolve_keywords(chain)
        keywords["certification_scope_digest"] = _digest("different-scope")
        with self.assertRaisesRegex(VerifierAuthorityError, "requested certification"):
            self.resolver(chain).resolve_for_issuance(
                chain[3].activation_digest, **keywords
            )

    def test_platform_architecture_backend_and_configuration_substitution_fail(self) -> None:
        chain = self.make_chain()
        substitutions = {
            "operating_system": VerifierOperatingSystem.DARWIN,
            "architecture": "aarch64",
            "isolation_backend": "darwin-seatbelt/2",
            "deployment_configuration_digest": _digest("other-deployment"),
            "environment_manifest_digest": _digest("other-environment"),
            "run_configuration_digest": _digest("other-run"),
        }
        for field, value in substitutions.items():
            with self.subTest(field=field):
                keywords = self.resolve_keywords(chain)
                keywords[field] = value
                with self.assertRaisesRegex(VerifierAuthorityError, field):
                    self.resolver(chain).resolve_for_issuance(
                        chain[3].activation_digest, **keywords
                    )

    def test_active_context_rechecks_execution_substitution(self) -> None:
        chain = self.make_chain()
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "run_configuration"):
            active.require_execution_binding(
                operating_system=chain[0].operating_system,
                architecture=chain[0].architecture,
                isolation_backend=chain[0].isolation_backend,
                deployment_configuration_digest=(
                    chain[1].deployment_configuration_digest
                ),
                environment_manifest_digest=chain[1].environment_manifest_digest,
                run_configuration_digest=_digest("substitute"),
            )

    def test_missing_qualified_capability_fails_closed(self) -> None:
        profile = self.make_profile()
        qualification = self.make_qualification(
            profile, verified_capabilities=profile.required_capabilities[1:]
        )
        approval = self.make_approval(profile, qualification)
        activation = self.make_activation(profile, qualification, approval)
        chain = profile, qualification, approval, activation
        with self.assertRaisesRegex(
            VerifierAuthorityError, "qualification.verified_capabilities"
        ):
            self.resolver(chain).resolve_for_issuance(
                activation.activation_digest, **self.resolve_keywords(chain)
            )

    def test_baseline_cannot_satisfy_high_assurance(self) -> None:
        baseline = self.make_chain()
        with self.assertRaisesRegex(
            VerifierAuthorityError, "does not satisfy the high-assurance"
        ):
            self.resolver(baseline).resolve_for_issuance(
                baseline[3].activation_digest,
                **self.resolve_keywords(
                    baseline, minimum_tier=VerifierAssuranceTier.HIGH_ASSURANCE
                ),
            )
        # High-assurance remains a supported authority/profile tier, but the
        # current exact deployment candidate composers intentionally issue only
        # baseline candidates.  A high-assurance chain therefore needs a future
        # exact candidate/review rather than a synthetic upgrade of this one.
        high = self.make_profile(tier=VerifierAssuranceTier.HIGH_ASSURANCE)
        self.assertEqual(high.assurance_tier, VerifierAssuranceTier.HIGH_ASSURANCE)

    def test_cross_platform_chain_substitution_fails(self) -> None:
        linux_profile, qualification, approval, activation = self.make_chain()
        hostile_qualification = replace(
            qualification,
            qualification_digest="",
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
            isolation_backend="darwin-seatbelt/2",
        ).with_digest()
        hostile_approval = replace(
            approval,
            approval_digest="",
            profile_digest=linux_profile.profile_digest,
            qualification_digest=hostile_qualification.qualification_digest,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
            isolation_backend="darwin-seatbelt/2",
        ).with_digest()
        hostile_activation = replace(
            activation,
            activation_digest="",
            profile_digest=linux_profile.profile_digest,
            qualification_digest=hostile_qualification.qualification_digest,
            approval_digest=hostile_approval.approval_digest,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture="arm64",
            isolation_backend="darwin-seatbelt/2",
        ).with_digest()
        store = make_authority_state_store_v2(
            approvals=(hostile_approval.approval_digest,),
            enabled=(hostile_activation.activation_digest,),
            label=f"cross-platform:{self.id()}",
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(linux_profile,),
            deployment_reviews=(
                self.deployment_reviews[qualification.deployment_review_digest],
            ),
            qualifications=(hostile_qualification,),
            approvals=(hostile_approval,),
            activations=(hostile_activation,),
            authority_state_store=store,
        )
        keywords = self.resolve_keywords(
            (linux_profile, hostile_qualification, hostile_approval, hostile_activation)
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "operating_system"):
            resolver.resolve_for_issuance(
                hostile_activation.activation_digest, **keywords
            )

    def test_same_logical_profile_cannot_name_multiple_platform_profiles(self) -> None:
        linux = self.make_profile(profile_id="portable-verifier")
        darwin = self.make_profile(
            operating_system=VerifierOperatingSystem.DARWIN,
            profile_id="portable-verifier",
        )
        with self.assertRaisesRegex(
            VerifierAuthorityError, "cannot substitute multiple platform"
        ):
            store = make_authority_state_store_v2(
                approvals=(),
                enabled=(),
                label=f"logical-profile:{self.id()}",
            )
            VerifierAuthorityResolverV2(
                profiles=(linux, darwin),
                deployment_reviews=(),
                qualifications=(),
                approvals=(),
                activations=(),
                authority_state_store=store,
            )

    def test_live_capability_is_pending_claimed_finalized_and_one_shot(self) -> None:
        chain = self.make_chain()
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)
        self.assertIs(claim_resolver_issued_live_active_verifier(active), active)
        with self.assertRaisesRegex(VerifierAuthorityError, "already claimed"):
            claim_resolver_issued_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)
        self.assertIs(finalize_claimed_live_active_verifier(active), active)
        self.assertIs(require_resolver_issued_active_verifier(active), active)
        with self.assertRaisesRegex(VerifierAuthorityError, "already claimed"):
            claim_resolver_issued_live_active_verifier(active)

    def test_failed_live_finalization_irreversibly_spends_capability(self) -> None:
        chain = self.make_chain()
        writer = ExternalAuthorityStateWriterV2(f"deactivation:{self.id()}")
        resolver = self.resolver(chain, authority_writer=writer)
        active = resolver.resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        claim_resolver_issued_live_active_verifier(active)
        writer.advance(
            self.authority_state_store,
            approvals=(chain[2].approval_digest,),
            enabled=(),
            ever_enabled=(chain[3].activation_digest,),
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "complete authority state"):
            finalize_claimed_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "already claimed"):
            claim_resolver_issued_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "only one claimed"):
            finalize_claimed_live_active_verifier(active)

    def test_explicit_runtime_failure_burns_claimed_capability(self) -> None:
        chain = self.make_chain()
        active = self.resolver(chain).resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        claim_resolver_issued_live_active_verifier(active)
        spend_claimed_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "already claimed"):
            claim_resolver_issued_live_active_verifier(active)

    def test_historical_capability_uses_ever_enabled_state_and_is_reusable(self) -> None:
        chain = self.make_chain()
        writer = ExternalAuthorityStateWriterV2(f"historical:{self.id()}")
        resolver = self.resolver(chain, authority_writer=writer)
        writer.advance(
            self.authority_state_store,
            approvals=(chain[2].approval_digest,),
            enabled=(),
            ever_enabled=(chain[3].activation_digest,),
        )
        historical = resolver.resolve_historical(
            chain[3].activation_digest,
            evidence_issued_at="2026-08-27T13:00:00Z",
            **self.resolve_keywords(chain),
        )
        self.assertTrue(historical.historical_resolution)
        self.assertIs(require_resolver_issued_active_verifier(historical), historical)
        self.assertIs(require_resolver_issued_active_verifier(historical), historical)
        with self.assertRaisesRegex(VerifierAuthorityError, "historical"):
            claim_resolver_issued_live_active_verifier(historical)


class VerifierAuthorityV2TimeAndRevocationTests(VerifierAuthorityV2Fixture):
    def test_live_issuance_has_no_caller_controlled_timestamp(self) -> None:
        chain = self.make_chain()
        with self.assertRaisesRegex(TypeError, "issued_at"):
            self.resolver(chain).resolve_for_issuance(
                chain[3].activation_digest,
                issued_at="2026-08-27T13:00:00Z",
                **self.resolve_keywords(chain),
            )

    def test_internal_issuance_time_must_follow_activation_and_precede_expiry(self) -> None:
        chain = self.make_chain()
        for value in (
            datetime(2026, 8, 27, 11, 59, 59, tzinfo=timezone.utc),
            datetime(2026, 9, 27, 11, 0, 0, tzinfo=timezone.utc),
        ):
            with self.subTest(observed_at=value), mock.patch.object(
                authority_state, "_utc_now", return_value=value
            ):
                resolver = self.resolver(
                    chain,
                    authority_observed_at=value,
                )
                with self.assertRaisesRegex(
                    VerifierAuthorityError, "before activation or at/after"
                ):
                    resolver.resolve_for_issuance(
                        chain[3].activation_digest, **self.resolve_keywords(chain)
                    )

    def test_historical_evidence_does_not_expire_with_ambient_time(self) -> None:
        chain = self.make_chain()
        keywords = self.resolve_keywords(chain)
        active = self.resolver(chain).resolve_historical(
            chain[3].activation_digest,
            evidence_issued_at="2026-08-27T13:00:00Z",
            **keywords,
        )
        self.assertTrue(active.historical_resolution)
        self.assertEqual(active.authority_timestamp, "2026-08-27T13:00:00Z")

    def test_historical_evidence_issued_after_expiry_fails(self) -> None:
        chain = self.make_chain()
        keywords = self.resolve_keywords(chain)
        with self.assertRaisesRegex(VerifierAuthorityError, "at/after approval expiry"):
            self.resolver(chain).resolve_historical(
                chain[3].activation_digest,
                evidence_issued_at="2026-09-27T11:00:00Z",
                **keywords,
            )

    def make_revocation(
        self,
        chain: tuple[
            VerifierProfileV2,
            VerifierQualificationV2,
            VerifierApprovalV2,
            VerifierActivationV2,
        ],
        *,
        retroactive: bool = False,
    ) -> VerifierRevocationV2:
        return VerifierRevocationV2(
            approval_digest=chain[2].approval_digest,
            activation_digest=chain[3].activation_digest,
            reason="qualification invalidated by retained recovery evidence",
            revoked_by="proofgraph-owner",
            revoked_at="2026-08-28T00:00:00Z",
            effective_at=(
                "2026-08-27T12:30:00Z"
                if retroactive
                else "2026-08-28T00:00:00Z"
            ),
            retroactive=retroactive,
        ).with_digest()

    def historical_keywords(
        self,
        chain: tuple[
            VerifierProfileV2,
            VerifierQualificationV2,
            VerifierApprovalV2,
            VerifierActivationV2,
        ],
    ) -> dict[str, object]:
        return self.resolve_keywords(chain)

    def test_untrusted_revocation_record_has_no_authority_effect(self) -> None:
        chain = self.make_chain()
        revocation = self.make_revocation(chain)
        active = self.resolver(
            chain, revocations=(revocation,)
        ).resolve_historical(
            chain[3].activation_digest,
            evidence_issued_at="2026-08-29T00:00:00Z",
            **self.historical_keywords(chain),
        )
        self.assertEqual(active.activation, chain[3])

    def test_trusted_revocation_record_must_be_materialized(self) -> None:
        chain = self.make_chain()
        revocation = self.make_revocation(chain)
        with self.assertRaisesRegex(
            VerifierAuthorityError, "trusted revocation record is unavailable"
        ):
            self.resolver(
                chain,
                revocations=(),
                trusted_revocations=(revocation.revocation_digest,),
            )

    def test_nonretroactive_revocation_preserves_prior_evidence(self) -> None:
        chain = self.make_chain()
        revocation = self.make_revocation(chain)
        resolver = self.resolver(
            chain,
            revocations=(revocation,),
            trusted_revocations=(revocation.revocation_digest,),
        )
        resolver.resolve_historical(
            chain[3].activation_digest,
            evidence_issued_at="2026-08-27T13:00:00Z",
            **self.historical_keywords(chain),
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "explicitly revoked"):
            resolver.resolve_historical(
                chain[3].activation_digest,
                evidence_issued_at="2026-08-29T00:00:00Z",
                **self.historical_keywords(chain),
            )

    def test_explicit_retroactive_revocation_invalidates_prior_evidence(self) -> None:
        chain = self.make_chain()
        revocation = self.make_revocation(chain, retroactive=True)
        resolver = self.resolver(
            chain,
            revocations=(revocation,),
            trusted_revocations=(revocation.revocation_digest,),
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "explicitly revoked"):
            resolver.resolve_historical(
                chain[3].activation_digest,
                evidence_issued_at="2026-08-27T13:00:00Z",
                **self.historical_keywords(chain),
            )

    def test_revocation_added_during_execution_blocks_live_finalization(self) -> None:
        chain = self.make_chain()
        revocation = self.make_revocation(chain)
        writer = ExternalAuthorityStateWriterV2(f"live-revocation:{self.id()}")
        resolver = self.resolver(
            chain,
            revocations=(revocation,),
            authority_writer=writer,
        )
        active = resolver.resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        claim_resolver_issued_live_active_verifier(active)
        writer.advance(
            self.authority_state_store,
            approvals=(chain[2].approval_digest,),
            enabled=(chain[3].activation_digest,),
            ever_enabled=(chain[3].activation_digest,),
            revocations=(revocation.revocation_digest,),
        )
        with self.assertRaisesRegex(VerifierAuthorityError, "explicitly revoked"):
            finalize_claimed_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)

    def test_approval_expiry_during_execution_blocks_live_finalization(self) -> None:
        chain = self.make_chain()
        before_expiry = datetime(2026, 9, 27, 10, 59, 59, tzinfo=timezone.utc)
        at_expiry = datetime(2026, 9, 27, 11, 0, 0, tzinfo=timezone.utc)
        resolver = self.resolver(chain, authority_observed_at=before_expiry)
        with mock.patch.object(
            authority_state,
            "_utc_now",
            side_effect=(before_expiry, at_expiry),
        ):
            active = resolver.resolve_for_issuance(
                chain[3].activation_digest, **self.resolve_keywords(chain)
            )
            claim_resolver_issued_live_active_verifier(active)
            with self.assertRaisesRegex(
                VerifierAuthorityError, "at/after approval expiry"
            ):
                finalize_claimed_live_active_verifier(active)
        with self.assertRaisesRegex(VerifierAuthorityError, "not finalized"):
            require_resolver_issued_active_verifier(active)

    def test_state_transition_after_finalization_is_ordered_after_evidence(self) -> None:
        chain = self.make_chain()
        writer = ExternalAuthorityStateWriterV2(f"linearization:{self.id()}")
        resolver = self.resolver(chain, authority_writer=writer)
        active = resolver.resolve_for_issuance(
            chain[3].activation_digest, **self.resolve_keywords(chain)
        )
        self.finalize_live(active)
        retained_timestamp = active.authority_timestamp
        writer.advance(
            self.authority_state_store,
            approvals=(chain[2].approval_digest,),
            enabled=(),
            ever_enabled=(chain[3].activation_digest,),
        )
        self.assertIs(require_resolver_issued_active_verifier(active), active)
        self.assertEqual(active.authority_timestamp, retained_timestamp)


if __name__ == "__main__":
    unittest.main()
