from __future__ import annotations

from datetime import datetime, timezone
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.verification_authority import (
    VerifierAssuranceTier,
    VerifierAuthorityError,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
)
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
)
from proofgraph.verification_authority_ingestion_v2 import (
    assemble_verifier_authority_resolver_v2,
)
from proofgraph.verification_runtime_v2 import VerifierRunConfigurationV2
from tests import test_verification_native_darwin_deployment_v2 as deployment_fixtures
from tests.verification_authority_state_v2_fixtures import (
    ExternalAuthorityStateWriterV3,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class NativeDarwinAuthorityV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fixture_type = deployment_fixtures.NativeDarwinDeploymentV2Tests
        fixture_type.setUpClass()
        cls.review = fixture_type.review
        cls.profile = cls.review.candidate.profile
        cls.run_configuration = VerifierRunConfigurationV2(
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
        cls.approval = issue_verifier_approval_v3(
            cls.review,
            cls.run_configuration,
            certification_scope_digest=_digest("native-darwin-authority-scope"),
            approved_by="proofgraph-owner",
            approved_at="2026-08-29T13:00:00Z",
            valid_from="2026-08-29T13:00:00Z",
            valid_until="2030-01-01T00:00:00Z",
        )

    def setUp(self) -> None:
        # Keep the test independent of the wall clock while placing the
        # authenticated transition inside the approval's validity interval.
        now = datetime(2026, 8, 29, 13, 1, 1, tzinfo=timezone.utc)
        self.writer = ExternalAuthorityStateWriterV3(self.id())
        self.store = self.writer.new_store(
            enabled=(self.approval.approval_digest,),
            observed_at=now,
        )

    def _keywords(self) -> dict[str, object]:
        return {
            "minimum_assurance_tier": VerifierAssuranceTier.BASELINE,
            "certification_scope_digest": self.approval.certification_scope_digest,
            "operating_system": VerifierOperatingSystem.DARWIN,
            "architecture": self.profile.architecture,
            "isolation_backend": self.profile.isolation_backend,
            "deployment_configuration_digest": (
                self.review.deployment_configuration_digest
            ),
            "environment_manifest_digest": self.review.environment_manifest_digest,
            "run_configuration_digest": self.run_configuration.digest,
        }

    def test_review_can_enter_the_same_approval_and_state_lifecycle(self) -> None:
        resolver = VerifierAuthorityResolverV2(
            profiles=(self.profile,),
            deployment_reviews=(self.review,),
            approvals=(self.approval,),
            authority_state_store=self.store,
        )
        enabled_at = self.store.current_state.approval_lifecycles[0].enabled_at
        active = resolver.resolve_historical(
            self.approval.approval_digest,
            evidence_issued_at=enabled_at,
            **self._keywords(),
        )
        self.assertIs(active.deployment_review, self.review)
        self.assertIs(active.profile, self.profile)
        self.assertEqual(active.profile.operating_system, VerifierOperatingSystem.DARWIN)

    def test_ingestion_assembles_the_exact_native_darwin_review_generation(self) -> None:
        resolver = assemble_verifier_authority_resolver_v2(
            records=(self.profile, self.approval),
            deployment_reviews=(self.review,),
            authority_state_store=self.store,
        )
        enabled_at = self.store.current_state.approval_lifecycles[0].enabled_at
        active = resolver.resolve_historical(
            self.approval.approval_digest,
            evidence_issued_at=enabled_at,
            **self._keywords(),
        )
        self.assertEqual(
            active.deployment_review.deployment_review_digest,
            self.review.deployment_review_digest,
        )

    def test_native_darwin_baseline_cannot_satisfy_high_assurance(self) -> None:
        resolver = VerifierAuthorityResolverV2(
            profiles=(self.profile,),
            deployment_reviews=(self.review,),
            approvals=(self.approval,),
            authority_state_store=self.store,
        )
        keywords = self._keywords()
        keywords["minimum_assurance_tier"] = VerifierAssuranceTier.HIGH_ASSURANCE
        with self.assertRaisesRegex(VerifierAuthorityError, "high-assurance"):
            resolver.resolve_historical(
                self.approval.approval_digest,
                evidence_issued_at=(
                    self.store.current_state.approval_lifecycles[0].enabled_at
                ),
                **keywords,
            )


if __name__ == "__main__":
    unittest.main()
