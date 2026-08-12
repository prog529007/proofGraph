from __future__ import annotations

import json
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.models import (
    AuditStatus,
    CampaignOutcome,
    ClaimStatus,
    ReproductionLevel,
    ScopeRef,
    TrustClassification,
)
from proofgraph.report import CampaignDossier, ClaimAssessment, JsonReporter, MarkdownReporter


def digest(label: str) -> str:
    return sha256_digest(label.encode())


def assessment(label: str, status: ClaimStatus) -> ClaimAssessment:
    return ClaimAssessment(
        claim_digest=digest(label),
        logical_scope=ScopeRef(
            domain_pack_and_version="synthetic@1",
            normalized_scope_digest=digest(f"scope:{label}"),
            scope_payload={"name": label},
        ),
        acceptance_policy_digest=digest("policy"),
        status=status,
        trust_classification=(
            TrustClassification.UNVERIFIED
            if status is ClaimStatus.UNRESOLVED
            else TrustClassification.LEAN_KERNEL_VERIFIED
        ),
        audit_status=(
            AuditStatus.UNAUDITED
            if status is ClaimStatus.UNRESOLVED
            else AuditStatus.AUDITED
        ),
        reproduction_levels=(
            ()
            if status is ClaimStatus.UNRESOLVED
            else (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            )
        ),
        eligible_closure_digest=(
            None if status is ClaimStatus.UNRESOLVED else digest(f"closure:{label}")
        ),
    )


class ReportTests(unittest.TestCase):
    def test_closed_root_takes_precedence_and_dimensions_remain_separate(self) -> None:
        root = assessment("root", ClaimStatus.PROVED)
        dossier = CampaignDossier(
            campaign_spec_digest=digest("campaign"),
            problem_version="synthetic@1",
            root=root,
            accepted_descendants=(),
            reportable_descendant_digests=(),
            outcome=CampaignOutcome.PROVED,
            remaining_frontier=(),
            blockers=(),
            resource_usage={"attempts": 2},
            generated_at="2026-08-11T00:00:00Z",
        ).with_digest()
        encoded = json.loads(JsonReporter().render(dossier))
        self.assertEqual(encoded["root"]["status"], "proved")
        self.assertEqual(encoded["root"]["trust_classification"], "lean_kernel_verified")
        markdown = MarkdownReporter().render(dossier).decode()
        self.assertIn("Root claim status: `proved`", markdown)
        self.assertIn(dossier.digest, markdown)

    def test_partial_does_not_change_root_status(self) -> None:
        root = assessment("root", ClaimStatus.UNRESOLVED)
        child = assessment("child", ClaimStatus.PROVED)
        dossier = CampaignDossier(
            campaign_spec_digest=digest("campaign"),
            problem_version="synthetic@1",
            root=root,
            accepted_descendants=(child,),
            reportable_descendant_digests=(child.claim_digest,),
            outcome=CampaignOutcome.PARTIAL,
            remaining_frontier=(root.claim_digest,),
            blockers=("stable range remains open",),
            resource_usage={},
            generated_at="2026-08-11T00:00:00Z",
        ).with_digest()
        self.assertEqual(dossier.root.status, ClaimStatus.UNRESOLVED)

    def test_wrong_outcome_and_unbacked_closed_claim_fail(self) -> None:
        with self.assertRaises(ValueError):
            ClaimAssessment(
                claim_digest=digest("root"),
                logical_scope=assessment("x", ClaimStatus.UNRESOLVED).logical_scope,
                acceptance_policy_digest=digest("policy"),
                status=ClaimStatus.PROVED,
                trust_classification=TrustClassification.UNVERIFIED,
                audit_status=AuditStatus.UNAUDITED,
                reproduction_levels=(),
            )
        root = assessment("root", ClaimStatus.UNRESOLVED)
        with self.assertRaises(ValueError):
            CampaignDossier(
                campaign_spec_digest=digest("campaign"),
                problem_version="synthetic@1",
                root=root,
                accepted_descendants=(),
                reportable_descendant_digests=(),
                outcome=CampaignOutcome.PROVED,
                remaining_frontier=(),
                blockers=(),
                resource_usage={},
                generated_at="2026-08-11T00:00:00Z",
            )


if __name__ == "__main__":
    unittest.main()

