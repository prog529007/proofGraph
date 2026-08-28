from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import sha256_digest
from proofgraph.verification_authority_controller_v2 import (
    VerificationAuthorityControllerV2Error,
    author_verifier_authority_state_genesis_v2,
    author_verifier_authority_state_successor_v2,
    issue_verifier_activation_v2,
    issue_verifier_approval_v2,
    issue_verifier_qualification_v2,
    issue_verifier_revocation_v2,
)
from proofgraph.verification_authority_state_v2 import (
    TrustedVerifierAuthorityStateV2,
    VerificationAuthorityStateV2Error,
    parse_verifier_authority_state_checkpoint_v2,
    parse_verifier_authority_state_snapshot_v2,
    verify_verifier_authority_state_v2,
)
from proofgraph.verification_runtime_v2 import VerifierRunConfigurationV2
from tests.verification_deployment_review_v2_fixtures import (
    make_fixture_native_candidate_v2,
    make_reviewed_native_deployment_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class VerificationAuthorityControllerV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        candidate = make_fixture_native_candidate_v2(
            operational_case_namespace=f"authority-controller:{self.id()}",
        )
        self.review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=_digest("controller-capability-report"),
            qualification_suite_digest=_digest("controller-qualification-suite"),
            evidence_digests=(_digest("controller-evidence"),),
            label=f"authority-controller:{self.id()}",
            reviewed_by="deployment-reviewer",
            reviewed_at="2026-08-27T09:00:00Z",
        )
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

    def _chain(self):
        qualification = issue_verifier_qualification_v2(
            self.review,
            qualified_by="qualification-issuer",
            qualified_at="2026-08-27T10:00:00Z",
        )
        approval = issue_verifier_approval_v2(
            self.review,
            qualification,
            certification_scope_digest=_digest("controller-scope"),
            approved_by="approval-certifier",
            approved_at="2026-08-27T11:00:00Z",
            valid_from="2026-08-27T11:00:00Z",
            valid_until="2026-09-27T11:00:00Z",
        )
        activation = issue_verifier_activation_v2(
            self.review,
            qualification,
            approval,
            self.run,
            activated_by="deployment-activator",
            activated_at="2026-08-27T12:00:00Z",
        )
        return qualification, approval, activation

    def test_records_derive_the_complete_chain_without_enabling_it(self) -> None:
        qualification, approval, activation = self._chain()
        revocation = issue_verifier_revocation_v2(
            self.review,
            qualification,
            approval,
            activation=activation,
            reason="operator-requested emergency stop",
            revoked_by="incident-controller",
            revoked_at="2026-08-27T13:00:00Z",
            effective_at="2026-08-27T13:00:00Z",
        )

        self.assertEqual(
            qualification.deployment_review_digest,
            self.review.deployment_review_digest,
        )
        self.assertEqual(approval.profile_digest, self.review.profile_digest)
        self.assertEqual(
            approval.qualification_digest,
            qualification.qualification_digest,
        )
        self.assertEqual(
            activation.deployment_configuration_digest,
            qualification.deployment_configuration_digest,
        )
        self.assertEqual(
            activation.environment_manifest_digest,
            qualification.environment_manifest_digest,
        )
        self.assertEqual(activation.run_configuration_digest, self.run.digest)
        self.assertEqual(revocation.approval_digest, approval.approval_digest)
        self.assertEqual(
            revocation.activation_digest,
            activation.activation_digest,
        )

    def test_every_decision_role_is_separate(self) -> None:
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_qualification_v2(
                self.review,
                qualified_by=self.review.reviewed_by,
                qualified_at="2026-08-27T10:00:00Z",
            )

        qualification = issue_verifier_qualification_v2(
            self.review,
            qualified_by="qualification-issuer",
            qualified_at="2026-08-27T10:00:00Z",
        )
        for duplicate in (self.review.reviewed_by, qualification.qualified_by):
            with self.subTest(approver=duplicate):
                with self.assertRaises(VerificationAuthorityControllerV2Error):
                    issue_verifier_approval_v2(
                        self.review,
                        qualification,
                        certification_scope_digest=_digest("controller-scope"),
                        approved_by=duplicate,
                        approved_at="2026-08-27T11:00:00Z",
                        valid_from="2026-08-27T11:00:00Z",
                        valid_until="2026-09-27T11:00:00Z",
                    )

        approval = issue_verifier_approval_v2(
            self.review,
            qualification,
            certification_scope_digest=_digest("controller-scope"),
            approved_by="approval-certifier",
            approved_at="2026-08-27T11:00:00Z",
            valid_from="2026-08-27T11:00:00Z",
            valid_until="2026-09-27T11:00:00Z",
        )
        for duplicate in (
            self.review.reviewed_by,
            qualification.qualified_by,
            approval.approved_by,
        ):
            with self.subTest(activator=duplicate):
                with self.assertRaises(VerificationAuthorityControllerV2Error):
                    issue_verifier_activation_v2(
                        self.review,
                        qualification,
                        approval,
                        self.run,
                        activated_by=duplicate,
                        activated_at="2026-08-27T12:00:00Z",
                    )

    def test_controller_rejects_misbound_dependencies_and_mutated_run(self) -> None:
        qualification, approval, activation = self._chain()
        misbound_qualification = replace(
            qualification,
            qualification_digest="",
            environment_manifest_digest=_digest("substituted-environment"),
        ).with_digest()
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_approval_v2(
                self.review,
                misbound_qualification,
                certification_scope_digest=_digest("controller-scope"),
                approved_by="another-approval-certifier",
                approved_at="2026-08-27T11:00:00Z",
                valid_from="2026-08-27T11:00:00Z",
                valid_until="2026-09-27T11:00:00Z",
            )

        mutated_run = replace(self.run)
        object.__setattr__(mutated_run, "timeout_seconds", 0)
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_activation_v2(
                self.review,
                qualification,
                approval,
                mutated_run,
                activated_by="another-deployment-activator",
                activated_at="2026-08-27T12:00:00Z",
            )

        misbound_activation = replace(
            activation,
            activation_digest="",
            approval_digest=_digest("another-approval"),
        ).with_digest()
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_revocation_v2(
                self.review,
                qualification,
                approval,
                activation=misbound_activation,
                reason="must not cross authority chains",
                revoked_by="incident-controller",
                revoked_at="2026-08-27T13:00:00Z",
                effective_at="2026-08-27T13:00:00Z",
            )

    def test_controller_enforces_decision_chronology(self) -> None:
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_qualification_v2(
                self.review,
                qualified_by="qualification-issuer",
                qualified_at="2026-08-27T08:59:59Z",
            )
        qualification, approval, _activation = self._chain()
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_activation_v2(
                self.review,
                qualification,
                approval,
                self.run,
                activated_by="late-deployment-activator",
                activated_at=approval.valid_until,
            )

    def test_approval_wide_revocation_has_no_activation_digest(self) -> None:
        qualification, approval, _activation = self._chain()
        revocation = issue_verifier_revocation_v2(
            self.review,
            qualification,
            approval,
            activation=None,
            reason="approval withdrawn",
            revoked_by="incident-controller",
            revoked_at="2026-08-27T13:00:00Z",
            effective_at="2026-08-27T13:00:00Z",
        )
        self.assertIsNone(revocation.activation_digest)

    def test_genesis_and_successor_are_inert_canonical_bytes(self) -> None:
        _qualification, approval, activation = self._chain()
        key = b"proofgraph-controller-test-key:" + b"k" * 40
        authority_id = _digest("controller-authority").removeprefix("sha256:")
        snapshot_bytes, checkpoint_bytes = (
            author_verifier_authority_state_genesis_v2(
                authentication_key=key,
                authority_id=authority_id,
                issued_at="2026-08-27T12:00:00Z",
                valid_from="2026-08-27T12:00:00Z",
                valid_until="2026-08-27T18:00:00Z",
                trusted_approval_digests=(approval.approval_digest,),
                enabled_activation_digests=(activation.activation_digest,),
                ever_enabled_activation_digests=(activation.activation_digest,),
                trusted_revocation_digests=(),
            )
        )
        self.assertNotIn(key, snapshot_bytes)
        self.assertNotIn(key, checkpoint_bytes)
        snapshot = parse_verifier_authority_state_snapshot_v2(snapshot_bytes)
        self.assertNotIsInstance(snapshot, TrustedVerifierAuthorityStateV2)
        checkpoint = parse_verifier_authority_state_checkpoint_v2(
            checkpoint_bytes,
            authentication_key=key,
        )
        trusted = verify_verifier_authority_state_v2(
            snapshot_bytes,
            authentication_key=key,
            trusted_checkpoint=checkpoint,
        )
        self.assertEqual(trusted.sequence, 0)

        revocation = issue_verifier_revocation_v2(
            self.review,
            _qualification,
            approval,
            activation=activation,
            reason="deactivate after incident",
            revoked_by="incident-controller",
            revoked_at="2026-08-27T13:00:00Z",
            effective_at="2026-08-27T13:00:00Z",
        )
        next_snapshot_bytes, next_checkpoint_bytes = (
            author_verifier_authority_state_successor_v2(
                authentication_key=key,
                previous_snapshot_bytes=snapshot_bytes,
                previous_checkpoint_bytes=checkpoint_bytes,
                issued_at="2026-08-27T13:00:00Z",
                valid_from="2026-08-27T13:00:00Z",
                valid_until="2026-08-27T19:00:00Z",
                trusted_approval_digests=(approval.approval_digest,),
                enabled_activation_digests=(),
                ever_enabled_activation_digests=(activation.activation_digest,),
                trusted_revocation_digests=(revocation.revocation_digest,),
            )
        )
        successor = parse_verifier_authority_state_snapshot_v2(
            next_snapshot_bytes
        )
        self.assertEqual(successor.sequence, 1)
        self.assertEqual(successor.previous_snapshot_digest, snapshot.snapshot_digest)
        self.assertEqual(successor.enabled_activation_digests, ())
        self.assertEqual(
            successor.trusted_revocation_digests,
            (revocation.revocation_digest,),
        )
        parse_verifier_authority_state_checkpoint_v2(
            next_checkpoint_bytes,
            authentication_key=key,
        )

    def test_successor_rejects_removed_cumulative_membership(self) -> None:
        qualification, approval, activation = self._chain()
        revocation = issue_verifier_revocation_v2(
            self.review,
            qualification,
            approval,
            activation=activation,
            reason="retained revocation",
            revoked_by="incident-controller",
            revoked_at="2026-08-27T13:00:00Z",
            effective_at="2026-08-27T13:00:00Z",
        )
        key = b"proofgraph-controller-cumulative-key:" + b"z" * 40
        first = author_verifier_authority_state_genesis_v2(
            authentication_key=key,
            authority_id=_digest("cumulative-authority").removeprefix("sha256:"),
            issued_at="2026-08-27T13:00:00Z",
            valid_from="2026-08-27T13:00:00Z",
            valid_until="2026-08-27T19:00:00Z",
            trusted_approval_digests=(approval.approval_digest,),
            enabled_activation_digests=(activation.activation_digest,),
            ever_enabled_activation_digests=(activation.activation_digest,),
            trusted_revocation_digests=(revocation.revocation_digest,),
        )
        cases = (
            ((), (activation.activation_digest,), (revocation.revocation_digest,)),
            ((approval.approval_digest,), (), (revocation.revocation_digest,)),
            ((approval.approval_digest,), (activation.activation_digest,), ()),
        )
        for approvals, ever_enabled, revocations in cases:
            with self.subTest(
                approvals=approvals,
                ever_enabled=ever_enabled,
                revocations=revocations,
            ):
                with self.assertRaises(VerificationAuthorityStateV2Error):
                    author_verifier_authority_state_successor_v2(
                        authentication_key=key,
                        previous_snapshot_bytes=first[0],
                        previous_checkpoint_bytes=first[1],
                        issued_at="2026-08-27T14:00:00Z",
                        valid_from="2026-08-27T14:00:00Z",
                        valid_until="2026-08-27T20:00:00Z",
                        trusted_approval_digests=approvals,
                        enabled_activation_digests=(),
                        ever_enabled_activation_digests=ever_enabled,
                        trusted_revocation_digests=revocations,
                    )

    def test_successor_requires_exact_authenticated_predecessor(self) -> None:
        key = b"proofgraph-controller-predecessor-key:" + b"p" * 40
        empty = {
            "authentication_key": key,
            "issued_at": "2026-08-27T12:00:00Z",
            "valid_from": "2026-08-27T12:00:00Z",
            "valid_until": "2026-08-27T18:00:00Z",
            "trusted_approval_digests": (),
            "enabled_activation_digests": (),
            "ever_enabled_activation_digests": (),
            "trusted_revocation_digests": (),
        }
        left = author_verifier_authority_state_genesis_v2(
            authority_id=_digest("left-authority").removeprefix("sha256:"),
            **empty,
        )
        right = author_verifier_authority_state_genesis_v2(
            authority_id=_digest("right-authority").removeprefix("sha256:"),
            **empty,
        )
        with self.assertRaises(VerificationAuthorityStateV2Error):
            author_verifier_authority_state_successor_v2(
                authentication_key=key,
                previous_snapshot_bytes=left[0],
                previous_checkpoint_bytes=right[1],
                issued_at="2026-08-27T13:00:00Z",
                valid_from="2026-08-27T13:00:00Z",
                valid_until="2026-08-27T19:00:00Z",
                trusted_approval_digests=(),
                enabled_activation_digests=(),
                ever_enabled_activation_digests=(),
                trusted_revocation_digests=(),
            )


if __name__ == "__main__":
    unittest.main()
