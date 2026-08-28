from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import sha256_digest
from proofgraph.verification_authority_controller_v2 import (
    VerificationAuthorityControllerV2Error,
    author_verifier_authority_state_genesis_v3,
    author_verifier_authority_state_successor_v3,
    issue_verifier_approval_v3,
    issue_verifier_revocation_v3,
)
from proofgraph.verification_authority_state_v2 import (
    TrustedVerifierAuthorityStateV3,
    VerificationAuthorityStateV3Error,
    parse_verifier_authority_state_checkpoint_v3,
    parse_verifier_authority_state_snapshot_v3,
    verify_verifier_authority_state_v3,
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
            reviewed_by="authority-owner",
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

    def _approval(self):
        return issue_verifier_approval_v3(
            self.review,
            self.run,
            certification_scope_digest=_digest("controller-scope"),
            approved_by=self.review.reviewed_by,
            approved_at="2026-08-27T10:00:00Z",
            valid_from="2026-08-27T10:00:00Z",
            valid_until="2026-09-27T10:00:00Z",
        )

    def _revocation(self, approval):
        return issue_verifier_revocation_v3(
            self.review,
            approval,
            reason="operator-requested emergency stop",
            revoked_by=self.review.reviewed_by,
            revoked_at="2026-08-27T13:00:00Z",
            effective_at="2026-08-27T13:00:00Z",
        )

    def test_owner_approval_binds_review_scope_and_run_without_extra_stages(self) -> None:
        approval = self._approval()
        revocation = self._revocation(approval)

        self.assertEqual(approval.profile_digest, self.review.profile_digest)
        self.assertEqual(
            approval.deployment_review_digest,
            self.review.deployment_review_digest,
        )
        self.assertEqual(approval.run_configuration_digest, self.run.digest)
        self.assertEqual(approval.approved_by, self.review.reviewed_by)
        self.assertEqual(revocation.approval_digest, approval.approval_digest)
        self.assertNotIn("qualification_digest", approval.to_dict())
        self.assertNotIn("activation_digest", approval.to_dict())
        self.assertNotIn("activation_digest", revocation.to_dict())

    def test_controller_rejects_mutated_or_misbound_dependencies(self) -> None:
        approval = self._approval()
        mutated_run = replace(self.run)
        object.__setattr__(mutated_run, "timeout_seconds", 0)
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_approval_v3(
                self.review,
                mutated_run,
                certification_scope_digest=_digest("controller-scope"),
                approved_by="authority-owner",
                approved_at="2026-08-27T10:00:00Z",
                valid_from="2026-08-27T10:00:00Z",
                valid_until="2026-09-27T10:00:00Z",
            )

        misbound = replace(
            approval,
            approval_digest="",
            deployment_review_digest=_digest("another-deployment-review"),
        ).with_digest()
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            self._revocation(misbound)

    def test_controller_enforces_review_approval_revocation_chronology(self) -> None:
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_approval_v3(
                self.review,
                self.run,
                certification_scope_digest=_digest("controller-scope"),
                approved_by="authority-owner",
                approved_at="2026-08-27T08:00:00Z",
                valid_from="2026-08-27T08:00:00Z",
                valid_until="2026-09-27T08:00:00Z",
            )

        approval = self._approval()
        with self.assertRaises(VerificationAuthorityControllerV2Error):
            issue_verifier_revocation_v3(
                self.review,
                approval,
                reason="cannot predate approval",
                revoked_by="authority-owner",
                revoked_at="2026-08-27T09:59:59Z",
                effective_at="2026-08-27T09:59:59Z",
            )

    def test_genesis_and_successor_record_approval_lifecycle(self) -> None:
        approval = self._approval()
        key = b"proofgraph-controller-test-key:" + b"k" * 40
        authority_id = _digest("controller-authority").removeprefix("sha256:")
        snapshot_bytes, checkpoint_bytes = (
            author_verifier_authority_state_genesis_v3(
                authentication_key=key,
                authority_id=authority_id,
                issued_at="2026-08-27T12:00:00Z",
                valid_from="2026-08-27T12:00:00Z",
                valid_until="2026-08-27T18:00:00Z",
                enabled_approval_digests=(approval.approval_digest,),
                trusted_revocation_digests=(),
            )
        )
        self.assertNotIn(key, snapshot_bytes)
        self.assertNotIn(key, checkpoint_bytes)
        snapshot = parse_verifier_authority_state_snapshot_v3(snapshot_bytes)
        self.assertNotIsInstance(snapshot, TrustedVerifierAuthorityStateV3)
        checkpoint = parse_verifier_authority_state_checkpoint_v3(
            checkpoint_bytes,
            authentication_key=key,
        )
        trusted = verify_verifier_authority_state_v3(
            snapshot_bytes,
            authentication_key=key,
            trusted_checkpoint=checkpoint,
        )
        self.assertEqual(trusted.sequence, 0)
        self.assertEqual(trusted.enabled_approval_digests, (approval.approval_digest,))

        revocation = self._revocation(approval)
        next_snapshot_bytes, next_checkpoint_bytes = (
            author_verifier_authority_state_successor_v3(
                authentication_key=key,
                previous_snapshot_bytes=snapshot_bytes,
                previous_checkpoint_bytes=checkpoint_bytes,
                issued_at="2026-08-27T13:00:00Z",
                valid_from="2026-08-27T13:00:00Z",
                valid_until="2026-08-27T19:00:00Z",
                enabled_approval_digests=(),
                trusted_revocation_digests=(revocation.revocation_digest,),
            )
        )
        successor = parse_verifier_authority_state_snapshot_v3(next_snapshot_bytes)
        self.assertEqual(successor.sequence, 1)
        self.assertEqual(successor.previous_snapshot_digest, snapshot.snapshot_digest)
        self.assertEqual(successor.enabled_approval_digests, ())
        self.assertEqual(len(successor.approval_lifecycles), 1)
        lifecycle = successor.approval_lifecycles[0]
        self.assertEqual(lifecycle.approval_digest, approval.approval_digest)
        self.assertEqual(lifecycle.enabled_at, "2026-08-27T12:00:00Z")
        self.assertEqual(lifecycle.disabled_at, "2026-08-27T13:00:00Z")
        self.assertEqual(
            successor.trusted_revocation_digests,
            (revocation.revocation_digest,),
        )
        parse_verifier_authority_state_checkpoint_v3(
            next_checkpoint_bytes,
            authentication_key=key,
        )

    def test_successor_rejects_reenable_and_removed_revocation(self) -> None:
        approval = self._approval()
        revocation = self._revocation(approval)
        key = b"proofgraph-controller-cumulative-key:" + b"z" * 40
        first = author_verifier_authority_state_genesis_v3(
            authentication_key=key,
            authority_id=_digest("cumulative-authority").removeprefix("sha256:"),
            issued_at="2026-08-27T12:00:00Z",
            valid_from="2026-08-27T12:00:00Z",
            valid_until="2026-08-27T18:00:00Z",
            enabled_approval_digests=(approval.approval_digest,),
            trusted_revocation_digests=(),
        )
        second = author_verifier_authority_state_successor_v3(
            authentication_key=key,
            previous_snapshot_bytes=first[0],
            previous_checkpoint_bytes=first[1],
            issued_at="2026-08-27T13:00:00Z",
            valid_from="2026-08-27T13:00:00Z",
            valid_until="2026-08-27T19:00:00Z",
            enabled_approval_digests=(),
            trusted_revocation_digests=(revocation.revocation_digest,),
        )
        for enabled, revocations in (
            ((approval.approval_digest,), (revocation.revocation_digest,)),
            ((), ()),
        ):
            with self.subTest(enabled=enabled, revocations=revocations):
                with self.assertRaises(VerificationAuthorityStateV3Error):
                    author_verifier_authority_state_successor_v3(
                        authentication_key=key,
                        previous_snapshot_bytes=second[0],
                        previous_checkpoint_bytes=second[1],
                        issued_at="2026-08-27T14:00:00Z",
                        valid_from="2026-08-27T14:00:00Z",
                        valid_until="2026-08-27T20:00:00Z",
                        enabled_approval_digests=enabled,
                        trusted_revocation_digests=revocations,
                    )

    def test_successor_requires_exact_authenticated_predecessor(self) -> None:
        key = b"proofgraph-controller-predecessor-key:" + b"p" * 40
        common = {
            "authentication_key": key,
            "issued_at": "2026-08-27T12:00:00Z",
            "valid_from": "2026-08-27T12:00:00Z",
            "valid_until": "2026-08-27T18:00:00Z",
            "enabled_approval_digests": (),
            "trusted_revocation_digests": (),
        }
        left = author_verifier_authority_state_genesis_v3(
            authority_id=_digest("left-authority").removeprefix("sha256:"),
            **common,
        )
        right = author_verifier_authority_state_genesis_v3(
            authority_id=_digest("right-authority").removeprefix("sha256:"),
            **common,
        )
        with self.assertRaises(VerificationAuthorityStateV3Error):
            author_verifier_authority_state_successor_v3(
                authentication_key=key,
                previous_snapshot_bytes=left[0],
                previous_checkpoint_bytes=right[1],
                issued_at="2026-08-27T13:00:00Z",
                valid_from="2026-08-27T13:00:00Z",
                valid_until="2026-08-27T19:00:00Z",
                enabled_approval_digests=(),
                trusted_revocation_digests=(),
            )


if __name__ == "__main__":
    unittest.main()
