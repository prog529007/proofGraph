from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
)
from proofgraph.verification_authority_ingestion_v2 import (
    write_verifier_authority_record_v2,
)
from proofgraph.verification_runtime_v2 import VerifierRunConfigurationV2
from proofgraph.verification_deployment_review_v2 import (
    write_reviewed_verifier_deployment_v4,
)
from tests.verification_deployment_review_v2_fixtures import (
    fixture_digest,
    make_fixture_native_candidate_v2,
    make_reviewed_native_deployment_v2,
)


class VerificationOperatorV2Tests(unittest.TestCase):
    @staticmethod
    def _inspector_module():
        repository = Path(__file__).resolve().parents[1]
        path = repository / "tools/inspect_proofgraph_verifier_v2.py"
        specification = importlib.util.spec_from_file_location(
            "proofgraph_test_verifier_v2_inspector", path
        )
        if specification is None or specification.loader is None:
            raise AssertionError("cannot load the V2 inspector")
        module = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(module)
        return module

    def test_inspector_reparses_reviewed_deployment_without_creating_authority(
        self,
    ) -> None:
        candidate = make_fixture_native_candidate_v2()
        review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=fixture_digest("operator-capability"),
            qualification_suite_digest=fixture_digest("operator-suite"),
            evidence_digests=(fixture_digest("operator-evidence"),),
            label="operator-inspection",
        )
        repository = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            target = (Path(temporary) / "reviewed-deployment.json").absolute()
            write_reviewed_verifier_deployment_v4(target, review)
            completed = subprocess.run(
                (
                    sys.executable,
                    (repository / "tools/inspect_proofgraph_verifier_v2.py").as_posix(),
                    "reviewed-deployment",
                    target.as_posix(),
                ),
                cwd=repository,
                env={"PYTHONPATH": (repository / "src").as_posix()},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=10,
            )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        summary = json.loads(completed.stdout.decode("utf-8"))
        self.assertEqual(
            summary["artifact"],
            "proofgraph.reviewed-verifier-deployment-inspection/4",
        )
        self.assertEqual(summary["source_record_type"], review.record_type)
        self.assertEqual(
            summary["deployment_review_digest"], review.deployment_review_digest
        )
        self.assertEqual(summary["candidate_digest"], candidate.candidate_digest)
        self.assertEqual(summary["assurance_tier"], "baseline")
        self.assertEqual(summary["reviewer_conclusion"], "complete-for-baseline")
        self.assertEqual(
            summary["native_qualification_output_manifest_digest"],
            review.native_qualification_output_manifest["output_manifest_digest"],
        )
        self.assertIsNone(summary["mac_qualification_output_manifest_digest"])
        self.assertEqual(
            summary["native_host_environment_evidence_digest"],
            review.native_host_environment_evidence_digest,
        )
        self.assertEqual(
            summary["native_operator_installation_execution_evidence_digest"],
            review.native_operator_installation_execution_evidence_digest,
        )
        self.assertEqual(
            summary["native_evidence_storage_durability_custody_digest"],
            review.native_evidence_storage_durability_custody_digest,
        )
        self.assertEqual(
            summary["native_lifecycle_cleanup_recovery_evidence_digest"],
            review.native_lifecycle_cleanup_recovery_evidence_digest,
        )
        self.assertEqual(
            summary["native_operational_monitoring_plan_digest"],
            review.native_operational_monitoring_plan_digest,
        )
        self.assertIsNone(summary["mac_host_containment_evidence"])
        self.assertEqual(summary["authority_effect"], "none")
        self.assertFalse(summary["qualification_created"])
        self.assertFalse(summary["approval_created"])
        self.assertFalse(summary["activation_created"])
        self.assertFalse(summary["trust_allowlist_modified"])

    def test_authority_record_inspection_does_not_trust_a_loaded_approval(
        self,
    ) -> None:
        candidate = make_fixture_native_candidate_v2()
        review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=fixture_digest("operator-approval-capability"),
            qualification_suite_digest=fixture_digest("operator-approval-suite"),
            evidence_digests=(fixture_digest("operator-approval-evidence"),),
            label="operator-approval-inspection",
        )
        run = VerifierRunConfigurationV2(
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
        approval = issue_verifier_approval_v3(
            review,
            run,
            certification_scope_digest=sha256_digest(b"operator inspection scope"),
            approved_by="repository-owner",
            approved_at="2026-08-27T12:00:00Z",
            valid_from="2026-08-27T12:00:00Z",
            valid_until="2026-09-27T12:00:00Z",
        )
        repository = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary).resolve() / "approval.json"
            write_verifier_authority_record_v2(target, approval)
            completed = subprocess.run(
                (
                    sys.executable,
                    (repository / "tools/inspect_proofgraph_verifier_v2.py").as_posix(),
                    "authority-record",
                    target.as_posix(),
                ),
                cwd=repository,
                env={"PYTHONPATH": (repository / "src").as_posix()},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=10,
            )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        summary = json.loads(completed.stdout.decode("utf-8"))
        self.assertEqual(
            summary["artifact"],
            "proofgraph.verifier-authority-record-inspection/2",
        )
        self.assertEqual(summary["record_digest"], approval.approval_digest)
        self.assertEqual(summary["identity_field"], "approval_digest")
        self.assertEqual(summary["authority_effect"], "none-by-file-presence")
        self.assertTrue(summary["external_trust_required"])
        self.assertTrue(summary["external_enablement_required"])
        self.assertFalse(summary["trusted_by_this_inspection"])
        self.assertFalse(summary["enabled_by_this_inspection"])

    def test_review_set_surfaces_and_checks_the_operational_chain(self) -> None:
        candidate = make_fixture_native_candidate_v2(
            operational_case_namespace="operator-review-set"
        )
        review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=fixture_digest("operator-review-capability"),
            qualification_suite_digest=fixture_digest("operator-review-suite"),
            evidence_digests=(fixture_digest("operator-review-evidence"),),
            label="operator-review-set",
        )
        inspector = self._inspector_module()
        archive = SimpleNamespace(archive_digest=fixture_digest("operator-archive"))
        bundle = SimpleNamespace(report=review.qualification_report)
        with (
            mock.patch.object(
                inspector, "read_verifier_candidate_v2", return_value=candidate
            ),
            mock.patch.object(
                inspector, "_qualification", return_value=(archive, bundle)
            ),
        ):
            summary = inspector._review_set_summary(
                Path("/candidate.json"), Path("/qualification.json"), None
            )

        report = review.qualification_report
        self.assertTrue(summary["all_bindings_match"])
        self.assertEqual(
            summary["operational_corpus_digest"], report.operational_corpus_digest
        )
        self.assertEqual(
            summary["operational_qualification_report_digest"],
            report.operational_qualification_report_digest,
        )
        self.assertEqual(
            summary["operational_qualification_archive_digest"],
            report.operational_qualification_archive_digest,
        )
        self.assertEqual(
            summary["operational_validator_checker_identity_digests"],
            list(report.operational_validator_checker_identity_digests),
        )
        self.assertEqual(
            summary["reproduction_only_checker_identity_digests"],
            list(report.reproduction_only_checker_identity_digests),
        )

    def test_review_set_rejects_operational_or_checker_partition_substitution(
        self,
    ) -> None:
        candidate = make_fixture_native_candidate_v2(
            operational_case_namespace="operator-review-substitution"
        )
        review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=fixture_digest("operator-sub-capability"),
            qualification_suite_digest=fixture_digest("operator-sub-suite"),
            evidence_digests=(fixture_digest("operator-sub-evidence"),),
            label="operator-review-substitution",
        )
        inspector = self._inspector_module()
        archive = SimpleNamespace(archive_digest=fixture_digest("operator-sub-archive"))
        for field in (
            "operational_corpus_digest",
            "operational_validator_checker_identity_digests",
            "reproduction_only_checker_identity_digests",
        ):
            with self.subTest(field=field):
                report = copy.copy(review.qualification_report)
                substituted = (
                    (fixture_digest(f"substituted-{field}"),)
                    if field.endswith("identity_digests")
                    else fixture_digest(f"substituted-{field}")
                )
                object.__setattr__(report, field, substituted)
                with (
                    mock.patch.object(
                        inspector,
                        "read_verifier_candidate_v2",
                        return_value=candidate,
                    ),
                    mock.patch.object(
                        inspector,
                        "_qualification",
                        return_value=(archive, SimpleNamespace(report=report)),
                    ),
                    self.assertRaisesRegex(ValueError, field),
                ):
                    inspector._review_set_summary(
                        Path("/candidate.json"),
                        Path("/qualification.json"),
                        None,
                    )


if __name__ == "__main__":
    unittest.main()
