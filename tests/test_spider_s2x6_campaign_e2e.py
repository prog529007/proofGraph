from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from proofgraph.campaign import (  # noqa: E402
    BoundedLocalCampaignExecutor,
    CampaignExecutionReceipt,
    ProducerIsolationReceipt,
    campaign_records,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.manifest import (  # noqa: E402
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
)
from proofgraph.models import (  # noqa: E402
    AttemptRecord,
    AuditStatus,
    ClaimStatus,
    ReproductionLevel,
    TrustClassification,
)
from proofgraph.onboarding import (  # noqa: E402
    CampaignActivationRecordV2,
    CampaignPreflightReceipt,
    PreflightCheck,
    SemanticReviewApproval,
)
from proofgraph.runtime import RuntimeWorkspace  # noqa: E402
from proofgraph_spiders.graceful import verify_graceful_labeling  # noqa: E402
from proofgraph_spiders.independent import (  # noqa: E402
    verify_graceful_labeling_independent,
)
from tools.lock_spider_s2x6_package import (  # noqa: E402
    INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
    PRIMARY_CAPABILITY,
    SEMANTIC_CAPABILITY,
)
from tools.run_spider_s2x6_campaign import (  # noqa: E402
    PACKAGE_DIRECTORY,
    prepare_spider_s2x6_campaign,
    run_spider_s2x6_campaign,
)
from tools.campaign_runtime_support import make_execution_request  # noqa: E402
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)


PACKAGE = ROOT / "problems" / PACKAGE_DIRECTORY


def _explicit_authority(preparation):
    """Build unauthenticated, test-only authority records outside the package."""

    problem = preparation.build.problem_package
    build = preparation.build
    legacy = SemanticLockApproval(
        type=SEMANTIC_APPROVAL_TYPE,
        decision=SEMANTIC_APPROVAL_DECISION,
        problem_id=problem.manifest.id,
        problem_version=problem.manifest.version,
        semantic_fingerprint=problem.semantic_fingerprint,
        acceptance_policy_digest=problem.acceptance_policy.digest,
        validator_registry_digest=problem.validator_registry.digest,
        approved_by="test-only external semantic reviewer",
        approved_at="2026-08-14T12:00:01Z",
    ).with_digest()
    review = SemanticReviewApproval(
        semantic_review_request_digest=build.semantic_review_request.digest,
        problem_id=build.campaign_plan.problem_id,
        problem_version=build.campaign_plan.problem_version,
        campaign_plan_digest=build.campaign_plan.digest,
        problem_profile_digest=build.profile.digest,
        package_lock_root_digest=build.package_lock_root.digest,
        execution_policy_digest=build.profile.execution_policy.digest,
        executor_authority_digest=(
            build.profile.execution_policy.executor_authority_digest
        ),
        approved_by="test-only external campaign reviewer",
        approved_at="2026-08-14T12:00:02Z",
    ).with_digest()
    subjects = {
        "acceptance_policy": problem.acceptance_policy.digest,
        "campaign_plan": build.campaign_plan.digest,
        "execution_policy": build.profile.execution_policy.digest,
        "executor_authority": (
            build.profile.execution_policy.executor_authority_digest
        ),
        "package_lock_root": build.package_lock_root.digest,
        "problem_profile": build.profile.digest,
        "semantic_fingerprint": problem.semantic_fingerprint,
        "validator_registry": problem.validator_registry.digest,
    }
    preflight = CampaignPreflightReceipt(
        campaign_id=build.campaign_plan.campaign_id,
        campaign_plan_digest=build.campaign_plan.digest,
        problem_profile_digest=build.profile.digest,
        package_lock_root_digest=build.package_lock_root.digest,
        semantic_review_approval_digest=review.digest,
        execution_policy_digest=build.profile.execution_policy.digest,
        executor_authority_digest=(
            build.profile.execution_policy.executor_authority_digest
        ),
        checks=tuple(
            PreflightCheck(name=name, subject_digest=digest, passed=True)
            for name, digest in sorted(subjects.items())
        ),
        passed=True,
        checked_at="2026-08-14T12:00:03Z",
    ).with_digest()
    activation = CampaignActivationRecordV2(
        campaign_id=build.campaign_plan.campaign_id,
        campaign_plan_digest=build.campaign_plan.digest,
        problem_profile_digest=build.profile.digest,
        package_lock_root_digest=build.package_lock_root.digest,
        semantic_review_request_digest=build.semantic_review_request.digest,
        semantic_review_approval_digest=review.digest,
        semantic_fingerprint=problem.semantic_fingerprint,
        problem_manifest_digest=build.campaign_plan.problem_manifest_digest,
        acceptance_policy_digest=problem.acceptance_policy.digest,
        validator_registry_digest=problem.validator_registry.digest,
        preflight_receipt_digest=preflight.digest,
        execution_policy_digest=build.profile.execution_policy.digest,
        executor_authority_digest=(
            build.profile.execution_policy.executor_authority_digest
        ),
        activated_at="2026-08-14T12:00:04Z",
    ).with_digest()
    return legacy, review, preflight, activation


@requires_historical_v1_campaign_runtime
class SpiderS2X6ProductionCampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-s2x6-production-"
        )
        root = Path(cls.temporary.name)
        cls.preparation = prepare_spider_s2x6_campaign(
            PACKAGE,
            root / "published",
            requested_by="test-only campaign coordinator",
            requested_at="2026-08-14T12:00:00Z",
        )
        cls.authority = _explicit_authority(cls.preparation)
        cls.result = run_spider_s2x6_campaign(
            cls.preparation,
            root / "campaign",
            legacy_approval=cls.authority[0],
            semantic_review_approval=cls.authority[1],
            preflight=cls.authority[2],
            activation=cls.authority[3],
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_preparation_remains_outside_the_authority_boundary(self) -> None:
        build = self.preparation.build
        self.assertFalse(build.problem_package.eligible_for_search)
        self.assertFalse(
            any(PACKAGE.rglob("*approval*.json"))
            or any(PACKAGE.rglob("*activation*.json"))
        )
        self.assertEqual(self.result.package.approval, self.authority[0])
        self.assertEqual(
            self.result.loaded_campaign_package.approval, self.authority[1]
        )
        self.assertEqual(
            self.result.loaded_campaign_package.preflight, self.authority[2]
        )
        self.assertEqual(
            self.result.loaded_campaign_package.activation, self.authority[3]
        )

    def test_production_executor_cannot_read_or_import_repository_witnesses(self) -> None:
        policy = self.preparation.profile.execution_policy
        executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=policy.max_stdout_bytes,
            max_stderr_bytes=policy.max_stderr_bytes,
            max_output_file_bytes=policy.max_output_file_bytes,
            max_aggregate_output_bytes=policy.max_aggregate_output_bytes,
            max_output_entries=policy.max_output_entries,
        )
        self.assertEqual(executor.execution_policy, policy)
        for readable_root in executor._system_read_paths:
            self.assertFalse(
                readable_root == ROOT
                or readable_root in ROOT.parents
                or ROOT in readable_root.parents
            )
        witness = ROOT / "src" / "proofgraph_spiders" / "calibration.py"
        probes = (
            "from pathlib import Path; Path(" + repr(str(witness)) + ").read_bytes()",
            (
                "import sys; sys.path.insert(0, "
                + repr(str(ROOT / "src"))
                + "); import proofgraph_spiders.calibration"
            ),
        )
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-s2x6-withholding-"
        ) as raw:
            for index, program in enumerate(probes):
                request = make_execution_request(
                    Path(raw) / f"probe-{index}",
                    ("python3", "-c", program),
                    memory_bytes=67_108_864,
                    timeout_seconds=5,
                )
                observed = executor.execute(request)
                self.assertEqual(observed.exit_status, "failed")
                self.assertNotEqual(observed.exit_code, 0)
                self.assertEqual(observed.output_paths, ())

    def test_discovery_closes_the_exact_existential_scope(self) -> None:
        result = self.result
        self.assertIs(result.status, ClaimStatus.PROVED)
        self.assertIs(result.runner_result.status, ClaimStatus.PROVED)
        self.assertEqual(result.runner_result.stop_reason, "eligible_route")
        self.assertEqual(len(result.runner_result.attempt_ids), 1)
        self.assertEqual(len(result.runner_result.output_bindings), 1)
        self.assertEqual(
            result.candidate.logical_scope, result.preparation.logical_scope
        )
        self.assertTrue(
            verify_graceful_labeling(result.preparation.instance, result.certificate)
        )
        self.assertTrue(
            verify_graceful_labeling_independent(
                result.preparation.instance, result.certificate
            )
        )
        result.route.repository.require_eligible(result.route.closure)
        self.assertIs(
            result.route.repository.claim_status(
                result.preparation.root_claim,
                result.preparation.logical_scope,
                result.package.acceptance_policy,
            ),
            ClaimStatus.PROVED,
        )

    def test_external_checks_and_candidate_specific_lean_are_authoritative(self) -> None:
        result = self.result
        capabilities = {
            (evidence.validation.artifact_digest, evidence.receipts[0].capability)
            for evidence in result.route.validation_executions
        }
        self.assertEqual(
            capabilities,
            {
                (result.preparation.statement.artifact_digest, SEMANTIC_CAPABILITY),
                (result.candidate.artifact_digest, PRIMARY_CAPABILITY),
                (result.candidate.artifact_digest, INDEPENDENT_CAPABILITY),
                (result.candidate.artifact_digest, LEAN_CAPABILITY),
            },
        )
        provenance = result.candidate.provenance["lean_validation"]
        generated_source = result.route.bundle.payloads["Verification.lean"]
        candidate_payload = result.route.bundle.payloads["candidate.json"]
        self.assertEqual(sha256_digest(generated_source), provenance["locked_spec_digest"])
        self.assertEqual(sha256_digest(candidate_payload), result.candidate.payload_digest)
        self.assertIn(result.candidate.payload_digest.encode("ascii"), generated_source)
        self.assertIs(result.route.audit.result, AuditStatus.AUDITED)
        lean_validation = next(
            evidence
            for evidence in result.route.validation_executions
            if evidence.receipts[0].capability == LEAN_CAPABILITY
        )
        self.assertEqual(
            lean_validation.validation.supported_trust_classification,
            TrustClassification.LEAN_KERNEL_VERIFIED,
        )
        receipts_by_digest = {
            receipt.digest: receipt for receipt in lean_validation.receipts
        }
        final_receipt = lean_validation.receipts[-1]
        self.assertEqual(final_receipt.stage, "artifact_binding")
        self.assertEqual(
            tuple(
                receipts_by_digest[digest].stage
                for digest in final_receipt.upstream_execution_digests
            ),
            ("lean_render", "lean_audit"),
        )
        expected_parent_attempts = tuple(
            receipts_by_digest[digest].attempt_id
            for digest in final_receipt.upstream_execution_digests
        )
        with RuntimeWorkspace(result.runtime_root) as reopened:
            indexed = reopened.ledger.get_attempt(final_receipt.attempt_id).record
            final_attempt = AttemptRecord.from_dict(
                json.loads(indexed.canonical_bytes)
            )
        self.assertEqual(final_attempt.parent_attempt_ids, expected_parent_attempts)

    def test_result_build_receipts_and_durable_reopen_remain_eligible(self) -> None:
        result = self.result
        self.assertEqual(
            tuple(item.reproduction_record.level for item in result.route.reproduction_issuances),
            (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            ),
        )
        self.assertTrue(
            all(
                item.execution_record.exit_status == "succeeded"
                and item.execution_record.exit_code == 0
                for item in result.route.reproduction_issuances
            )
        )
        binding = result.runner_result.output_bindings[0]
        with RuntimeWorkspace(result.runtime_root) as reopened:
            reopened.validate_integrity()
            receipts = tuple(
                item
                for item in campaign_records(reopened, CampaignExecutionReceipt)
                if item.digest == binding.execution_receipt_digest
            )
            isolation_receipts = tuple(
                item
                for item in campaign_records(reopened, ProducerIsolationReceipt)
                if item.execution_receipt_digest == binding.execution_receipt_digest
            )
        self.assertEqual(len(receipts), 1)
        receipt = receipts[0]
        self.assertEqual(receipt.output_relative_paths, ("candidate.json",))
        self.assertEqual(receipt.output_digests, (result.candidate.payload_digest,))
        self.assertEqual(len(isolation_receipts), 1)
        isolation = isolation_receipts[0]
        self.assertEqual(isolation.classification, "repository_withheld")
        self.assertEqual(isolation.attempt_id, receipt.attempt_id)
        self.assertEqual(
            isolation.campaign_plan_digest,
            result.loaded_campaign_package.campaign_plan.digest,
        )
        self.assertEqual(isolation.command_spec_digest, result.preparation.command_spec.digest)
        self.assertEqual(
            isolation.node_spec_digest,
            result.preparation.command_spec.node_spec_digest,
        )
        self.assertEqual(isolation.input_artifact_digests, ())
        self.assertEqual(isolation.network_policy, "disabled")
        self.assertTrue(isolation.repository_package_withheld)
        self.assertFalse(isolation.ambient_runtime_content_frozen)
        self.assertFalse(isolation.originality_claimed)
        self.assertIs(result.observation.claims[0].truth_status, ClaimStatus.PROVED)
        self.assertIs(
            result.reopened_observation.claims[0].truth_status,
            ClaimStatus.PROVED,
        )
        self.assertEqual(
            result.reopened_observation.root_claim_digest,
            result.preparation.root_claim.claim_digest,
        )

    def test_offline_verifier_rejects_a_fully_rebound_approval_downgrade(self) -> None:
        """External lifecycle bytes cannot be rehashed from approve to reject."""

        def load_object(path: Path) -> dict[str, object]:
            value = json.loads(path.read_text(encoding="utf-8"))
            self.assertIs(type(value), dict)
            return value

        def rebound(value: dict[str, object]) -> bytes:
            material = dict(value)
            material.pop("digest")
            value["digest"] = sha256_digest(canonical_json_bytes(material))
            return canonical_json_bytes(value)

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-s2x6-offline-mutation-"
        ) as raw:
            capsule = Path(raw) / "capsule"
            self.result.route.bundle.extract_to(capsule)
            approval_path = capsule / "semantic-review-approval.json"
            preflight_path = capsule / "campaign-preflight.json"
            activation_path = capsule / "campaign-activation-v2.json"

            approval = load_object(approval_path)
            approval["decision"] = "reject"
            approval_bytes = rebound(approval)

            preflight = load_object(preflight_path)
            preflight["semantic_review_approval_digest"] = approval["digest"]
            preflight_bytes = rebound(preflight)

            activation = load_object(activation_path)
            activation["semantic_review_approval_digest"] = approval["digest"]
            activation["preflight_receipt_digest"] = preflight["digest"]
            activation_bytes = rebound(activation)

            replacements = {
                approval_path: approval_bytes,
                preflight_path: preflight_bytes,
                activation_path: activation_bytes,
                capsule / "referee/evidence/semantic-review-approval.json": approval_bytes,
                capsule / "referee/evidence/campaign-preflight.json": preflight_bytes,
                capsule / "referee/evidence/campaign-activation-v2.json": activation_bytes,
            }
            for path, payload in replacements.items():
                path.chmod(0o600)
                path.write_bytes(payload)

            completed = subprocess.run(
                [sys.executable, "verify_result.py"],
                cwd=capsule,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(completed.stdout, b"")
        diagnostic = json.loads(completed.stderr)
        self.assertFalse(diagnostic["accepted"])
        self.assertIn("semantic review approval", diagnostic["error"])


if __name__ == "__main__":
    unittest.main()
