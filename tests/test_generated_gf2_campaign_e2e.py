from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.campaign import (  # noqa: E402
    ProducerIsolationReceipt,
    ProducerIsolationReceiptV2,
    campaign_records,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.manifest import (  # noqa: E402
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
)
from proofgraph.models import ClaimStatus, ReproductionLevel  # noqa: E402
from proofgraph.onboarding import (  # noqa: E402
    CampaignActivationRecordV2,
    CampaignPreflightReceipt,
    PreflightCheck,
    SemanticReviewApproval,
)
from proofgraph.result_identity import ClaimResultIdentity  # noqa: E402
from proofgraph.runtime import RuntimeWorkspace  # noqa: E402
from proofgraph_gf2.models import (  # noqa: E402
    GF2InconsistencyCertificate,
    GF2SolutionCertificate,
)
from tools.lock_generated_gf2_package import (  # noqa: E402
    CASES,
    INDEPENDENT_CAPABILITY,
    PACKAGE_RELATIVE,
    PRIMARY_CAPABILITY,
)
from tools.run_generated_gf2_campaign import (  # noqa: E402
    prepare_generated_gf2_campaign,
    run_generated_gf2_campaign,
)
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)


def explicit_authority(preparation):
    """Mint test-only authority outside the source or published package."""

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
        approved_at="2026-08-16T12:00:01Z",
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
        approved_at="2026-08-16T12:00:02Z",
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
        checked_at="2026-08-16T12:00:03Z",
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
        activated_at="2026-08-16T12:00:04Z",
    ).with_digest()
    return legacy, review, preflight, activation


@requires_historical_v1_campaign_runtime
class GeneratedGF2CampaignEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="gf2-campaign-e2e-")
        cls.results = {}
        cls.authorities = {}
        base = Path(cls.temporary.name)
        for case in sorted(CASES):
            preparation = prepare_generated_gf2_campaign(
                case,
                ROOT / PACKAGE_RELATIVE / case,
                base / f"published-{case}",
                requested_by="test-only campaign coordinator",
                requested_at="2026-08-16T12:00:00Z",
            )
            authority = explicit_authority(preparation)
            cls.authorities[case] = authority
            cls.results[case] = run_generated_gf2_campaign(
                preparation,
                base / f"run-{case}",
                legacy_approval=authority[0],
                semantic_review_approval=authority[1],
                preflight=authority[2],
                activation=authority[3],
            )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_positive_supports_proved_and_negative_refutes_disproved(self) -> None:
        positive = self.results["positive"]
        negative = self.results["negative"]
        self.assertIs(positive.status, ClaimStatus.PROVED)
        self.assertIs(positive.runner_result.status, ClaimStatus.PROVED)
        self.assertEqual(positive.route.closure.supporting_edge_digest, positive.route.route_subject.supporting_edge_digest)
        self.assertIs(type(positive.certificate), GF2SolutionCertificate)
        self.assertEqual(
            positive.loaded_campaign_package.profile.strategy_command_bindings[0].expected_edge_kind,
            "verified_by",
        )
        self.assertIs(negative.status, ClaimStatus.DISPROVED)
        self.assertIs(negative.runner_result.status, ClaimStatus.DISPROVED)
        self.assertIs(type(negative.certificate), GF2InconsistencyCertificate)
        self.assertEqual(
            negative.loaded_campaign_package.profile.strategy_command_bindings[0].expected_edge_kind,
            "refutes",
        )
        for result in (positive, negative):
            result.route.repository.require_eligible(result.route.closure)
            self.assertEqual(result.runner_result.stop_reason, "eligible_route")
            self.assertEqual(len(result.runner_result.attempt_ids), 1)
            self.assertEqual(len(result.runner_result.output_bindings), 1)

    def test_root_statement_is_the_only_exact_v2_input(self) -> None:
        for result in self.results.values():
            receipt = result.producer_receipt
            statement = result.preparation.statement
            self.assertEqual(receipt.classification, "repository_withheld")
            self.assertEqual(receipt.input_artifact_digests, (statement.artifact_digest,))
            self.assertEqual(len(receipt.declared_problem_inputs), 1)
            declared = receipt.declared_problem_inputs[0]
            self.assertEqual(declared.role, "instance")
            self.assertEqual(declared.artifact_digest, statement.artifact_digest)
            self.assertEqual(declared.payload_digest, statement.payload_digest)
            self.assertEqual(
                declared.artifact_envelope_digest,
                sha256_digest(canonical_json_bytes(statement.to_dict())),
            )
            self.assertEqual(
                declared.relative_path,
                f"../inputs/0000-{statement.payload_digest[7:]}.bin",
            )
            self.assertEqual(receipt.executable_source, "sealed_external")
            self.assertEqual(receipt.executable_alias, "sealed-python")
            self.assertEqual(receipt.raw_exit_status, "succeeded")
            self.assertEqual(receipt.raw_exit_code, 0)
            self.assertEqual(receipt.expected_exit_code, 0)
            self.assertFalse(receipt.timed_out)
            self.assertEqual(receipt.network_policy, "disabled")
            self.assertTrue(receipt.repository_package_withheld)
            self.assertFalse(receipt.ambient_runtime_content_frozen)
            self.assertFalse(receipt.originality_claimed)
            self.assertEqual(
                result.candidate.parent_artifact_digests,
                (statement.artifact_digest,),
            )
            with RuntimeWorkspace(result.runtime_root) as reopened:
                v2 = tuple(
                    item
                    for item in campaign_records(reopened, ProducerIsolationReceiptV2)
                    if item.attempt_id == receipt.attempt_id
                )
                v1 = tuple(
                    item
                    for item in campaign_records(reopened, ProducerIsolationReceipt)
                    if item.attempt_id == receipt.attempt_id
                )
            self.assertEqual(v2, (receipt,))
            self.assertEqual(v1, ())

    def test_two_independent_validators_cover_both_artifacts(self) -> None:
        expected_capabilities = {PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY}
        for result in self.results.values():
            executions = result.route.validation_executions
            self.assertEqual(len(executions), 4)
            observed = {
                (item.validation.artifact_digest, item.receipts[-1].capability)
                for item in executions
            }
            self.assertEqual(
                observed,
                {
                    (result.preparation.statement.artifact_digest, capability)
                    for capability in expected_capabilities
                }
                | {
                    (result.candidate.artifact_digest, capability)
                    for capability in expected_capabilities
                },
            )
            implementations = {
                item.receipts[-1].validator_implementation_digest
                for item in executions
                if item.validation.artifact_digest == result.candidate.artifact_digest
            }
            validators = {
                item.validation.validator_digest
                for item in executions
                if item.validation.artifact_digest == result.candidate.artifact_digest
            }
            self.assertEqual(len(implementations), 2)
            self.assertEqual(len(validators), 2)
            self.assertTrue(all(item.validation.result is True for item in executions))

    def test_result_build_reopen_and_claim_identity_all_replay(self) -> None:
        for result in self.results.values():
            self.assertEqual(
                tuple(
                    item.reproduction_record.level
                    for item in result.route.reproduction_issuances
                ),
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
            self.assertIs(type(result.semantic_result), ClaimResultIdentity)
            self.assertEqual(result.semantic_result, result.reopened_semantic_result)
            self.assertEqual(
                result.semantic_result.derived_status,
                result.route.closure.derived_status,
            )

    def test_standalone_capsule_result_and_build_commands_pass(self) -> None:
        expected_payloads = {
            "audit.json",
            "candidate-artifact.json",
            "candidate.json",
            "capsule.json",
            "dependency-closure.json",
            "discover.py",
            "evidence-edge.json",
            "instance.json",
            "root-claim.json",
            "route-subject.json",
            "statement-artifact.json",
            "validation-independent.json",
            "validation-primary.json",
            "verify_result.py",
            "verify_certificate.py",
            "verify_certificate_independent.py",
        }
        for case, result in self.results.items():
            self.assertEqual(set(result.route.bundle.payloads), expected_payloads)
            with tempfile.TemporaryDirectory(prefix=f"gf2-offline-{case}-") as raw:
                extracted = Path(raw) / "capsule"
                result.route.bundle.extract_to(extracted)
                for mode in ("result", "build"):
                    completed = subprocess.run(
                        [sys.executable, "-I", "-S", "verify_result.py", mode],
                        cwd=extracted,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr.decode())
                    report = json.loads(completed.stdout)
                    self.assertTrue(report["accepted"])
                    self.assertEqual(report["mode"], mode)
                self.assertFalse(any(extracted.rglob("*.pyc")))
                self.assertFalse(any(path.name == "__pycache__" for path in extracted.rglob("*")))

    def test_offline_capsule_rejects_bit_and_canonical_json_mutations(self) -> None:
        result = self.results["positive"]
        mutations = {
            "candidate-bit": lambda root: (root / "candidate.json").write_bytes(
                (root / "candidate.json").read_bytes().replace(b'"0100001101010111"', b'"1100001101010111"')
            ),
            "candidate-newline": lambda root: (root / "candidate.json").write_bytes(
                (root / "candidate.json").read_bytes() + b"\n"
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory(prefix="gf2-offline-bad-") as raw:
                extracted = Path(raw) / "capsule"
                result.route.bundle.extract_to(extracted)
                mutate(extracted)
                completed = subprocess.run(
                    [sys.executable, "-I", "-S", "verify_result.py", "result"],
                    cwd=extracted,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(completed.stdout, b"")
                diagnostic = json.loads(completed.stderr)
                self.assertFalse(diagnostic["accepted"])


if __name__ == "__main__":
    unittest.main()
