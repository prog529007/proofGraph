from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.campaign import (  # noqa: E402
    BoundedLocalCampaignExecutor,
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
from proofgraph_sat_php54.models import RawLRATRefutation  # noqa: E402
from tools.lock_php54_sat_lrat_package import (  # noqa: E402
    CADICAL_EXECUTABLE_DIGEST,
    CADICAL_EXECUTABLE_SIZE,
    INDEPENDENT_CAPABILITY,
    PACKAGE_RELATIVE,
    PRIMARY_CAPABILITY,
)
from tools.run_php54_sat_lrat_campaign import (  # noqa: E402
    EXPECTED_STDERR,
    EXPECTED_STDOUT,
    prepare_php54_sat_lrat_campaign,
    run_php54_sat_lrat_campaign,
)
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)


def _exact_cadical() -> Path | None:
    candidates: list[Path] = []
    configured = os.environ.get("PROOFGRAPH_CADICAL_BINARY")
    if configured:
        candidates.append(Path(configured))
    candidates.extend(
        (
            Path("/tmp/cadical-final2-build.WcZrK4/source/build/cadical"),
            Path("/tmp/cadical-strace-review.cRb00S/output/source/build/cadical"),
            Path("/tmp/cadical-final-build.RmaaTZ/source/build/cadical"),
        )
    )
    for candidate in candidates:
        try:
            metadata = candidate.lstat()
            payload = candidate.read_bytes()
        except OSError:
            continue
        if (
            candidate.is_absolute()
            and not candidate.is_symlink()
            and stat.S_ISREG(metadata.st_mode)
            and candidate.resolve(strict=True) == candidate
            and len(payload) == CADICAL_EXECUTABLE_SIZE
            and sha256_digest(payload) == CADICAL_EXECUTABLE_DIGEST
        ):
            return candidate
    return None


def explicit_authority(preparation):
    """Mint test-only authority outside both source and published packages."""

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
class PHP54SATLRATCampaignEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cadical = _exact_cadical()
        if cls.cadical is None:
            raise unittest.SkipTest("exact reviewed static CaDiCaL is unavailable")
        cls.temporary = tempfile.TemporaryDirectory(prefix="php54-campaign-e2e-")
        base = Path(cls.temporary.name)
        cls.preparation = prepare_php54_sat_lrat_campaign(
            ROOT / PACKAGE_RELATIVE,
            base / "published",
            requested_by="test-only campaign coordinator",
            requested_at="2026-08-16T12:00:00Z",
        )
        cls.authority = explicit_authority(cls.preparation)
        cls.result = run_php54_sat_lrat_campaign(
            cls.preparation,
            base / "run",
            cadical_path=cls.cadical,
            legacy_approval=cls.authority[0],
            semantic_review_approval=cls.authority[1],
            preflight=cls.authority[2],
            activation=cls.authority[3],
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_exact_refutes_route_closes_disproved(self) -> None:
        result = self.result
        self.assertIs(result.status, ClaimStatus.DISPROVED)
        self.assertIs(result.runner_result.status, ClaimStatus.DISPROVED)
        self.assertEqual(result.runner_result.stop_reason, "eligible_route")
        self.assertEqual(len(result.runner_result.attempt_ids), 1)
        self.assertEqual(len(result.runner_result.output_bindings), 1)
        self.assertEqual(
            result.loaded_campaign_package.profile.strategy_command_bindings[
                0
            ].expected_edge_kind,
            "refutes",
        )
        self.assertIs(type(result.candidate_model), RawLRATRefutation)
        result.route.repository.require_eligible(result.route.closure)

    def test_producer_v2_preserves_raw_failed_twenty_and_exact_input(self) -> None:
        result = self.result
        receipt = result.producer_receipt
        execution = result.producer_execution_receipt
        statement = result.preparation.statement
        self.assertEqual(receipt.raw_exit_status, "failed")
        self.assertEqual(receipt.raw_exit_code, 20)
        self.assertEqual(receipt.expected_exit_code, 20)
        self.assertFalse(receipt.timed_out)
        self.assertEqual(receipt.executable_alias, "sealed-cadical")
        self.assertEqual(receipt.executable_digest, CADICAL_EXECUTABLE_DIGEST)
        self.assertEqual(receipt.input_artifact_digests, (statement.artifact_digest,))
        self.assertEqual(len(receipt.declared_problem_inputs), 1)
        declared = receipt.declared_problem_inputs[0]
        self.assertEqual(declared.role, "formula")
        self.assertEqual(declared.artifact_digest, statement.artifact_digest)
        self.assertEqual(declared.payload_digest, statement.payload_digest)
        self.assertEqual(
            declared.artifact_envelope_digest,
            sha256_digest(canonical_json_bytes(statement.to_dict())),
        )
        self.assertTrue(receipt.repository_package_withheld)
        self.assertFalse(receipt.ambient_runtime_content_frozen)
        self.assertFalse(receipt.originality_claimed)
        self.assertEqual(execution.exit_status, "failed")
        self.assertEqual(execution.stdout_digest, sha256_digest(EXPECTED_STDOUT))
        self.assertEqual(execution.stderr_digest, sha256_digest(EXPECTED_STDERR))
        self.assertEqual(execution.output_digests, (result.candidate.payload_digest,))
        self.assertFalse(execution.cache_hit)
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

    def test_two_semantic_routes_cover_statement_and_raw_lrat(self) -> None:
        result = self.result
        executions = result.route.validation_executions
        self.assertEqual(len(executions), 4)
        expected_capabilities = {PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY}
        self.assertEqual(
            {
                (item.validation.artifact_digest, item.receipts[-1].capability)
                for item in executions
            },
            {
                (result.preparation.statement.artifact_digest, capability)
                for capability in expected_capabilities
            }
            | {
                (result.candidate.artifact_digest, capability)
                for capability in expected_capabilities
            },
        )
        candidate_runs = tuple(
            item
            for item in executions
            if item.validation.artifact_digest == result.candidate.artifact_digest
        )
        self.assertEqual(
            len(
                {
                    item.receipts[-1].validator_implementation_digest
                    for item in candidate_runs
                }
            ),
            2,
        )
        self.assertTrue(all(item.validation.result is True for item in executions))

    def test_core_reproduction_and_runtime_only_v2_remain_separate(self) -> None:
        result = self.result
        core = result.route.reproduction_issuance
        self.assertIs(
            core.reproduction_record.level, ReproductionLevel.RESULT_VERIFICATION
        )
        self.assertEqual(core.execution_record.exit_status, "succeeded")
        self.assertEqual(core.execution_record.exit_code, 0)
        self.assertEqual(
            result.route.closure.reproduction_record_digests,
            (core.reproduction_record.digest,),
        )
        self.assertIs(type(result.semantic_result), ClaimResultIdentity)
        self.assertEqual(result.semantic_result, result.reopened_semantic_result)
        v2 = result.reproduction_v2
        self.assertFalse(v2.closure_authorizing)
        self.assertIs(v2.command.level, ReproductionLevel.BUILD_REPRODUCTION)
        self.assertEqual(v2.issuance.raw_exit_status, "failed")
        self.assertEqual(v2.issuance.raw_exit_code, 20)
        self.assertEqual(v2.issuance.stdout, EXPECTED_STDOUT)
        self.assertEqual(v2.issuance.stderr, EXPECTED_STDERR)
        self.assertEqual(v2.issuance.output_items, (("proof", result.candidate_payload),))
        self.assertNotIn(
            v2.issuance.reproduction_record.digest,
            result.route.closure.reproduction_record_digests,
        )

    def test_standalone_capsule_is_exact_and_accepts(self) -> None:
        result = self.result
        expected_flat = {
            "acceptance-policy.json",
            "audit.json",
            "candidate-artifact.json",
            "candidate.lrat",
            "capsule.json",
            "dependency-closure.json",
            "evidence-edge.json",
            "instance.cnf",
            "problem.json",
            "producer-execution-receipt.json",
            "producer-isolation-receipt.json",
            "reproduction-lock.json",
            "root-claim.json",
            "route-subject.json",
            "statement-artifact.json",
            "toolchain-lock.json",
            "validation-independent-candidate.json",
            "validation-independent-statement.json",
            "validation-primary-candidate.json",
            "validation-primary-statement.json",
            "validator-lock.json",
            "validator-registry.json",
            "validator.py",
            "verify_result.py",
        }
        observed = set(result.route.bundle.payloads)
        self.assertEqual(
            {path for path in observed if not path.startswith("proofgraph_sat/")},
            expected_flat,
        )
        self.assertEqual(
            len({path for path in observed if path.startswith("proofgraph_sat/")}),
            12,
        )
        with tempfile.TemporaryDirectory(prefix="php54-offline-") as raw:
            extracted = Path(raw) / "capsule"
            result.route.bundle.extract_to(extracted)
            completed = subprocess.run(
                [sys.executable, "-I", "-S", "verify_result.py", "result"],
                cwd=extracted,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            report = json.loads(completed.stdout)
            self.assertTrue(report["accepted"])
            self.assertEqual(report["status"], "disproved")
            self.assertEqual(
                report["candidate_payload_digest"], result.candidate.payload_digest
            )
            self.assertFalse(any(extracted.rglob("*.pyc")))
            self.assertFalse(
                any(path.name == "__pycache__" for path in extracted.rglob("*"))
            )


if __name__ == "__main__":
    unittest.main()
