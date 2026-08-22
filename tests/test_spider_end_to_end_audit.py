from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_spider_research.end_to_end_audit import (
    AUDIT_FOUR_TWOS,
    FOUR_TWOS_AUDIT_CHECKER_CAPABILITY,
    FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE,
    FOUR_TWOS_AUDIT_REQUEST_MEDIA_TYPE,
    DeterministicFourTwosAuditChecker,
    DeterministicFourTwosAuditWorker,
    FourTwosFinalAuditError,
    FourTwosFinalAuditReport,
    FourTwosFinalAuditRequest,
    build_four_twos_audit_action,
    build_four_twos_final_audit,
    deterministic_four_twos_audit_checker_identity,
    deterministic_four_twos_audit_worker_identity,
)
from proofgraph_spider_research.end_to_end_wire import (
    LeanCheckObservation,
    LeanGoal,
    lean_command_digest,
)


ADAPTER_ID = "proofgraph.spiders.research.audit-test.v1"
FRONTIER_DIGEST = sha256_digest(b"audit-frontier")
SOURCE_ARCHIVE = b"exact retained source archive bytes"
SKEPTIC_REVIEW = b"# Skeptic review\n\nNo unresolved issue was found.\n"


def _goal(*, source_payload_digest: str | None = None) -> LeanGoal:
    command = (
        "lake",
        "env",
        "lean",
        "ProofGraphSpiderUniversal/CandidateAudit.lean",
    )
    return LeanGoal(
        task_claim_digest=sha256_digest(b"four-twos-claim"),
        module_name="ProofGraphSpiderUniversal.Candidate",
        audit_module_name="ProofGraphSpiderUniversal.CandidateAudit",
        theorem_name="ProofGraphSpiderUniversal.fourTwos_all",
        expected_rendered_type="(L : Nat) -> 2 <= L -> True",
        source_path="ProofGraphSpiderUniversal/Candidate.lean",
        audit_path="ProofGraphSpiderUniversal/CandidateAudit.lean",
        base_project_payload_digest=sha256_digest(b"base-project"),
        source_payload_digest=(
            sha256_digest(SOURCE_ARCHIVE)
            if source_payload_digest is None
            else source_payload_digest
        ),
        toolchain_digest=sha256_digest(b"lean-toolchain"),
        command=command,
        command_digest=lean_command_digest(command),
    )


def _observation(goal: LeanGoal, **changes: object) -> LeanCheckObservation:
    values: dict[str, object] = {
        "goal_payload_digest": goal.payload_digest,
        "module_name": goal.module_name,
        "theorem_name": goal.theorem_name,
        "base_project_payload_digest": goal.base_project_payload_digest,
        "source_payload_digest": goal.source_payload_digest,
        "toolchain_digest": goal.toolchain_digest,
        "command_digest": goal.command_digest,
        "result": "pass",
        "raw_exit_status": "succeeded",
        "raw_exit_code": 0,
        "wall_time_ms": 17,
        "stdout_digest": sha256_digest(b"lean stdout"),
        "stdout_size_bytes": len(b"lean stdout"),
        "stderr_digest": sha256_digest(b""),
        "stderr_size_bytes": 0,
        "diagnostic_digest": sha256_digest(b"diagnostic"),
        "diagnostic_size_bytes": len(b"diagnostic"),
        "reported_theorem_types": (goal.expected_rendered_type,),
        "reported_axiom_surfaces": ((),),
        "escape_hatches_absent": True,
        "escape_hatch_tokens": (),
    }
    values.update(changes)
    return LeanCheckObservation(**values)  # type: ignore[arg-type]


def _action_and_inputs(
    *,
    goal: LeanGoal | None = None,
    observation: LeanCheckObservation | None = None,
    source_archive: bytes = SOURCE_ARCHIVE,
    skeptic_review: bytes = SKEPTIC_REVIEW,
):
    exact_goal = _goal() if goal is None else goal
    exact_observation = (
        _observation(exact_goal) if observation is None else observation
    )
    action = build_four_twos_audit_action(
        adapter_id=ADAPTER_ID,
        frontier_digest=FRONTIER_DIGEST,
        goal=exact_goal,
        observation=exact_observation,
        source_archive_payload_digest=sha256_digest(source_archive),
        skeptic_review_payload_digest=sha256_digest(skeptic_review),
    )
    request_blob = action.new_input_blobs[0]
    resolved = {
        request_blob.payload_digest: request_blob.payload,
        exact_goal.payload_digest: exact_goal.to_bytes(),
        exact_observation.payload_digest: exact_observation.to_bytes(),
        sha256_digest(source_archive): source_archive,
        sha256_digest(skeptic_review): skeptic_review,
    }
    return exact_goal, exact_observation, action, resolved


class FourTwosFinalAuditWireTests(unittest.TestCase):
    def test_request_and_ready_report_round_trip_canonically(self) -> None:
        goal = _goal()
        observation = _observation(goal)
        report = build_four_twos_final_audit(
            goal=goal,
            observation=observation,
            source_archive_payload_digest=sha256_digest(SOURCE_ARCHIVE),
            source_archive=SOURCE_ARCHIVE,
            skeptic_review_payload_digest=sha256_digest(SKEPTIC_REVIEW),
            skeptic_review=SKEPTIC_REVIEW,
        )
        request = FourTwosFinalAuditRequest(
            goal.payload_digest,
            observation.payload_digest,
            sha256_digest(SOURCE_ARCHIVE),
            sha256_digest(SKEPTIC_REVIEW),
        )

        self.assertEqual(
            FourTwosFinalAuditRequest.from_bytes(request.to_bytes()),
            request,
        )
        self.assertEqual(
            FourTwosFinalAuditReport.from_bytes(report.to_bytes()),
            report,
        )
        self.assertEqual(report.audit_request_payload_digest, request.payload_digest)
        self.assertTrue(report.goal_observation_binding_valid)
        self.assertTrue(report.source_bindings_match)
        self.assertTrue(report.skeptic_review_nonempty_utf8)
        self.assertTrue(report.ready_for_certification)
        self.assertEqual(report.result, "ready-for-certification")
        self.assertEqual(
            {
                "authority_effect": report.to_dict()["authority_effect"],
                "authoritative_status_created": report.to_dict()[
                    "authoritative_status_created"
                ],
                "certification_created": report.to_dict()[
                    "certification_created"
                ],
                "closure_created": report.to_dict()["closure_created"],
                "universal_claim_created": report.to_dict()[
                    "universal_claim_created"
                ],
            },
            {
                "authority_effect": "none",
                "authoritative_status_created": False,
                "certification_created": False,
                "closure_created": False,
                "universal_claim_created": False,
            },
        )

    def test_readiness_is_false_for_each_failed_precondition(self) -> None:
        goal = _goal()
        passing = _observation(goal)
        compile_error = _observation(
            goal,
            result="compile_error",
            raw_exit_status="failed",
            raw_exit_code=1,
            reported_theorem_types=(),
            reported_axiom_surfaces=(),
        )
        another_source = b"another exact source archive"
        wrong_goal_binding = replace(
            passing,
            goal_payload_digest=sha256_digest(b"another goal"),
        )
        cases = (
            (
                "non-passing-observation",
                compile_error,
                SOURCE_ARCHIVE,
                SKEPTIC_REVIEW,
                "lean_result",
            ),
            (
                "goal-observation-mismatch",
                wrong_goal_binding,
                SOURCE_ARCHIVE,
                SKEPTIC_REVIEW,
                "goal_observation_binding_valid",
            ),
            (
                "source-binding-mismatch",
                passing,
                another_source,
                SKEPTIC_REVIEW,
                "source_bindings_match",
            ),
            (
                "empty-review",
                passing,
                SOURCE_ARCHIVE,
                b"",
                "skeptic_review_nonempty_utf8",
            ),
            (
                "non-utf8-review",
                passing,
                SOURCE_ARCHIVE,
                b"\xff",
                "skeptic_review_nonempty_utf8",
            ),
        )
        for name, observation, source, review, failed_field in cases:
            with self.subTest(name=name):
                report = build_four_twos_final_audit(
                    goal=goal,
                    observation=observation,
                    source_archive_payload_digest=sha256_digest(source),
                    source_archive=source,
                    skeptic_review_payload_digest=sha256_digest(review),
                    skeptic_review=review,
                )
                self.assertFalse(report.ready_for_certification)
                self.assertEqual(report.result, "not-ready")
                if failed_field == "lean_result":
                    self.assertNotEqual(report.lean_result, "pass")
                else:
                    self.assertFalse(getattr(report, failed_field))

    def test_report_rejects_forged_readiness_authority_and_fields(self) -> None:
        goal = _goal()
        report = build_four_twos_final_audit(
            goal=goal,
            observation=_observation(goal),
            source_archive_payload_digest=sha256_digest(SOURCE_ARCHIVE),
            source_archive=SOURCE_ARCHIVE,
            skeptic_review_payload_digest=sha256_digest(SKEPTIC_REVIEW),
            skeptic_review=SKEPTIC_REVIEW,
        )
        attacks = []
        forged_readiness = report.to_dict()
        forged_readiness["ready_for_certification"] = False
        attacks.append(forged_readiness)
        forged_authority = report.to_dict()
        forged_authority["certification_created"] = True
        attacks.append(forged_authority)
        extra_field = report.to_dict()
        extra_field["proof"] = "claimed"
        attacks.append(extra_field)
        for attack in attacks:
            with self.subTest(keys=tuple(sorted(attack))):
                with self.assertRaises(FourTwosFinalAuditError):
                    FourTwosFinalAuditReport.from_bytes(
                        canonical_json_bytes(attack)
                    )

    def test_request_and_input_digests_fail_closed(self) -> None:
        digest = sha256_digest(b"same")
        with self.assertRaisesRegex(FourTwosFinalAuditError, "distinct"):
            FourTwosFinalAuditRequest(digest, digest, digest, digest)

        goal = _goal()
        with self.assertRaisesRegex(FourTwosFinalAuditError, "source archive bytes"):
            build_four_twos_final_audit(
                goal=goal,
                observation=_observation(goal),
                source_archive_payload_digest=sha256_digest(b"different"),
                source_archive=SOURCE_ARCHIVE,
                skeptic_review_payload_digest=sha256_digest(SKEPTIC_REVIEW),
                skeptic_review=SKEPTIC_REVIEW,
            )


class DeterministicFourTwosFinalAuditComponentTests(unittest.TestCase):
    def test_action_binds_exact_roles_identities_and_zero_tool_boundary(self) -> None:
        goal, observation, action, _resolved = _action_and_inputs()
        self.assertEqual(action.binding.action_kind, AUDIT_FOUR_TWOS)
        self.assertEqual(
            action.binding.checker_capability,
            FOUR_TWOS_AUDIT_CHECKER_CAPABILITY,
        )
        self.assertEqual(
            action.binding.worker_identity_digest,
            deterministic_four_twos_audit_worker_identity(),
        )
        self.assertEqual(
            action.binding.checker_identity_digest,
            deterministic_four_twos_audit_checker_identity(),
        )
        self.assertEqual(action.envelope.network_policy.mode, "disabled")
        self.assertEqual(action.envelope.budget.max_network_requests, 0)
        self.assertEqual(action.envelope.tool_policy.allowed_tool_ids, ())
        self.assertEqual(action.envelope.budget.max_tool_calls, 0)
        self.assertEqual(len(action.new_input_blobs), 1)
        self.assertEqual(
            action.new_input_blobs[0].media_type,
            FOUR_TWOS_AUDIT_REQUEST_MEDIA_TYPE,
        )
        request = FourTwosFinalAuditRequest.from_bytes(
            action.new_input_blobs[0].payload
        )
        self.assertEqual(request.goal_payload_digest, goal.payload_digest)
        self.assertEqual(
            request.lean_check_observation_payload_digest,
            observation.payload_digest,
        )
        self.assertEqual(
            action.envelope.context_digests,
            tuple(
                sorted(
                    (
                        request.goal_payload_digest,
                        request.lean_check_observation_payload_digest,
                        request.source_archive_payload_digest,
                        request.skeptic_review_payload_digest,
                    )
                )
            ),
        )

    def test_registry_executor_emits_exact_ready_report(self) -> None:
        goal, observation, action, resolved = _action_and_inputs()
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            for digest_value, payload in resolved.items():
                store.put(payload, expected_id=digest_value)
            worker = DeterministicFourTwosAuditWorker(store)
            checker = DeterministicFourTwosAuditChecker()
            registry = ResearchComponentRegistry(
                workers={
                    deterministic_four_twos_audit_worker_identity(): worker,
                },
                checkers={
                    deterministic_four_twos_audit_checker_identity(): checker,
                },
            )
            times = iter((0, 1_000_000))
            attempt = InProcessResearchExecutor(
                registry,
                monotonic_ns=lambda: next(times),
                peak_memory_bytes=lambda: 1024,
            ).execute(action, resolved)

        self.assertEqual(worker.call_count, 1)
        self.assertIsNotNone(attempt.submission)
        self.assertIsNotNone(attempt.check_result)
        assert attempt.submission is not None
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        self.assertEqual(
            attempt.check_result.reason_codes,
            ("four-twos-audit-ready",),
        )
        self.assertEqual(
            tuple(item.media_type for item in attempt.submission.outputs),
            (FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE,),
        )
        report = FourTwosFinalAuditReport.from_bytes(
            attempt.submission.outputs[0].payload
        )
        self.assertTrue(report.ready_for_certification)
        self.assertEqual(report.goal_payload_digest, goal.payload_digest)
        self.assertEqual(
            report.lean_check_observation_payload_digest,
            observation.payload_digest,
        )
        self.assertEqual(
            attempt.check_result.checked_output_digests,
            (report.payload_digest,),
        )

    def test_checker_rejects_tampered_report_and_wrong_worker(self) -> None:
        _goal_value, _observation_value, action, resolved = _action_and_inputs()
        checker = DeterministicFourTwosAuditChecker()
        malformed = wrap_worker_outputs(
            action.envelope,
            deterministic_four_twos_audit_worker_identity(),
            ((FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE, b"{}"),),
        )
        outcome = checker.check(action.envelope, malformed, resolved)
        self.assertIs(outcome.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)

        wrong_worker = wrap_worker_outputs(
            action.envelope,
            sha256_digest(b"substituted worker"),
            ((FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE, b"{}"),),
        )
        outcome = checker.check(action.envelope, wrong_worker, resolved)
        self.assertIs(outcome.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)
        self.assertEqual(
            outcome.reason_codes,
            ("four-twos-audit-worker-binding-mismatch",),
        )

    def test_worker_fails_closed_when_context_role_binding_is_substituted(self) -> None:
        _goal_value, _observation_value, action, resolved = _action_and_inputs()
        substituted = dict(resolved)
        review_digest = sha256_digest(SKEPTIC_REVIEW)
        substituted.pop(review_digest)
        replacement = b"substituted review"
        substituted[sha256_digest(replacement)] = replacement
        checker = DeterministicFourTwosAuditChecker()
        submission = wrap_worker_outputs(
            action.envelope,
            deterministic_four_twos_audit_worker_identity(),
            ((FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE, b"{}"),),
        )
        outcome = checker.check(action.envelope, submission, substituted)
        self.assertIs(outcome.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)
        self.assertEqual(
            outcome.reason_codes,
            ("four-twos-audit-output-invalid",),
        )


if __name__ == "__main__":
    unittest.main()
