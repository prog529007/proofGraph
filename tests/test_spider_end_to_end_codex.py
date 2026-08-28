from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import ResearchNodeEnvelope, wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.codex_executor import (
    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
    CodexCliResearchExecutor,
    CodexRetainedArtifactBinding,
    CodexRunObservation,
)
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexRetainedArtifact,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.models import ResearchCheckVerdict
import proofgraph_spider_research.end_to_end_codex as codex_module
from proofgraph_spider_research.end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    CODEX_ROLE_SKEPTIC,
    CONSTRUCTOR_MEMO_ROLE,
    FALSIFIER_MEMO_ROLE,
    LEAN_CANDIDATE_MEDIA_TYPE,
    LEAN_CANDIDATE_ROLE,
    MARKDOWN_MEDIA_TYPE,
    SKEPTIC_MEMO_ROLE,
    SPIDER_CODEX_MEMO_MAX_BYTES,
    SPIDER_CODEX_MAX_NETWORK_REQUESTS,
    SPIDER_CODEX_PROMPT_PROFILE,
    SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE,
    SPIDER_CODEX_ROLES,
    SpiderCodexRoleChecker,
    SpiderCodexRoleTask,
    SpiderEndToEndCodexError,
    build_spider_codex_role_action,
    spider_codex_checker_identity,
    spider_codex_output_role_specs,
    spider_codex_worker_identity,
)


ROOT = Path(__file__).resolve().parents[1]
ADAPTER_ID = "proofgraph.spiders.research.end-to-end-codex-test.v1"
MODEL = "gpt-5.3-codex-test"
SOURCE_PATH = "ProofGraphSpiderUniversal/FourTwosFamily.lean"
AUDIT_PATH = "ProofGraphSpiderUniversal/FourTwosFamilyAudit.lean"


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _action(role: str, **changes: object):
    snapshot = changes.pop("snapshot", b"exact snapshot bytes")
    subject = changes.pop("subject", b"exact subject bytes")
    extra = changes.pop("extra_contexts", ())
    assert isinstance(snapshot, bytes)
    assert isinstance(subject, bytes)
    assert isinstance(extra, tuple)
    context_payloads = (snapshot, subject, *extra)
    context_digests = tuple(
        sorted(sha256_digest(payload) for payload in context_payloads)
    )
    values: dict[str, object] = {
        "adapter_id": ADAPTER_ID,
        "role": role,
        "model": MODEL,
        "frontier_digest": _digest("frontier"),
        "snapshot_payload_digest": sha256_digest(snapshot),
        "subject_payload_digest": sha256_digest(subject),
        "context_payload_digests": context_digests,
        "source_path": (
            SOURCE_PATH
            if role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}
            else None
        ),
        "audit_path": (
            AUDIT_PATH
            if role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}
            else None
        ),
        "repair_round": 1 if role == CODEX_ROLE_REPAIR else 0,
    }
    values.update(changes)
    action = build_spider_codex_role_action(**values)  # type: ignore[arg-type]
    resolved = {
        action.new_input_blobs[0].payload_digest: action.new_input_blobs[0].payload,
        **{sha256_digest(payload): payload for payload in context_payloads},
    }
    return action, resolved


def _task(action) -> SpiderCodexRoleTask:  # type: ignore[no-untyped-def]
    return SpiderCodexRoleTask.from_bytes(action.new_input_blobs[0].payload)


def _semantic_outputs(role: str) -> tuple[tuple[str, bytes, str, str], ...]:
    if role == CODEX_ROLE_CONSTRUCTOR:
        return (
            (
                MARKDOWN_MEDIA_TYPE,
                b"# Candidate\n\nThis argument is deliberately unverified.\n",
                "constructor.md",
                CONSTRUCTOR_MEMO_ROLE,
            ),
        )
    if role == CODEX_ROLE_FALSIFIER:
        return (
            (
                MARKDOWN_MEDIA_TYPE,
                b"# Falsification\n\nA possible gap; not a counterexample.\n",
                "falsifier.md",
                FALSIFIER_MEMO_ROLE,
            ),
        )
    if role == CODEX_ROLE_SKEPTIC:
        return (
            (
                MARKDOWN_MEDIA_TYPE,
                b"# Skeptical review\n\nNo mathematical truth is asserted.\n",
                "skeptic.md",
                SKEPTIC_MEMO_ROLE,
            ),
        )
    return (
        (
            LEAN_CANDIDATE_MEDIA_TYPE,
            b"theorem candidate : False := by exact (by contradiction)\n",
            SOURCE_PATH,
            LEAN_CANDIDATE_ROLE,
        ),
    )


def _telemetry(
    status: str,
    outputs: tuple[tuple[str, bytes, str, str], ...],
) -> CodexWorkerTelemetry:
    return CodexWorkerTelemetry(
        status=status,
        diagnostic="" if status == "succeeded" else "fake-process-failure",
        exit_code=0 if status == "succeeded" else 1,
        wall_time_ms=17,
        timed_out=False,
        limit_exceeded=None,
        stdout_bytes=23,
        stderr_bytes=0 if status == "succeeded" else 20,
        event_count=3 if status == "succeeded" else 0,
        tool_calls=1 if status == "succeeded" else 0,
        network_requests=0,
        output_files=len(outputs),
        output_bytes=sum(len(item[1]) for item in outputs),
        input_tokens=19 if status == "succeeded" else None,
        output_tokens=11 if status == "succeeded" else None,
    )


def _observation(
    action,
    semantic: tuple[tuple[str, bytes, str, str], ...],  # type: ignore[no-untyped-def]
    *,
    status: str = "succeeded",
    submission_mode: str | None = None,
) -> CodexRunObservation:
    if submission_mode is None:
        submission_mode = (
            "declared_outputs_and_observation"
            if status == "succeeded"
            else "observation_only_worker_failure"
        )
    retained = tuple(
        CodexRetainedArtifactBinding(
            path=f"outputs/{path}",
            role=role,
            media_type=media_type,
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
        )
        for media_type, payload, path, role in semantic
    )
    declared = (
        tuple(sha256_digest(item[1]) for item in semantic)
        if status == "succeeded"
        else ()
    )
    telemetry_outputs = semantic if status == "succeeded" else ()
    return CodexRunObservation(
        action_digest=action.binding.action_digest,
        node_envelope_digest=action.envelope.payload_digest,
        worker_identity_digest=action.binding.worker_identity_digest,
        checker_identity_digest=action.binding.checker_identity_digest,
        status=status,
        submission_mode=submission_mode,
        invocation_argv=("codex", "exec", "--model", _task(action).model),
        telemetry=_telemetry(status, telemetry_outputs),
        retained_artifacts=retained if status == "succeeded" else (),
        declared_output_digests=declared,
    )


def _submission(
    action,
    semantic: tuple[tuple[str, bytes, str, str], ...],  # type: ignore[no-untyped-def]
    observation: CodexRunObservation,
    *,
    include_semantic: bool = True,
):
    outputs = tuple(
        (media_type, payload)
        for media_type, payload, _path, _role in semantic
    )
    observation_output = (
        CODEX_RUN_OBSERVATION_MEDIA_TYPE,
        observation.to_bytes(),
    )
    raw = (*outputs, observation_output) if include_semantic else (observation_output,)
    return wrap_worker_outputs(
        action.envelope,
        action.binding.worker_identity_digest,
        raw,
    )


class SpiderCodexRoleTaskTests(unittest.TestCase):
    def test_every_role_builds_an_exact_authority_inert_action(self) -> None:
        for role in SPIDER_CODEX_ROLES:
            with self.subTest(role=role):
                action, _resolved = _action(role)
                task = _task(action)
                self.assertEqual(SpiderCodexRoleTask.from_bytes(task.to_bytes()), task)
                self.assertEqual(action.envelope.target_digest, task.payload_digest)
                self.assertEqual(
                    action.envelope.context_digests,
                    task.context_payload_digests,
                )
                self.assertEqual(
                    action.new_input_blobs[0].media_type,
                    SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE,
                )
                self.assertEqual(
                    action.binding.worker_identity_digest,
                    spider_codex_worker_identity(task, action.envelope),
                )
                self.assertEqual(
                    action.binding.checker_identity_digest,
                    spider_codex_checker_identity(role),
                )
                action.binding.require_valid_digest()
                self.assertEqual(
                    ResearchNodeEnvelope.from_bytes(action.envelope.to_bytes()),
                    action.envelope,
                )
                self.assertEqual(
                    action.envelope.network_policy.mode,
                    "unrestricted",
                )
                self.assertEqual(action.envelope.network_policy.allowed_hosts, ())
                self.assertEqual(action.envelope.budget.max_network_requests, 256)
                self.assertLessEqual(
                    action.envelope.budget.max_network_requests,
                    SPIDER_CODEX_MAX_NETWORK_REQUESTS,
                )
                self.assertEqual(
                    action.envelope.tool_policy.allowed_tool_ids,
                    tuple(
                        sorted(
                            (
                                CODEX_COMMAND_TOOL,
                                CODEX_FILE_CHANGE_TOOL,
                                CODEX_WEB_SEARCH_TOOL,
                            )
                        )
                    ),
                )
                self.assertIn(SPIDER_CODEX_PROMPT_PROFILE, action.envelope.instruction)
                self.assertIn(MODEL, action.envelope.instruction)
                self.assertIn(
                    "may use hosted web search",
                    action.envelope.instruction,
                )
                self.assertIn(
                    "only the supplied snapshot represents the repository",
                    action.envelope.instruction,
                )
                self.assertFalse(action.binding.closure_created)
                self.assertFalse(action.binding.authoritative_status_created)

    def test_network_request_budget_is_positive_bounded_and_identity_bound(
        self,
    ) -> None:
        baseline, _ = _action(CODEX_ROLE_CONSTRUCTOR)
        smaller, _ = _action(
            CODEX_ROLE_CONSTRUCTOR,
            max_network_requests=7,
        )
        self.assertEqual(smaller.envelope.budget.max_network_requests, 7)
        self.assertNotEqual(
            smaller.binding.worker_identity_digest,
            baseline.binding.worker_identity_digest,
        )
        for invalid in (0, SPIDER_CODEX_MAX_NETWORK_REQUESTS + 1, True):
            with self.subTest(max_network_requests=invalid):
                with self.assertRaisesRegex(
                    SpiderEndToEndCodexError,
                    "network-request budget",
                ):
                    _action(
                        CODEX_ROLE_CONSTRUCTOR,
                        max_network_requests=invalid,
                    )

    def test_lean_role_prompt_requires_symbolic_checked_progress(self) -> None:
        formalizer, _ = _action(CODEX_ROLE_FORMALIZER)
        repair, _ = _action(CODEX_ROLE_REPAIR)

        for action in (formalizer, repair):
            with self.subTest(role=_task(action).role):
                instruction = action.envelope.instruction
                self.assertIn("canonical USTAR Lean base project", instruction)
                self.assertIn("work/checker/lakefile.toml", instruction)
                self.assertIn(
                    f"work/checker/lean/{AUDIT_PATH}, never beneath outputs/",
                    instruction,
                )
                self.assertIn(
                    "(cd work/checker && lake build ProofGraphSpiderUniversal)",
                    instruction,
                )
                self.assertIn(
                    "Never claim that the candidate compiled unless",
                    instruction,
                )
                self.assertIn(
                    "cannot establish an arbitrary universal proposition",
                    instruction,
                )
                self.assertIn(
                    "Never replace forbidden `native_decide` with `decide`",
                    instruction,
                )
                self.assertIn(
                    "never treat a `+revert` elaborator hint as a proof",
                    instruction,
                )

        self.assertNotIn(
            "immediately prior candidate",
            formalizer.envelope.instruction,
        )
        self.assertIn(
            "must differ byte-for-byte from the immediately prior candidate",
            repair.envelope.instruction,
        )
        self.assertIn(
            "re-emitting identical source guarantees the same check failure",
            repair.envelope.instruction,
        )

    def test_output_role_specs_are_exact_for_each_role(self) -> None:
        expected_memos = {
            CODEX_ROLE_CONSTRUCTOR: CONSTRUCTOR_MEMO_ROLE,
            CODEX_ROLE_FALSIFIER: FALSIFIER_MEMO_ROLE,
            CODEX_ROLE_SKEPTIC: SKEPTIC_MEMO_ROLE,
        }
        for role, output_role in expected_memos.items():
            specs = spider_codex_output_role_specs(role)
            self.assertEqual(len(specs), 1)
            self.assertEqual(specs[0].role, output_role)
            self.assertEqual((specs[0].min_count, specs[0].max_count), (1, 1))
            self.assertEqual(specs[0].media_types, (MARKDOWN_MEDIA_TYPE,))
        for role in (CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR):
            specs = spider_codex_output_role_specs(role)
            self.assertEqual(
                tuple(item.role for item in specs),
                (LEAN_CANDIDATE_ROLE,),
            )
            self.assertEqual(
                specs[0].media_types,
                (LEAN_CANDIDATE_MEDIA_TYPE,),
            )
            self.assertTrue(
                all((item.min_count, item.max_count) == (1, 1) for item in specs)
            )

    def test_worker_identity_changes_with_role_model_snapshot_and_context(self) -> None:
        baseline, _ = _action(CODEX_ROLE_CONSTRUCTOR)
        changed_model, _ = _action(
            CODEX_ROLE_CONSTRUCTOR,
            model="gpt-5.3-codex-other",
        )
        changed_snapshot, _ = _action(
            CODEX_ROLE_CONSTRUCTOR,
            snapshot=b"another exact snapshot",
        )
        changed_context, _ = _action(
            CODEX_ROLE_CONSTRUCTOR,
            extra_contexts=(b"extra exact context",),
        )
        changed_role, _ = _action(CODEX_ROLE_FALSIFIER)
        identities = {
            item.binding.worker_identity_digest
            for item in (
                baseline,
                changed_model,
                changed_snapshot,
                changed_context,
                changed_role,
            )
        }
        self.assertEqual(len(identities), 5)
        self.assertEqual(
            baseline.binding.checker_identity_digest,
            changed_model.binding.checker_identity_digest,
        )
        self.assertNotEqual(
            baseline.binding.checker_identity_digest,
            changed_role.binding.checker_identity_digest,
        )
        baseline_task = _task(baseline)
        with mock.patch.object(
            codex_module,
            "_CODEX_WORKER_SOURCE_DIGEST",
            _digest("changed generic Codex worker source"),
        ):
            self.assertNotEqual(
                spider_codex_worker_identity(
                    baseline_task,
                    baseline.envelope,
                ),
                baseline.binding.worker_identity_digest,
            )

    def test_task_wire_and_role_specific_paths_fail_closed(self) -> None:
        action, _ = _action(CODEX_ROLE_FORMALIZER)
        task = _task(action)
        decoded = json.loads(task.to_bytes())
        mutations = (
            {**decoded, "authority_effect": "activate"},
            {**decoded, "unexpected": False},
            {
                **decoded,
                "context_payload_digests": decoded[
                    "context_payload_digests"
                ][1:],
            },
            {**decoded, "source_path": "../escape.lean"},
            {**decoded, "audit_path": decoded["source_path"]},
            {**decoded, "repair_round": True},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(SpiderEndToEndCodexError):
                    SpiderCodexRoleTask.from_bytes(canonical_json_bytes(mutation))
        with self.assertRaises(SpiderEndToEndCodexError):
            SpiderCodexRoleTask.from_bytes(task.to_bytes() + b"\n")
        with self.assertRaises(SpiderEndToEndCodexError):
            _action(CODEX_ROLE_REPAIR, repair_round=0)
        with self.assertRaises(SpiderEndToEndCodexError):
            _action(CODEX_ROLE_CONSTRUCTOR, source_path=SOURCE_PATH)


class SpiderCodexRoleCheckerTests(unittest.TestCase):
    def _check(
        self,
        role: str,
        semantic: tuple[tuple[str, bytes, str, str], ...] | None = None,
    ):
        action, resolved = _action(role)
        selected = _semantic_outputs(role) if semantic is None else semantic
        observation = _observation(action, selected)
        submission = _submission(action, selected, observation)
        outcome = SpiderCodexRoleChecker(role).check(
            action.envelope,
            submission,
            resolved,
        )
        return action, resolved, selected, observation, submission, outcome

    def test_all_roles_accept_only_shape_not_mathematical_truth(self) -> None:
        for role in SPIDER_CODEX_ROLES:
            with self.subTest(role=role):
                (
                    _action_value,
                    _resolved,
                    _semantic,
                    _observation_value,
                    submission,
                    outcome,
                ) = self._check(role)
                self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
                self.assertEqual(
                    outcome.checked_output_digests,
                    tuple(sorted(item.payload_digest for item in submission.outputs)),
                )
                self.assertEqual(
                    outcome.reason_codes,
                    ("codex-role-output-contract-only",),
                )

    def test_fake_executor_capture_reaches_the_role_checker(self) -> None:
        action, resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        semantic = _semantic_outputs(CODEX_ROLE_CONSTRUCTOR)
        media_type, payload, path, role = semantic[0]
        result = CodexWorkerResult(
            outputs=((media_type, payload),),
            retained_artifacts=(
                CodexRetainedArtifact.capture(
                    f"outputs/{path}",
                    role,
                    media_type,
                    payload,
                ),
            ),
            telemetry=_telemetry("succeeded", semantic),
            invocation_argv=("codex", "exec", "--model", MODEL),
        )

        class FakeBoundary:
            def run(self, _envelope, _resolved_inputs):  # type: ignore[no-untyped-def]
                return result

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-codex-checker-"
        ) as temporary:
            executor = CodexCliResearchExecutor(
                FakeBoundary(),
                worker_identity_digest=action.binding.worker_identity_digest,
                store=FilesystemContentAddressedStore(
                    Path(temporary) / "store"
                ),
                checkers={
                    action.binding.checker_identity_digest:
                    SpiderCodexRoleChecker(CODEX_ROLE_CONSTRUCTOR)
                },
            )
            attempt = executor.execute(action, resolved)
        self.assertIsNotNone(attempt.submission)
        self.assertIsNotNone(attempt.check_result)
        assert attempt.submission is not None
        assert attempt.check_result is not None
        self.assertEqual(
            attempt.submission.outputs[-1].media_type,
            CODEX_RUN_OBSERVATION_MEDIA_TYPE,
        )
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )

    def test_failed_and_output_omitted_observations_are_inconclusive(self) -> None:
        action, resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        failed = _observation(
            action,
            (),
            status="process_failed",
        )
        failed_submission = _submission(
            action,
            (),
            failed,
            include_semantic=False,
        )
        failed_outcome = SpiderCodexRoleChecker(CODEX_ROLE_CONSTRUCTOR).check(
            action.envelope,
            failed_submission,
            resolved,
        )
        self.assertIs(failed_outcome.verdict, ResearchCheckVerdict.INCONCLUSIVE)
        self.assertEqual(
            failed_outcome.reason_codes,
            ("codex-run-failed-inconclusive",),
        )

        semantic = _semantic_outputs(CODEX_ROLE_CONSTRUCTOR)
        omitted = _observation(
            action,
            semantic,
            submission_mode="observation_only_output_budget",
        )
        omitted_submission = _submission(
            action,
            semantic,
            omitted,
            include_semantic=False,
        )
        omitted_outcome = SpiderCodexRoleChecker(CODEX_ROLE_CONSTRUCTOR).check(
            action.envelope,
            omitted_submission,
            resolved,
        )
        self.assertIs(omitted_outcome.verdict, ResearchCheckVerdict.INCONCLUSIVE)
        self.assertEqual(
            omitted_outcome.reason_codes,
            ("codex-run-output-omitted-inconclusive",),
        )

    def test_observation_is_required_last_and_exactly_bound(self) -> None:
        action, resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        semantic = _semantic_outputs(CODEX_ROLE_CONSTRUCTOR)
        observation = _observation(action, semantic)
        checker = SpiderCodexRoleChecker(CODEX_ROLE_CONSTRUCTOR)

        without = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            tuple((item[0], item[1]) for item in semantic),
        )
        self.assertIs(
            checker.check(action.envelope, without, resolved).verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )
        first = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (
                (CODEX_RUN_OBSERVATION_MEDIA_TYPE, observation.to_bytes()),
                (semantic[0][0], semantic[0][1]),
            ),
        )
        self.assertIs(
            checker.check(action.envelope, first, resolved).verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )
        malformed = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (
                (semantic[0][0], semantic[0][1]),
                (CODEX_RUN_OBSERVATION_MEDIA_TYPE, b"{}"),
            ),
        )
        self.assertIs(
            checker.check(action.envelope, malformed, resolved).verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

        spliced = replace(observation, action_digest=_digest("another-action"))
        spliced_submission = _submission(action, semantic, spliced)
        outcome = checker.check(action.envelope, spliced_submission, resolved)
        self.assertIs(outcome.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)
        self.assertEqual(outcome.reason_codes, ("codex-run-observation-binding",))

    def test_role_path_media_utf8_and_caps_are_checked(self) -> None:
        action, resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        valid = _semantic_outputs(CODEX_ROLE_CONSTRUCTOR)
        checker = SpiderCodexRoleChecker(CODEX_ROLE_CONSTRUCTOR)

        mutations = (
            (("text/plain", valid[0][1], valid[0][2], valid[0][3]),),
            ((valid[0][0], b"\xff", valid[0][2], valid[0][3]),),
            ((valid[0][0], b"\x00", valid[0][2], valid[0][3]),),
            (
                (
                    valid[0][0],
                    b"x" * (SPIDER_CODEX_MEMO_MAX_BYTES + 1),
                    valid[0][2],
                    valid[0][3],
                ),
            ),
        )
        for semantic in mutations:
            with self.subTest(media_type=semantic[0][0], size=len(semantic[0][1])):
                observation = _observation(action, semantic)
                submission = _submission(action, semantic, observation)
                self.assertIs(
                    checker.check(action.envelope, submission, resolved).verdict,
                    ResearchCheckVerdict.INVALID_CANDIDATE,
                )

        wrong_role = replace(
            _observation(action, valid).retained_artifacts[0],
            role=SKEPTIC_MEMO_ROLE,
        )
        role_observation = replace(
            _observation(action, valid),
            retained_artifacts=(wrong_role,),
        )
        role_submission = _submission(action, valid, role_observation)
        outcome = checker.check(action.envelope, role_submission, resolved)
        self.assertEqual(
            outcome.reason_codes,
            ("codex-run-output-artifact-contract",),
        )

        wrong_path = replace(
            _observation(action, valid).retained_artifacts[0],
            path="outputs/another.md",
        )
        path_observation = replace(
            _observation(action, valid),
            retained_artifacts=(wrong_path,),
        )
        path_submission = _submission(action, valid, path_observation)
        outcome = checker.check(action.envelope, path_submission, resolved)
        self.assertEqual(
            outcome.reason_codes,
            ("codex-run-output-artifact-contract",),
        )

    def test_checker_rejects_wrong_role_and_model_capture(self) -> None:
        action, resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        semantic = _semantic_outputs(CODEX_ROLE_CONSTRUCTOR)
        observation = _observation(action, semantic)
        submission = _submission(action, semantic, observation)
        wrong_role = SpiderCodexRoleChecker(CODEX_ROLE_FALSIFIER).check(
            action.envelope,
            submission,
            resolved,
        )
        self.assertIs(wrong_role.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)
        self.assertEqual(wrong_role.reason_codes, ("codex-role-checker-mismatch",))

        wrong_model = replace(
            observation,
            invocation_argv=("codex", "exec", "--model", "another-model"),
        )
        wrong_model_submission = _submission(action, semantic, wrong_model)
        outcome = SpiderCodexRoleChecker(CODEX_ROLE_CONSTRUCTOR).check(
            action.envelope,
            wrong_model_submission,
            resolved,
        )
        self.assertEqual(outcome.reason_codes, ("codex-run-model-binding",))

    def test_module_has_no_live_call_or_mathematical_authority_checker(self) -> None:
        module = (
            ROOT
            / "src"
            / "proofgraph_spider_research"
            / "end_to_end_codex.py"
        )
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        called_names = {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        } | {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        forbidden = {
            "ClaimStatus",
            "CodexCliResearchWorker",
            "ResearchCampaignRunner",
            "search_graceful_spider",
            "subprocess",
            "verify_graceful_labeling",
        }
        self.assertTrue(forbidden.isdisjoint(imported_names))
        self.assertTrue(forbidden.isdisjoint(called_names))


if __name__ == "__main__":
    unittest.main()
