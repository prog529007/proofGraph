from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.interfaces import ExecutionResult
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import (
    ResearchAttemptExecutor,
    ResearchCampaignRunner,
)
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.journal import ResearchJournal, ResearchStopReason
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
)
from proofgraph_research.observer import ResearchObserver
from proofgraph_spider_research.end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    EXPLORE_FOUR_TWOS_ACTION_KIND,
    REPAIR_FOUR_TWOS_ACTION_KIND,
    SpiderCodexRoleTask,
)
from proofgraph_spider_research.end_to_end_executor import (
    SpiderHeterogeneousAttemptExecutor,
)
from proofgraph_spider_research.end_to_end_experiment import (
    CODEX_RESEARCH_ARTIFACT_KIND,
    FINAL_AUDIT_ARTIFACT_KIND,
    FULL_TERMINAL_STAGE,
    MAX_CODEX_RETRIES_PER_ROLE_OCCURRENCE,
    MAX_LEAN_TRANSIENT_RETRIES_PER_CHECK,
    SYSTEMS_REHEARSAL,
    SpiderEndToEndAdapter,
    SpiderEndToEndExperimentConfig,
    SpiderEndToEndExperimentError,
    deterministic_full_backend_manifest_digest,
    prepare_spider_end_to_end_experiment,
)
from proofgraph_spider_research.end_to_end_fakes import (
    SPIDER_FAKE_BOUNDARY_PROFILE,
    SPIDER_FAKE_SCENARIO_MALFORMED_OUTPUT,
    SPIDER_FAKE_SCENARIO_VALID,
    SPIDER_FAKE_SCENARIO_WORKER_FAILURE,
    build_fake_spider_codex_executor,
)
from proofgraph_spider_research.end_to_end_lean import (
    LEAN_EXACT_TYPE_AUDIT_MARKER,
    LEAN_TRANSIENT_THREAD_FAILURE_STDERR,
    DeterministicLeanAttemptExecutor,
    build_lean_project_archive,
    resolved_lean_toolchain_digest,
)
from proofgraph_spider_research import end_to_end_lean
from proofgraph_spider_research.end_to_end_runtime import (
    FOUR_TWOS_AUDIT_SOURCE,
    FOUR_TWOS_EXPECTED_RENDERED_TYPE,
    FOUR_TWOS_SOURCE_PATH,
    FOUR_TWOS_THEOREM_NAME,
    SpiderLeanRuntimeConfig,
)
from proofgraph_spider_research.end_to_end_wire import (
    CAMPAIGN_PHASE_COMPLETE,
    CAMPAIGN_PHASE_FORMALIZATION,
    CAMPAIGN_PHASE_LEAN_CHECK,
    CAMPAIGN_PHASE_REPAIR,
    CAMPAIGN_PHASE_STOPPED,
    SPIDER_CAMPAIGN_STATE_TYPE,
    SpiderCampaignState,
    lean_command_digest,
)
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.sweep import exact_six_arm_edge_layer


ROOT = Path(__file__).resolve().parents[1]


class _SimulatedProcessCrash(BaseException):
    """Leave the journal exactly where an abruptly killed process would."""


class _RecordingExecutor:
    def __init__(self, delegate: ResearchAttemptExecutor) -> None:
        self.delegate = delegate
        self.action_digests: list[str] = []

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        self.action_digests.append(action.binding.action_digest)
        return self.delegate.execute(action, resolved_inputs)


class _CrashBeforeCodexRoleExecutor(_RecordingExecutor):
    def __init__(self, delegate: ResearchAttemptExecutor, role: str) -> None:
        super().__init__(delegate)
        self.role = role
        self.crashed = False

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        self.action_digests.append(action.binding.action_digest)
        try:
            task = SpiderCodexRoleTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
        except (TypeError, ValueError):
            task = None
        if not self.crashed and task is not None and task.role == self.role:
            self.crashed = True
            raise _SimulatedProcessCrash(f"crash before {self.role}")
        return self.delegate.execute(action, resolved_inputs)


class _TransientLeanFailureExecutor:
    """Inject the exact host thread crash into bounded Lean attempts."""

    def __init__(
        self,
        delegate: ResearchAttemptExecutor,
        failures: int,
        *,
        replay_rejected: bool = False,
        stderr: bytes = LEAN_TRANSIENT_THREAD_FAILURE_STDERR,
    ) -> None:
        self.delegate = delegate
        self.failures = failures
        self.replay_rejected = replay_rejected
        self.stderr = stderr
        self.injected = 0
        self.action_digests: list[str] = []

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        self.action_digests.append(action.binding.action_digest)
        if self.injected >= self.failures:
            return self.delegate.execute(action, resolved_inputs)
        self.injected += 1
        original = end_to_end_lean._execute_materialized_goal
        worker_call = True

        def fail_worker_once(**kwargs):  # type: ignore[no-untyped-def]
            nonlocal worker_call
            if worker_call:
                worker_call = False
                return ExecutionResult(
                    exit_code=-6,
                    exit_status="signaled",
                    stdout=b"",
                    stderr=self.stderr,
                    wall_time_seconds=0.194,
                    timed_out=False,
                    peak_memory_bytes=1,
                    isolation_backend="test-transient-thread-failure",
                )
            return original(**kwargs)

        with patch.object(
            end_to_end_lean,
            "_execute_materialized_goal",
            side_effect=fail_worker_once,
        ):
            attempt = self.delegate.execute(action, resolved_inputs)
        if not self.replay_rejected:
            return attempt
        assert attempt.check_result is not None
        invalid = replace(
            attempt.check_result,
            check_digest="",
            verdict=ResearchCheckVerdict.INVALID_CANDIDATE,
            checked_output_digests=(),
            reason_codes=("lean-output-invalid",),
        ).with_digest()
        return replace(attempt, check_result=invalid)


class SpiderEndToEndFullRehearsalTests(unittest.TestCase):
    @staticmethod
    def _pass_script() -> str:
        return (
            "from pathlib import Path\n"
            "assert Path('lean').is_dir()\n"
            f'print("{LEAN_EXACT_TYPE_AUDIT_MARKER}")\n'
            f'print("\'{FOUR_TWOS_THEOREM_NAME}\' does not depend on any axioms")\n'
        )

    def _prepare(
        self,
        runtime_root: Path,
        *,
        script_text: str,
        name: str,
        max_repair_rounds: int = 3,
    ):
        store = FilesystemContentAddressedStore(runtime_root / "store")
        base = runtime_root / "base"
        base.mkdir()
        (base / "fake_lean.py").write_text(script_text, encoding="utf-8")
        base_digest = store.put(build_lean_project_archive(base))
        snapshot_digest = store.put(
            b"proofgraph deterministic rehearsal source snapshot\n"
        )
        command = (sys.executable, "fake_lean.py")
        lean_runtime = SpiderLeanRuntimeConfig(
            base_project_payload_digest=base_digest,
            command=command,
            command_digest=lean_command_digest(command),
            toolchain_digest=resolved_lean_toolchain_digest(command),
            max_wall_time_ms=10_000,
            max_peak_memory_bytes=512 * 1024 * 1024,
        )
        plan = SpiderFrontierPlan(
            experiment_id=f"proofgraph.spiders.research.{name}/1",
            classification=f"systems-rehearsal-{name}",
            targets=(exact_six_arm_edge_layer(16)[0],),
            node_limit=20_000,
        )
        config = SpiderEndToEndExperimentConfig(
            experiment_id=plan.experiment_id,
            classification=plan.classification,
            mode=SYSTEMS_REHEARSAL,
            plan_payload_digest=plan.payload_digest,
            repository_snapshot_digest=snapshot_digest,
            backend_manifest_digest=deterministic_full_backend_manifest_digest(
                plan,
                model="gpt-5.6-sol",
                lean_runtime=lean_runtime,
                codex_boundary_profile=SPIDER_FAKE_BOUNDARY_PROFILE,
            ),
            max_repair_rounds=max_repair_rounds,
            terminal_stage=FULL_TERMINAL_STAGE,
        )
        prepared = prepare_spider_end_to_end_experiment(
            ROOT,
            store,
            config,
            plan,
            lean_runtime=lean_runtime,
            codex_boundary_profile=SPIDER_FAKE_BOUNDARY_PROFILE,
        )
        return store, prepared

    @staticmethod
    def _executor_with_selector(
        prepared,
        store,
        selector,
        *,
        lean_executor=None,
    ):
        return SpiderHeterogeneousAttemptExecutor(
            store=store,
            in_process_executor=InProcessResearchExecutor(prepared.registry),
            static_routes=prepared.static_routes,
            codex_executor_factory=lambda action, selected_store: (
                build_fake_spider_codex_executor(
                    action=action,
                    store=selected_store,
                    scenario=selector(
                        SpiderCodexRoleTask.from_bytes(
                            selected_store.get(action.envelope.target_digest)
                        ),
                        action,
                    ),
                )
            ),
            lean_executor=(
                DeterministicLeanAttemptExecutor(store)
                if lean_executor is None
                else lean_executor
            ),
        )

    @staticmethod
    def _executor(prepared, store, *, scenario=SPIDER_FAKE_SCENARIO_VALID):
        return SpiderEndToEndFullRehearsalTests._executor_with_selector(
            prepared,
            store,
            lambda _task, _action: scenario,
        )

    @staticmethod
    def _cursors(result, store):
        marker = f'"type":"{SPIDER_CAMPAIGN_STATE_TYPE}"'.encode("ascii")
        cursors = []
        for digest_value in result.state.opaque_observation_digests:
            payload = store.get(digest_value)
            if marker in payload:
                cursors.append(SpiderCampaignState.from_bytes(payload))
        return tuple(sorted(cursors, key=lambda item: item.ordinal))

    def test_fake_roles_real_lean_boundary_and_audit_reach_complete(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-e2e-full-test-") as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-full-test",
            )
            executor = self._executor(prepared, store)
            ledger_path = runtime_root / "ledger.sqlite3"
            with SQLiteLedger(ledger_path) as ledger:
                journal = ResearchJournal(ledger, store)
                result = ResearchCampaignRunner(
                    journal, executor
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
                observer = ResearchObserver(
                    journal,
                    campaign_digest=prepared.spec.campaign_digest,
                )
                before_snapshot = canonical_json_bytes(observer.snapshot().to_dict())
                before_events = canonical_json_bytes(
                    {
                        "events": [item.to_dict() for item in observer.events()],
                        "schema_version": 1,
                    }
                )
                dossier = observer.terminal_dossier()
                self.assertIsNotNone(dossier)
                assert dossier is not None
                before_dossier = canonical_json_bytes(dossier.to_dict())
                before_cursor = observer.latest_cursor

            with SQLiteLedger(ledger_path) as reopened_ledger:
                reopened = ResearchObserver(
                    ResearchJournal(reopened_ledger, store),
                    campaign_digest=prepared.spec.campaign_digest,
                )
                self.assertEqual(reopened.latest_cursor, before_cursor)
                self.assertEqual(
                    canonical_json_bytes(reopened.snapshot().to_dict()),
                    before_snapshot,
                )
                self.assertEqual(
                    canonical_json_bytes(
                        {
                            "events": [item.to_dict() for item in reopened.events()],
                            "schema_version": 1,
                        }
                    ),
                    before_events,
                )
                reopened_dossier = reopened.terminal_dossier()
                self.assertIsNotNone(reopened_dossier)
                assert reopened_dossier is not None
                self.assertEqual(
                    canonical_json_bytes(reopened_dossier.to_dict()),
                    before_dossier,
                )

            self.assertEqual(result.terminal.stop_reason.value, "no_actions")
            self.assertEqual(result.state.failed_steps, 0)
            self.assertTrue(
                any(
                    item.kind == FINAL_AUDIT_ARTIFACT_KIND
                    for item in result.state.artifacts
                )
            )
            cursors = self._cursors(result, store)
            self.assertEqual(
                max(cursors, key=lambda item: item.ordinal).phase,
                CAMPAIGN_PHASE_COMPLETE,
            )
            self.assertTrue(
                any(
                    item.kind.value == "ready_for_certification"
                    for item in result.state.assessments
                )
            )

    def test_lean_compile_failure_routes_through_repair_then_passes(self) -> None:
        repair_script = (
            "from pathlib import Path\n"
            f"text = Path('lean/{FOUR_TWOS_SOURCE_PATH}').read_text()\n"
            "if 'role=formalizer;round=0' in text:\n"
            "    raise SystemExit(7)\n"
            + self._pass_script()
        )
        with tempfile.TemporaryDirectory(prefix="proofgraph-e2e-repair-test-") as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=repair_script,
                name="e2e-repair-test",
            )
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                result = ResearchCampaignRunner(
                    journal,
                    self._executor(prepared, store),
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
                role_tasks = []
                for terminal in result.journal_state.step_terminals:
                    action = journal.load_proposed_action(terminal.action_digest)
                    try:
                        role_tasks.append(
                            SpiderCodexRoleTask.from_bytes(
                                store.get(action.envelope.target_digest)
                            )
                        )
                    except (TypeError, ValueError):
                        continue
            cursors = self._cursors(result, store)
            self.assertEqual(cursors[-1].phase, CAMPAIGN_PHASE_COMPLETE)
            self.assertIn(CAMPAIGN_PHASE_REPAIR, tuple(item.phase for item in cursors))
            self.assertEqual(cursors[-1].round, 1)
            self.assertEqual(result.state.failed_steps, 1)
            runtime = prepared.adapter.lean_runtime
            self.assertIsNotNone(runtime)
            assert runtime is not None
            lean_tasks = tuple(
                task
                for task in role_tasks
                if task.role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}
            )
            self.assertEqual(
                tuple(task.role for task in lean_tasks),
                (CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR),
            )
            self.assertTrue(
                all(
                    runtime.base_project_payload_digest
                    in task.context_payload_digests
                    for task in lean_tasks
                )
            )
            self.assertTrue(
                all(
                    sha256_digest(FOUR_TWOS_AUDIT_SOURCE)
                    in task.context_payload_digests
                    for task in lean_tasks
                )
            )

    def test_transient_lean_failure_is_journaled_then_retried_once(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-e2e-lean-retry-success-test-"
        ) as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-lean-retry-success-test",
            )
            lean = _TransientLeanFailureExecutor(
                DeterministicLeanAttemptExecutor(store),
                failures=1,
                replay_rejected=True,
            )
            executor = self._executor_with_selector(
                prepared,
                store,
                lambda _task, _action: SPIDER_FAKE_SCENARIO_VALID,
                lean_executor=lean,
            )
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store),
                    executor,
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)

            self.assertEqual(len(lean.action_digests), 2)
            self.assertEqual(len(set(lean.action_digests)), 2)
            terminals = tuple(
                item
                for item in result.journal_state.step_terminals
                if item.action_digest in set(lean.action_digests)
            )
            self.assertEqual(
                tuple(item.outcome.value for item in terminals),
                ("failed", "completed"),
            )
            self.assertTrue(all(item.charged_output_bytes > 0 for item in terminals))
            self.assertEqual(result.state.failed_steps, 1)
            self.assertEqual(result.terminal.stop_reason.value, "no_actions")

            cursors = self._cursors(result, store)
            by_action = {
                item.transition_action_digest: item
                for item in cursors
                if item.transition_action_digest is not None
            }
            retry = by_action[lean.action_digests[0]]
            succeeded = by_action[lean.action_digests[1]]
            self.assertEqual(retry.phase, CAMPAIGN_PHASE_FORMALIZATION)
            self.assertEqual(retry.outcome, "inconclusive")
            self.assertEqual(retry.blocker, "lean-transient-retry-pending")
            self.assertEqual(succeeded.phase, CAMPAIGN_PHASE_LEAN_CHECK)
            self.assertEqual(succeeded.outcome, "advanced")
            self.assertIsNone(succeeded.blocker)
            self.assertEqual(cursors[-1].phase, CAMPAIGN_PHASE_COMPLETE)

            illegal_third_retry = replace(
                retry,
                parent_state_digest=retry.payload_digest,
                transition_action_digest=lean.action_digests[1],
                ordinal=retry.ordinal + 1,
            )
            with self.assertRaisesRegex(
                SpiderEndToEndExperimentError,
                "illegal Lean retry",
            ):
                SpiderEndToEndAdapter._require_cursor_transition(
                    retry,
                    illegal_third_retry,
                    "lean-check-four-twos",
                )

    def test_repeated_transient_lean_failure_stops_after_one_retry(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-e2e-lean-retry-exhausted-test-"
        ) as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-lean-retry-exhausted-test",
            )
            lean = _TransientLeanFailureExecutor(
                DeterministicLeanAttemptExecutor(store),
                failures=2,
            )
            executor = self._executor_with_selector(
                prepared,
                store,
                lambda _task, _action: SPIDER_FAKE_SCENARIO_VALID,
                lean_executor=lean,
            )
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store),
                    executor,
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)

            self.assertEqual(len(lean.action_digests), 2)
            self.assertEqual(len(set(lean.action_digests)), 2)
            terminals = tuple(
                item
                for item in result.journal_state.step_terminals
                if item.action_digest in set(lean.action_digests)
            )
            self.assertEqual(
                tuple(item.outcome.value for item in terminals),
                ("inconclusive", "inconclusive"),
            )
            self.assertEqual(result.state.failed_steps, 2)
            cursors = self._cursors(result, store)
            self.assertEqual(cursors[-1].phase, CAMPAIGN_PHASE_STOPPED)
            self.assertEqual(cursors[-1].blocker, "lean-transient-process-failed")
            self.assertNotIn(
                CAMPAIGN_PHASE_REPAIR,
                tuple(item.phase for item in cursors),
            )
            self.assertEqual(result.terminal.stop_reason.value, "no_actions")

    def test_lookalike_lean_failure_remains_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-e2e-lean-lookalike-test-"
        ) as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-lean-lookalike-test",
            )
            lean = _TransientLeanFailureExecutor(
                DeterministicLeanAttemptExecutor(store),
                failures=1,
                stderr=LEAN_TRANSIENT_THREAD_FAILURE_STDERR + b"extra\n",
            )
            executor = self._executor_with_selector(
                prepared,
                store,
                lambda _task, _action: SPIDER_FAKE_SCENARIO_VALID,
                lean_executor=lean,
            )
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store),
                    executor,
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)

            self.assertEqual(len(lean.action_digests), 1)
            self.assertEqual(result.state.failed_steps, 1)
            cursors = self._cursors(result, store)
            self.assertEqual(cursors[-1].phase, CAMPAIGN_PHASE_STOPPED)
            self.assertEqual(cursors[-1].blocker, "lean-check-invalid")
            self.assertNotIn(
                CAMPAIGN_PHASE_REPAIR,
                tuple(item.phase for item in cursors),
            )
            self.assertEqual(result.terminal.stop_reason.value, "no_actions")

    def test_repair_transition_accepts_only_exact_idempotent_candidate(self) -> None:
        def digest(character: str) -> str:
            return f"sha256:{character * 64}"

        parent = SpiderCampaignState(
            campaign_descriptor_digest=digest("a"),
            parent_state_digest=digest("b"),
            transition_action_digest=digest("c"),
            ordinal=20,
            phase=CAMPAIGN_PHASE_REPAIR,
            round=2,
            outcome="advanced",
            blocker=None,
            selected_task_claim_digest=digest("d"),
            lean_goal_payload_digest=digest("e"),
            lean_source_payload_digest=digest("f"),
            lean_check_payload_digest=digest("0"),
            role_payload_digests=(digest("1"), digest("2")),
        )
        idempotent = SpiderCampaignState(
            campaign_descriptor_digest=parent.campaign_descriptor_digest,
            parent_state_digest=parent.payload_digest,
            transition_action_digest=digest("3"),
            ordinal=parent.ordinal + 1,
            phase=CAMPAIGN_PHASE_FORMALIZATION,
            round=parent.round,
            outcome="advanced",
            blocker=None,
            selected_task_claim_digest=parent.selected_task_claim_digest,
            lean_goal_payload_digest=parent.lean_goal_payload_digest,
            lean_source_payload_digest=parent.lean_source_payload_digest,
            role_payload_digests=parent.role_payload_digests,
        )
        SpiderEndToEndAdapter._require_cursor_transition(
            parent,
            idempotent,
            REPAIR_FOUR_TWOS_ACTION_KIND,
        )

        changed = replace(
            idempotent,
            lean_goal_payload_digest=digest("4"),
            lean_source_payload_digest=digest("5"),
            role_payload_digests=(*parent.role_payload_digests, digest("6")),
        )
        SpiderEndToEndAdapter._require_cursor_transition(
            parent,
            changed,
            REPAIR_FOUR_TWOS_ACTION_KIND,
        )

        tampered = (
            replace(
                idempotent,
                role_payload_digests=parent.role_payload_digests[:-1],
            ),
            replace(
                idempotent,
                role_payload_digests=(parent.role_payload_digests[0], digest("7")),
            ),
            replace(
                idempotent,
                lean_goal_payload_digest=digest("4"),
                lean_source_payload_digest=digest("5"),
            ),
            replace(
                idempotent,
                role_payload_digests=(*parent.role_payload_digests, digest("6")),
            ),
        )
        for child in tampered:
            with self.subTest(child=child.payload_digest):
                with self.assertRaisesRegex(
                    SpiderEndToEndExperimentError,
                    "repair transition changed its role history",
                ):
                    SpiderEndToEndAdapter._require_cursor_transition(
                        parent,
                        child,
                        REPAIR_FOUR_TWOS_ACTION_KIND,
                    )

    def test_retryable_constructor_failure_is_journaled_then_succeeds(self) -> None:
        constructor_actions: list[str] = []

        def scenario(task, action):  # type: ignore[no-untyped-def]
            if task.role != CODEX_ROLE_CONSTRUCTOR:
                return SPIDER_FAKE_SCENARIO_VALID
            constructor_actions.append(action.binding.action_digest)
            return (
                SPIDER_FAKE_SCENARIO_WORKER_FAILURE
                if len(constructor_actions) == 1
                else SPIDER_FAKE_SCENARIO_VALID
            )

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-e2e-codex-retry-success-test-"
        ) as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-codex-retry-success-test",
            )
            expected_retry_allowance = MAX_CODEX_RETRIES_PER_ROLE_OCCURRENCE * (
                4 + prepared.config.max_repair_rounds
            )
            expected_lean_retry_allowance = (
                MAX_LEAN_TRANSIENT_RETRIES_PER_CHECK
                * (1 + prepared.config.max_repair_rounds)
            )
            self.assertEqual(
                prepared.spec.limits.max_steps,
                len(prepared.plan.targets)
                + 12
                + 2 * prepared.config.max_repair_rounds
                + expected_retry_allowance
                + expected_lean_retry_allowance,
            )
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store),
                    self._executor_with_selector(prepared, store, scenario),
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)

            self.assertEqual(len(constructor_actions), 2)
            self.assertEqual(len(set(constructor_actions)), 2)
            terminals = tuple(
                item
                for item in result.journal_state.step_terminals
                if item.action_digest in set(constructor_actions)
            )
            self.assertEqual(
                tuple(item.outcome.value for item in terminals),
                ("inconclusive", "completed"),
            )
            self.assertTrue(all(item.charged_output_bytes > 0 for item in terminals))
            self.assertEqual(
                result.journal_state.total_output_bytes,
                sum(
                    item.charged_output_bytes
                    for item in result.journal_state.step_terminals
                ),
            )
            self.assertEqual(result.state.failed_steps, 1)
            self.assertEqual(result.terminal.stop_reason.value, "no_actions")

            cursors = self._cursors(result, store)
            by_action = {
                item.transition_action_digest: item
                for item in cursors
                if item.transition_action_digest is not None
            }
            retry = by_action[constructor_actions[0]]
            succeeded = by_action[constructor_actions[1]]
            self.assertEqual(retry.phase, "explore-four-twos")
            self.assertEqual(retry.outcome, "inconclusive")
            self.assertEqual(
                retry.blocker,
                "codex-constructor-retry-pending",
            )
            self.assertEqual(succeeded.phase, "explore-four-twos")
            self.assertEqual(succeeded.outcome, "advanced")
            self.assertIsNone(succeeded.blocker)
            self.assertTrue(
                any(
                    item.kind == CODEX_RESEARCH_ARTIFACT_KIND
                    and item.producer_attempt == constructor_actions[1]
                    for item in result.state.artifacts
                )
            )

            changed_history = replace(
                retry,
                role_payload_digests=(prepared.config.payload_digest,),
            )
            with self.assertRaisesRegex(
                SpiderEndToEndExperimentError,
                "illegal Codex retry",
            ):
                SpiderEndToEndAdapter._require_cursor_transition(
                    cursors[retry.ordinal - 1],
                    changed_history,
                    EXPLORE_FOUR_TWOS_ACTION_KIND,
                )
            third_retry = replace(
                retry,
                parent_state_digest=retry.payload_digest,
                transition_action_digest=constructor_actions[1],
                ordinal=retry.ordinal + 1,
            )
            with self.assertRaisesRegex(
                SpiderEndToEndExperimentError,
                "illegal Codex retry",
            ):
                SpiderEndToEndAdapter._require_cursor_transition(
                    retry,
                    third_retry,
                    EXPLORE_FOUR_TWOS_ACTION_KIND,
                )
            persisted_marker = replace(
                succeeded,
                outcome="inconclusive",
                blocker="codex-constructor-retry-pending",
            )
            with self.assertRaisesRegex(
                SpiderEndToEndExperimentError,
                "illegal Codex retry",
            ):
                SpiderEndToEndAdapter._require_cursor_transition(
                    retry,
                    persisted_marker,
                    EXPLORE_FOUR_TWOS_ACTION_KIND,
                )

    def test_retryable_constructor_failure_stops_after_exactly_one_retry(self) -> None:
        constructor_actions: list[str] = []

        def scenario(task, action):  # type: ignore[no-untyped-def]
            if task.role == CODEX_ROLE_CONSTRUCTOR:
                constructor_actions.append(action.binding.action_digest)
                return SPIDER_FAKE_SCENARIO_WORKER_FAILURE
            return SPIDER_FAKE_SCENARIO_VALID

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-e2e-codex-retry-exhausted-test-"
        ) as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-codex-retry-exhausted-test",
            )
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                result = ResearchCampaignRunner(
                    journal,
                    self._executor_with_selector(prepared, store, scenario),
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
                first_terminal = next(
                    item
                    for item in result.journal_state.step_terminals
                    if item.action_digest == constructor_actions[0]
                )
                first_attempt = journal.load_checked_attempt(
                    action_digest=first_terminal.action_digest,
                    submission_digest=first_terminal.submission_digest,
                    telemetry_digest=first_terminal.telemetry_digest,
                    check_result_digest=first_terminal.check_result_digest,
                )

            self.assertEqual(len(constructor_actions), 2)
            self.assertEqual(len(set(constructor_actions)), 2)
            terminals = tuple(
                item
                for item in result.journal_state.step_terminals
                if item.action_digest in set(constructor_actions)
            )
            self.assertEqual(
                tuple(item.outcome.value for item in terminals),
                ("inconclusive", "inconclusive"),
            )
            self.assertEqual(result.state.failed_steps, 2)
            terminal = self._cursors(result, store)[-1]
            self.assertEqual(terminal.phase, CAMPAIGN_PHASE_STOPPED)
            self.assertEqual(terminal.blocker, "codex-constructor-failed")
            self.assertEqual(result.terminal.stop_reason.value, "no_actions")
            self.assertFalse(
                any(
                    item.kind == CODEX_RESEARCH_ARTIFACT_KIND
                    for item in result.state.artifacts
                )
            )

            observation_binding = prepared.adapter._codex_run_observation(
                first_attempt
            )
            self.assertIsNotNone(observation_binding)
            assert observation_binding is not None
            observation = observation_binding[1]
            self.assertTrue(
                prepared.adapter._codex_failure_is_retryable(
                    first_attempt,
                    observation,
                )
            )
            retryable = (
                "invalid_events",
                "invalid_manifest",
                "invalid_schema",
                "launch_failed",
                "process_failed",
                "timed_out",
            )
            for status in retryable:
                with self.subTest(status=status):
                    telemetry = replace(
                        observation.telemetry,
                        status=status,
                        diagnostic=f"synthetic-{status}",
                        timed_out=status == "timed_out",
                        limit_exceeded=None,
                    )
                    classified = replace(
                        observation,
                        status=status,
                        telemetry=telemetry,
                    )
                    self.assertTrue(
                        prepared.adapter._codex_failure_is_retryable(
                            first_attempt,
                            classified,
                        )
                    )
            nonretryable = (
                "channel_limit_exceeded",
                "input_tampered",
                "invalid_output",
                "policy_rejected",
                "tool_policy_violated",
            )
            for status in nonretryable:
                with self.subTest(status=status):
                    telemetry = replace(
                        observation.telemetry,
                        status=status,
                        diagnostic=f"synthetic-{status}",
                        timed_out=False,
                        limit_exceeded=(
                            "stdout"
                            if status == "channel_limit_exceeded"
                            else None
                        ),
                    )
                    classified = replace(
                        observation,
                        status=status,
                        telemetry=telemetry,
                    )
                    self.assertFalse(
                        prepared.adapter._codex_failure_is_retryable(
                            first_attempt,
                            classified,
                        )
                    )

    def test_malformed_model_output_stops_honestly(self) -> None:
        constructor_actions: list[str] = []

        def scenario(task, action):  # type: ignore[no-untyped-def]
            if task.role == CODEX_ROLE_CONSTRUCTOR:
                constructor_actions.append(action.binding.action_digest)
                return SPIDER_FAKE_SCENARIO_MALFORMED_OUTPUT
            return SPIDER_FAKE_SCENARIO_VALID

        with tempfile.TemporaryDirectory(prefix="proofgraph-e2e-invalid-test-") as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-invalid-test",
            )
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store),
                    self._executor_with_selector(prepared, store, scenario),
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
            self.assertEqual(len(constructor_actions), 1)
            terminal = self._cursors(result, store)[-1]
            self.assertEqual(terminal.phase, CAMPAIGN_PHASE_STOPPED)
            self.assertEqual(terminal.blocker, "codex-constructor-failed")
            self.assertEqual(result.terminal.stop_reason.value, "no_actions")
            self.assertEqual(result.state.failed_steps, 1)

    def test_repair_round_exhaustion_stops_without_audit_or_claiming_success(self) -> None:
        always_failing_script = "raise SystemExit(7)\n"
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-e2e-repair-exhausted-test-"
        ) as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=always_failing_script,
                name="e2e-repair-exhausted-test",
                max_repair_rounds=1,
            )
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store),
                    self._executor(prepared, store),
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)

            terminal = self._cursors(result, store)[-1]
            self.assertEqual(terminal.phase, CAMPAIGN_PHASE_STOPPED)
            self.assertEqual(terminal.blocker, "lean-repair-rounds-exhausted")
            self.assertEqual(terminal.round, 1)
            self.assertEqual(result.terminal.stop_reason.value, "no_actions")
            self.assertEqual(result.state.failed_steps, 2)
            self.assertFalse(
                any(
                    item.kind == FINAL_AUDIT_ARTIFACT_KIND
                    for item in result.state.artifacts
                )
            )
            self.assertFalse(
                any(
                    item.kind.value == "ready_for_certification"
                    for item in result.state.assessments
                )
            )

    def test_process_crash_reopens_open_falsifier_decision_without_reruns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-e2e-resume-test-") as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-resume-test",
            )
            ledger_path = runtime_root / "ledger.sqlite3"
            crashing = _CrashBeforeCodexRoleExecutor(
                self._executor(prepared, store),
                CODEX_ROLE_FALSIFIER,
            )
            with self.assertRaisesRegex(
                _SimulatedProcessCrash,
                "crash before falsifier",
            ):
                with SQLiteLedger(ledger_path) as ledger:
                    ResearchCampaignRunner(
                        ResearchJournal(ledger, store),
                        crashing,
                    ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
            self.assertTrue(crashing.crashed)

            reopened_store = FilesystemContentAddressedStore(runtime_root / "store")
            resumed_executor = _RecordingExecutor(
                self._executor(prepared, reopened_store)
            )
            with SQLiteLedger(ledger_path) as reopened_ledger:
                journal = ResearchJournal(reopened_ledger, reopened_store)
                partial = journal.resume(prepared.spec.campaign_digest)
                self.assertIsNone(partial.campaign_terminal)
                open_decision = partial.open_decision
                if open_decision is None:
                    self.fail("simulated crash did not retain its open decision")

                committed_action_digests = tuple(
                    item.action_digest for item in partial.step_terminals
                )
                self.assertGreater(len(committed_action_digests), 0)
                self.assertEqual(
                    tuple(crashing.action_digests[:-1]),
                    committed_action_digests,
                )
                self.assertEqual(
                    crashing.action_digests[-1],
                    open_decision.selected_action_digest,
                )

                committed_roles: list[str] = []
                for digest_value in committed_action_digests:
                    action = journal.load_proposed_action(digest_value)
                    try:
                        task = SpiderCodexRoleTask.from_bytes(
                            reopened_store.get(action.envelope.target_digest)
                        )
                    except (TypeError, ValueError):
                        continue
                    committed_roles.append(task.role)
                self.assertIn(CODEX_ROLE_CONSTRUCTOR, committed_roles)

                open_action = journal.load_proposed_action(
                    open_decision.selected_action_digest
                )
                open_task = SpiderCodexRoleTask.from_bytes(
                    reopened_store.get(open_action.envelope.target_digest)
                )
                self.assertEqual(open_task.role, CODEX_ROLE_FALSIFIER)

                result = ResearchCampaignRunner(
                    journal,
                    resumed_executor,
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)

                final_action_digests = tuple(
                    item.action_digest for item in result.journal_state.step_terminals
                )
                self.assertEqual(
                    final_action_digests[: len(committed_action_digests)],
                    committed_action_digests,
                )
                self.assertEqual(
                    resumed_executor.action_digests[0],
                    open_decision.selected_action_digest,
                )
                self.assertTrue(
                    set(committed_action_digests).isdisjoint(
                        resumed_executor.action_digests
                    )
                )
                self.assertEqual(
                    len(final_action_digests),
                    len(set(final_action_digests)),
                )
                self.assertEqual(
                    set(final_action_digests),
                    {
                        item.action_digest
                        for item in result.state.completed_actions
                    },
                )
                self.assertEqual(
                    journal.resume(prepared.spec.campaign_digest),
                    result.journal_state,
                )
                self.assertEqual(
                    self._cursors(result, reopened_store)[-1].phase,
                    CAMPAIGN_PHASE_COMPLETE,
                )

                terminal_replay = _RecordingExecutor(
                    self._executor(prepared, reopened_store)
                )
                repeated = ResearchCampaignRunner(journal, terminal_replay).run(
                    prepared.spec,
                    prepared.initial_graph,
                    prepared.adapter,
                )
                self.assertEqual(repeated, result)
                self.assertEqual(terminal_replay.action_digests, [])

    def test_campaign_step_budget_seals_after_two_durable_transitions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-e2e-budget-test-") as temporary:
            runtime_root = Path(temporary)
            store, prepared = self._prepare(
                runtime_root,
                script_text=self._pass_script(),
                name="e2e-budget-test",
            )
            bounded_spec = replace(
                prepared.spec,
                campaign_digest="",
                limits=ResearchCampaignLimits(
                    max_steps=2,
                    max_failures=2,
                    max_wall_time_ms=prepared.spec.limits.max_wall_time_ms,
                    max_total_output_bytes=(
                        prepared.spec.limits.max_total_output_bytes
                    ),
                ),
            ).with_digest()
            recording = _RecordingExecutor(self._executor(prepared, store))
            with SQLiteLedger(runtime_root / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                result = ResearchCampaignRunner(journal, recording).run(
                    bounded_spec,
                    prepared.initial_graph,
                    prepared.adapter,
                )
                self.assertEqual(
                    journal.resume(bounded_spec.campaign_digest),
                    result.journal_state,
                )

            self.assertIs(
                result.terminal.stop_reason,
                ResearchStopReason.STEP_LIMIT,
            )
            self.assertEqual(result.state.completed_steps, 2)
            self.assertEqual(result.state.failed_steps, 0)
            self.assertEqual(len(recording.action_digests), 2)
            self.assertEqual(
                tuple(
                    item.action_digest
                    for item in result.journal_state.step_terminals
                ),
                tuple(recording.action_digests),
            )
            self.assertFalse(
                any(
                    item.kind == FINAL_AUDIT_ARTIFACT_KIND
                    for item in result.state.artifacts
                )
            )
            self.assertFalse(
                any(
                    item.kind.value == "ready_for_certification"
                    for item in result.state.assessments
                )
            )


if __name__ == "__main__":
    unittest.main()
