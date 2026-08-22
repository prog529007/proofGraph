from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.models import CheckedResearchAttempt, ProposedResearchAction
from proofgraph_spider_research.end_to_end_codex import CODEX_ROLE_FORMALIZER
from proofgraph_spider_research.end_to_end_fakes import SPIDER_FAKE_BOUNDARY_PROFILE
from proofgraph_spider_research.end_to_end_lean import (
    LEAN_EXACT_TYPE_AUDIT_MARKER,
    build_lean_source_archive,
)
from proofgraph_spider_research.end_to_end_runtime import SpiderLeanRuntimeConfig
from proofgraph_spider_research.end_to_end_v5_codex import (
    EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
    FourTwosV5CodexRoleTask,
)
from proofgraph_spider_research.end_to_end_v5_executor import (
    FourTwosV5HeterogeneousAttemptExecutor,
)
from proofgraph_spider_research.end_to_end_v5_experiment import (
    SpiderV5ExperimentConfig,
    deterministic_v5_backend_manifest_digest,
    prepare_spider_v5_experiment,
    v5_schedule_max_steps,
)
from proofgraph_spider_research.end_to_end_v5_fakes import (
    FOUR_TWOS_V5_FAKE_BOUNDARY_PROFILE,
    FOUR_TWOS_V5_FAKE_SCENARIO_VALID,
    FOUR_TWOS_V5_FAKE_SCENARIO_WORKER_FAILURE,
    build_fake_four_twos_v5_codex_executor,
)
from proofgraph_spider_research.end_to_end_v5_lean import (
    V5DeterministicLeanAttemptExecutor,
    V5LeanGoal,
    V5_LEAN_CHECK_ACTION_KIND,
    V5_LEAN_ROOT_SOURCE_PATH,
    resolved_lean_toolchain_digest,
)
from proofgraph_spider_research.end_to_end_v5_wire import (
    FOUR_TWOS_V5_LEAF_SPECS,
    FOUR_TWOS_V5_PREASSEMBLY_SPECS,
    V5_CAMPAIGN_STATE_TYPE,
    V5_STAGE_COMPLETE,
    V5_STAGE_STOPPED,
    CheckedLeanModuleManifest,
    V5CampaignState,
)
from proofgraph_spider_research.end_to_end_wire import lean_command_digest
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.sweep import exact_six_arm_edge_layer


ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ALLOWED_AXIOMS = ("Classical.choice", "Quot.sound", "propext")


class _Crash(BaseException):
    pass


class _CrashOnce:
    def __init__(self, delegate, *, action_kind: str) -> None:
        self.delegate = delegate
        self.action_kind = action_kind
        self.crashed = False

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        if not self.crashed and action.binding.action_kind == self.action_kind:
            self.crashed = True
            raise _Crash("synthetic process termination")
        return self.delegate.execute(action, resolved_inputs)


class _CrashBeforeSecondLeaf:
    def __init__(self, delegate) -> None:
        self.delegate = delegate
        self.crashed = False
        self.context_digests: tuple[str, ...] = ()
        self.checked_source_payload_digests: tuple[str, ...] = ()

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        try:
            task = FourTwosV5CodexRoleTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
        except (KeyError, TypeError, ValueError):
            task = None
        if (
            not self.crashed
            and task is not None
            and task.role == CODEX_ROLE_FORMALIZER
            and task.obligation_id == FOUR_TWOS_V5_LEAF_SPECS[1].obligation_id
        ):
            self.crashed = True
            self.context_digests = action.envelope.context_digests
            receipts = []
            for digest in self.context_digests:
                try:
                    receipts.append(
                        CheckedLeanModuleManifest.from_bytes(resolved_inputs[digest])
                    )
                except (TypeError, ValueError):
                    continue
            self.checked_source_payload_digests = tuple(
                receipt.source_payload_digest for receipt in receipts
            )
            raise _Crash("crash after the first leaf receipt committed")
        return self.delegate.execute(action, resolved_inputs)


class SpiderV5FullCampaignTests(unittest.TestCase):
    @staticmethod
    def _fake_lean_script() -> bytes:
        return (
            "from pathlib import Path\n"
            f"root = Path('lean/{V5_LEAN_ROOT_SOURCE_PATH}').read_text()\n"
            "audit_module = root.strip().split()[1]\n"
            "audit = Path('lean', *audit_module.split('.')).with_suffix('.lean')\n"
            "theorem = next(line.split()[-1] for line in audit.read_text().splitlines() if line.startswith('#print axioms '))\n"
            f"print({LEAN_EXACT_TYPE_AUDIT_MARKER!r})\n"
            "print(chr(39) + theorem + chr(39) + "
            f"' depends on axioms: [{',\\n '.join(RUNTIME_ALLOWED_AXIOMS)}]')\n"
        ).encode("utf-8")

    def _prepare(
        self,
        runtime_root: Path,
        *,
        repairs: int = 1,
        lean_script: bytes | None = None,
    ):
        store = FilesystemContentAddressedStore(runtime_root / "cas")
        base = build_lean_source_archive(
            {
                "fake_lean.py": (
                    self._fake_lean_script() if lean_script is None else lean_script
                ),
                "lakefile.toml": b'name = "FakeV5Full"\n',
                "lean-toolchain": b"fake\n",
                "lean/ProofGraphSpiderUniversal.lean": (
                    b"import ProofGraphSpiderUniversal.FourTwosV5Goals\n"
                ),
            }
        )
        base_digest = store.put(base)
        snapshot_digest = store.put(b"synthetic result-free v5 model snapshot\n")
        command = (sys.executable, "fake_lean.py")
        runtime = SpiderLeanRuntimeConfig(
            base_project_payload_digest=base_digest,
            command=command,
            command_digest=lean_command_digest(command),
            toolchain_digest=resolved_lean_toolchain_digest(command),
            allowed_axioms=RUNTIME_ALLOWED_AXIOMS,
            max_wall_time_ms=10_000,
            max_peak_memory_bytes=512 * 1024 * 1024,
        )
        plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.four-twos-v5-test/1",
            classification="systems-rehearsal-four-twos-v5",
            targets=(exact_six_arm_edge_layer(16)[0],),
            node_limit=20_000,
        )
        config = SpiderV5ExperimentConfig(
            experiment_id=plan.experiment_id,
            classification=plan.classification,
            mode="systems-rehearsal",
            plan_payload_digest=plan.payload_digest,
            repository_snapshot_digest=snapshot_digest,
            backend_manifest_digest=deterministic_v5_backend_manifest_digest(
                plan,
                model="gpt-5.6-sol",
                lean_runtime=runtime,
                codex_boundary_profile=FOUR_TWOS_V5_FAKE_BOUNDARY_PROFILE,
            ),
            max_repair_rounds=repairs,
        )
        prepared = prepare_spider_v5_experiment(
            ROOT,
            store,
            config,
            plan,
            lean_runtime=runtime,
            codex_boundary_profile=FOUR_TWOS_V5_FAKE_BOUNDARY_PROFILE,
        )
        return store, prepared

    @staticmethod
    def _executor(prepared, store, selector=lambda _task: FOUR_TWOS_V5_FAKE_SCENARIO_VALID):
        return FourTwosV5HeterogeneousAttemptExecutor(
            store=store,
            in_process_executor=InProcessResearchExecutor(prepared.registry),
            static_routes=prepared.static_routes,
            codex_executor_factory=lambda action, selected_store: (
                build_fake_four_twos_v5_codex_executor(
                    action=action,
                    store=selected_store,
                    scenario=selector(
                        FourTwosV5CodexRoleTask.from_bytes(
                            selected_store.get(action.envelope.target_digest)
                        )
                    ),
                )
            ),
            lean_executor=V5DeterministicLeanAttemptExecutor(store),
        )

    @staticmethod
    def _v5_cursors(result, store) -> tuple[V5CampaignState, ...]:
        marker = f'"type":"{V5_CAMPAIGN_STATE_TYPE}"'.encode("ascii")
        cursors = []
        for digest in result.state.opaque_observation_digests:
            payload = store.get(digest)
            if marker in payload:
                cursors.append(V5CampaignState.from_bytes(payload))
        return tuple(sorted(cursors, key=lambda item: item.ordinal))

    def test_fake_success_reaches_complete_with_all_six_receipts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-v5-full-") as tmp:
            root = Path(tmp)
            store, prepared = self._prepare(root, repairs=0)
            with SQLiteLedger(root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store), self._executor(prepared, store)
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
            cursors = self._v5_cursors(result, store)
            self.assertEqual(cursors[-1].stage, V5_STAGE_COMPLETE)
            self.assertEqual(result.terminal.stop_reason.value, "no_actions")
            expected_actions = v5_schedule_max_steps(prepared.plan, 0) - 1
            self.assertEqual(result.state.completed_steps, expected_actions)
            self.assertEqual(
                prepared.spec.limits.max_steps,
                result.state.completed_steps + 1,
            )
            self.assertEqual(len(cursors[-1].completed_receipt_digests), 5)
            self.assertIsNotNone(cursors[-1].assembly_receipt_digest)
            obligation_claims = tuple(
                item
                for item in result.state.claims
                if item.kind.startswith("lemma_obligation: ")
            )
            self.assertEqual(len(obligation_claims), 6)
            self.assertEqual(len({item.kind for item in obligation_claims}), 6)
            receipts = [
                CheckedLeanModuleManifest.from_bytes(store.get(digest))
                for digest in cursors[-1].completed_receipt_digests
            ]
            assembly_receipt = CheckedLeanModuleManifest.from_bytes(
                store.get(cursors[-1].assembly_receipt_digest)  # type: ignore[arg-type]
            )
            checked_goals = tuple(
                V5LeanGoal.from_bytes(store.get(receipt.v5_goal_payload_digest))
                for receipt in (*receipts, assembly_receipt)
            )
            self.assertTrue(checked_goals)
            self.assertTrue(
                all(
                    goal.lean_goal.allowed_axioms == RUNTIME_ALLOWED_AXIOMS
                    for goal in checked_goals
                )
            )
            self.assertEqual(
                tuple(len(goal.support_source_paths) for goal in checked_goals),
                (0, 1, 2, 3, 4, 5),
            )
            self.assertEqual(
                assembly_receipt.v5_goal_payload_digest,
                checked_goals[-1].payload_digest,
            )
            assembly_goal = checked_goals[-1]
            expected_assembly_supports = tuple(
                sorted(
                    (
                        spec.source_path,
                        receipt.source_payload_digest,
                    )
                    for spec, receipt in zip(
                        FOUR_TWOS_V5_PREASSEMBLY_SPECS,
                        receipts,
                        strict=True,
                    )
                )
            )
            self.assertEqual(
                tuple(
                    zip(
                        assembly_goal.support_source_paths,
                        assembly_goal.support_source_payload_digests,
                        strict=True,
                    )
                ),
                expected_assembly_supports,
            )
            self.assertEqual(
                tuple(item.obligation_spec_digest for item in receipts[1:]),
                tuple(item.payload_digest for item in FOUR_TWOS_V5_LEAF_SPECS),
            )

    def test_worker_failure_stops_on_one_leaf_and_retains_siblings(self) -> None:
        failed = FOUR_TWOS_V5_LEAF_SPECS[2].obligation_id

        def selector(task: FourTwosV5CodexRoleTask) -> str:
            if task.role == CODEX_ROLE_FORMALIZER and task.obligation_id == failed:
                return FOUR_TWOS_V5_FAKE_SCENARIO_WORKER_FAILURE
            return FOUR_TWOS_V5_FAKE_SCENARIO_VALID

        with tempfile.TemporaryDirectory(prefix="proofgraph-v5-stop-") as tmp:
            root = Path(tmp)
            store, prepared = self._prepare(root)
            with SQLiteLedger(root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store), self._executor(prepared, store, selector)
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
            cursor = self._v5_cursors(result, store)[-1]
            self.assertEqual(cursor.stage, V5_STAGE_STOPPED)
            self.assertEqual(cursor.active_obligation_id, failed)
            self.assertEqual(len(cursor.completed_receipt_digests), 3)

    def test_leaf_compile_failure_repairs_only_that_leaf_then_completes(self) -> None:
        target = FOUR_TWOS_V5_LEAF_SPECS[0].obligation_id
        script = self._fake_lean_script().replace(
            f"print({LEAN_EXACT_TYPE_AUDIT_MARKER!r})\n".encode(),
            (
                "candidate_module = next(line.split()[1] for line in "
                "audit.read_text().splitlines() if line.startswith('import '))\n"
                "candidate = Path('lean', *candidate_module.split('.')).with_suffix('.lean').read_text()\n"
                f"if 'obligation={target};role=formalizer' in candidate:\n"
                "    raise SystemExit(7)\n"
                f"print({LEAN_EXACT_TYPE_AUDIT_MARKER!r})\n"
            ).encode(),
        )
        with tempfile.TemporaryDirectory(prefix="proofgraph-v5-repair-") as tmp:
            root = Path(tmp)
            store, prepared = self._prepare(root, repairs=1, lean_script=script)
            with SQLiteLedger(root / "ledger.sqlite3") as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store), self._executor(prepared, store)
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
            cursors = self._v5_cursors(result, store)
            self.assertEqual(cursors[-1].stage, V5_STAGE_COMPLETE)
            repair_cursors = tuple(
                item for item in cursors if item.stage == "repair-obligation"
            )
            self.assertEqual(len(repair_cursors), 1)
            self.assertEqual(repair_cursors[0].active_obligation_id, target)
            self.assertEqual(repair_cursors[0].active_repair_round, 1)

    def test_resume_from_open_branch_decision_finishes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-v5-resume-") as tmp:
            root = Path(tmp)
            store, prepared = self._prepare(root)
            ledger_path = root / "ledger.sqlite3"
            base_executor = self._executor(prepared, store)
            crash = _CrashOnce(
                base_executor,
                action_kind=EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
            )
            with self.assertRaises(_Crash), SQLiteLedger(ledger_path) as ledger:
                ResearchCampaignRunner(ResearchJournal(ledger, store), crash).run(
                    prepared.spec, prepared.initial_graph, prepared.adapter
                )
            with SQLiteLedger(ledger_path) as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store), base_executor
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
            self.assertTrue(crash.crashed)
            self.assertEqual(self._v5_cursors(result, store)[-1].stage, V5_STAGE_COMPLETE)

    def test_resume_after_committed_leaf_receipt_finishes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-v5-leaf-resume-") as tmp:
            root = Path(tmp)
            store, prepared = self._prepare(root)
            ledger_path = root / "ledger.sqlite3"
            base_executor = self._executor(prepared, store)
            crash = _CrashBeforeSecondLeaf(base_executor)
            with self.assertRaises(_Crash), SQLiteLedger(ledger_path) as ledger:
                ResearchCampaignRunner(ResearchJournal(ledger, store), crash).run(
                    prepared.spec, prepared.initial_graph, prepared.adapter
                )
            with SQLiteLedger(ledger_path) as ledger:
                result = ResearchCampaignRunner(
                    ResearchJournal(ledger, store), base_executor
                ).run(prepared.spec, prepared.initial_graph, prepared.adapter)
            self.assertTrue(crash.crashed)
            self.assertTrue(crash.checked_source_payload_digests)
            self.assertTrue(
                set(crash.checked_source_payload_digests).issubset(
                    crash.context_digests
                )
            )
            cursors = self._v5_cursors(result, store)
            self.assertTrue(any(len(item.completed_receipt_digests) >= 2 for item in cursors))
            self.assertEqual(cursors[-1].stage, V5_STAGE_COMPLETE)


if __name__ == "__main__":
    unittest.main()
