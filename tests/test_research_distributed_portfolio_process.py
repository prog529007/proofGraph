from __future__ import annotations

import multiprocessing
from pathlib import Path
import queue
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.coverage import CoverageRelation, obligation_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import CoverageCertificate, CoverageObligation, ScopeRef
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.distributed_campaign_fleet import (
    DistributedCampaignSlot,
    ExperimentalDistributedCampaignFleet,
)
from proofgraph_research.distributed_http import (
    DistributedHTTPClient,
    DistributedWorkerPrincipal,
    FencedBrokerService,
    create_distributed_server,
    serve_in_thread,
)
from proofgraph_research.distributed_portfolio import (
    ChildCampaignShardSpec,
    PortfolioShardPlan,
    issue_coordinator_join_receipt,
    load_terminal_child_campaign_dossier,
    parent_join_evidence,
    prepare_coordinator_join,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_research.distributed_worker import DistributedWorkerAgent
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStopReason,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    bind_check_outcome,
)

from tests import test_research_experimental_sqlite_broker as broker_fixtures
from tests.test_research_distributed_portfolio import (
    SyntheticExactUnionCoverageValidator,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _OneActionChildAdapter(broker_fixtures.DurableFixtureAdapter):
    def __init__(self, action: ProposedResearchAction) -> None:
        self.action = action

    def propose_actions(self, state, resolved_observations):  # type: ignore[no-untyped-def]
        del resolved_observations
        return () if state.completed_steps else (self.action,)


class _ParentJoinAdapter:
    interface_version = "research.domain-adapter/1"
    adapter_id = "portfolio-parent"
    coordinator_derivation_identity_digest = digest("portfolio-parent-coordinator")

    def __init__(self, action: ProposedResearchAction) -> None:
        self.action = action

    def propose_actions(self, state, resolved_observations):  # type: ignore[no-untyped-def]
        del resolved_observations
        return () if state.completed_steps else (self.action,)

    def derive_delta(self, state, attempt, resolved_inputs):  # type: ignore[no-untyped-def]
        del state, resolved_inputs
        if attempt.submission is None or attempt.check_result is None:
            raise AssertionError("parent join fixture requires one checked submission")
        evidence_digest = attempt.submission.outputs[0].payload_digest
        return DerivedResearchDelta(
            ResearchGraphDelta(
                action_digest=attempt.action.binding.action_digest,
                check_result_digest=attempt.check_result.check_digest,
                artifacts=(),
                claims=(),
                edges=(),
                assessments=(),
                opaque_observation_digests=(evidence_digest,),
            ).with_digest()
        )


class _PortfolioProcessExecutor:
    def __init__(self, outputs, started, release) -> None:  # type: ignore[no-untyped-def]
        self.outputs = outputs
        self.started = started
        self.release = release

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del resolved_inputs
        if self.started is not None:
            self.started.put(action.binding.action_digest)
        if self.release is not None and not self.release.wait(timeout=10):
            raise RuntimeError("portfolio child overlap gate timed out")
        payload = self.outputs[action.binding.action_digest]
        media_type = (
            "application/vnd.proofgraph.parent-join-evidence+json"
            if action.binding.action_kind == "join-lemmas"
            else "application/octet-stream"
        )
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            ((media_type, payload),),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("portfolio-process-check-valid",),
            ),
        )
        return CheckedResearchAttempt(
            action,
            submission,
            ResearchNodeTelemetry(
                action.envelope.payload_digest,
                action.binding.worker_identity_digest,
                "submitted",
                submission.payload_digest,
                "",
                "measured",
                2,
                4096,
                0,
                0,
            ),
            check,
        )


def _portfolio_worker_process(
    base_url: str,
    bearer: str,
    consumer: str,
    route: tuple[str, str],
    cache: str,
    spool: str,
    outputs,  # type: ignore[no-untyped-def]
    started,  # type: ignore[no-untyped-def]
    release,  # type: ignore[no-untyped-def]
    results,  # type: ignore[no-untyped-def]
) -> None:
    try:
        agent = DistributedWorkerAgent(
            DistributedHTTPClient(base_url, bearer, timeout_seconds=10),
            consumer_id=consumer,
            capabilities=(route,),
            attempt_executor=_PortfolioProcessExecutor(outputs, started, release),
            cache=FilesystemContentAddressedStore(Path(cache)),
            spool_directory=Path(spool),
            heartbeat_interval_seconds=0.05,
            retry_delay_seconds=0.01,
        )
        run = agent.run_once()
        results.put((consumer, run.status, run.work_digest))
    except BaseException as exc:
        results.put((consumer, "error", f"{type(exc).__name__}:{exc}"))
        raise


class DistributedPortfolioProcessTests(unittest.TestCase):
    @staticmethod
    def _limits() -> ResearchCampaignLimits:
        return ResearchCampaignLimits(
            max_steps=2,
            max_failures=1,
            max_wall_time_ms=30_000,
            max_total_output_bytes=64 * 1024 * 1024,
        )

    @staticmethod
    def _budget() -> ResearchResourceBudget:
        return ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=1024 * 1024,
            max_total_output_bytes=4 * 1024 * 1024,
            max_wall_time_ms=10_000,
            max_peak_memory_bytes=256 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        )

    def _spawn_once(
        self,
        *,
        context,  # type: ignore[no-untyped-def]
        base_url: str,
        bearer: str,
        route: tuple[str, str],
        root: Path,
        label: str,
        outputs: dict[str, bytes],
        started=None,  # type: ignore[no-untyped-def]
        release=None,  # type: ignore[no-untyped-def]
    ):
        results = context.Queue()
        process = context.Process(
            target=_portfolio_worker_process,
            args=(
                base_url,
                bearer,
                label,
                route,
                str(root / f"{label}-cache"),
                str(root / f"{label}-spool"),
                outputs,
                started,
                release,
                results,
            ),
        )
        process.start()
        return process, results

    def test_overlapping_children_feed_one_checked_distributed_parent_join(self) -> None:
        fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(methodName="runTest")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        root = fixture.root
        ledger = SQLiteLedger(root / "portfolio-process-journal.sqlite3")
        self.addCleanup(ledger.close)
        journal = ResearchJournal(ledger, fixture.store)
        runner = ResearchCampaignRunner(
            journal, broker_fixtures.UnusedAttemptExecutor()
        )
        fence = CoordinatorFence.acquire(root / "portfolio-process-fence")
        self.addCleanup(fence.close)
        coordinator = FencedDistributedResearchCoordinator(
            ExperimentalDistributedResearchCoordinator(runner, fixture.broker),
            fence,
        )

        route = (
            fixture.action.binding.worker_identity_digest,
            fixture.action.binding.checker_identity_digest,
        )
        principal = DistributedWorkerPrincipal(
            "portfolio-process-principal",
            "P" * 64,
            digest("portfolio-process-bootstrap"),
            (route,),
        )
        server = create_distributed_server(
            "127.0.0.1",
            0,
            FencedBrokerService(fixture.broker, fence),
            (principal,),
        )
        server_thread, base_url = serve_in_thread(server)

        def close_server() -> None:
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=5)

        self.addCleanup(close_server)

        parent_initial = ResearchInitialGraph(
            root_question_digest=digest("portfolio-parent-question"),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        parent_spec = ResearchCampaignSpec(
            root_question_digest=parent_initial.root_question_digest,
            initial_state_digest=parent_initial.initial_state_digest,
            initial_frontier_digest=parent_initial.initial_state_digest,
            adapter_id=_ParentJoinAdapter.adapter_id,
            limits=self._limits(),
        ).with_digest()

        child_slots = []
        child_specs = []
        child_actions = []
        child_scopes = []
        for index in range(2):
            initial = ResearchInitialGraph(
                root_question_digest=digest(f"portfolio-child-question-{index}"),
                artifacts=(),
                claims=(),
                edges=(),
                assessments=(),
                opaque_observation_digests=(),
            ).with_digest()
            spec = ResearchCampaignSpec(
                root_question_digest=initial.root_question_digest,
                initial_state_digest=initial.initial_state_digest,
                initial_frontier_digest=initial.initial_state_digest,
                adapter_id=broker_fixtures.DurableFixtureAdapter.adapter_id,
                limits=self._limits(),
            ).with_digest()
            action = fixture._action(
                frontier_digest=initial.initial_state_digest,
                include_new_inputs=True,
            )
            adapter = _OneActionChildAdapter(action)
            child_slots.append(
                DistributedCampaignSlot(
                    spec=spec,
                    initial_graph=initial,
                    adapter=adapter,
                )
            )
            child_specs.append(spec)
            child_actions.append(action)
            child_scopes.append(
                ScopeRef(
                    domain_pack_and_version="synthetic.portfolio@1",
                    normalized_scope_digest=digest(f"portfolio-child-scope-{index}"),
                    scope_payload={"lemma": index},
                )
            )

        validator = SyntheticExactUnionCoverageValidator()
        parent_scope = ScopeRef(
            domain_pack_and_version="synthetic.portfolio@1",
            normalized_scope_digest=digest("portfolio-parent-scope"),
            scope_payload={"theorem": "parent"},
        )
        shards = tuple(
            ChildCampaignShardSpec(
                shard_id=f"lemma-{index:02d}",
                parent_campaign_digest=parent_spec.campaign_digest,
                parent_root_question_digest=parent_spec.root_question_digest,
                child_campaign_spec=child_specs[index],
                child_scope=child_scopes[index],
                required_stop_reason=ResearchStopReason.NO_ACTIONS,
            ).with_digest()
            for index in range(2)
        )
        obligation = CoverageObligation(
            parent_scope=parent_scope,
            child_scopes=tuple(item.child_scope for item in shards),
            relation=CoverageRelation.EXACT_UNION_COVERAGE.value,
        )
        plan = PortfolioShardPlan(
            parent_campaign_spec=parent_spec,
            parent_scope=parent_scope,
            coordinator_identity_digest=(
                _ParentJoinAdapter.coordinator_derivation_identity_digest
            ),
            child_shards=shards,
            coverage_obligation=obligation,
            coverage_validator_digest=validator.validator_digest,
            join_action_kind="join-lemmas",
            join_strategy_id="coordinator",
            join_worker_identity_digest=route[0],
            join_checker_capability="durable-check",
            join_checker_identity_digest=route[1],
        ).with_digest()

        child_fleet = ExperimentalDistributedCampaignFleet(
            coordinator,
            tuple(child_slots),
        )
        opened = child_fleet.tick()
        self.assertEqual(len(opened.published), 2)

        context = multiprocessing.get_context("spawn")
        started = context.Queue()
        release = context.Event()
        outputs = {
            action.binding.action_digest: f"child-{index}-candidate".encode()
            for index, action in enumerate(child_actions)
        }
        processes = []
        result_queues = []
        for index in range(2):
            process, results = self._spawn_once(
                context=context,
                base_url=base_url,
                bearer=principal.bearer_token,
                route=route,
                root=root,
                label=f"portfolio-child-worker-{index}",
                outputs=outputs,
                started=started,
                release=release,
            )
            processes.append(process)
            result_queues.append(results)
        claimed = set()
        for _ in range(2):
            try:
                claimed.add(started.get(timeout=10))
            except queue.Empty:
                self.fail("portfolio children did not hold overlapping leases")
        self.assertEqual(claimed, set(outputs))
        self.assertEqual(fixture.broker.counts.leased, 2)
        release.set()
        for process, results in zip(processes, result_queues, strict=True):
            process.join(timeout=15)
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
                self.fail("portfolio child worker survived its time bound")
            self.assertEqual(process.exitcode, 0)
            self.assertEqual(results.get(timeout=5)[1], "completed")

        settled = child_fleet.tick()
        self.assertTrue(settled.all_terminal)
        self.assertEqual(len(settled.imported), 2)
        child_journals = {
            spec.campaign_digest: journal for spec in child_specs
        }
        dossiers = tuple(
            load_terminal_child_campaign_dossier(
                plan,
                shard.shard_digest,
                journal,
            )
            for shard in plan.child_shards
        )
        coverage_payload = validator.payload(obligation)
        coverage_certificate = CoverageCertificate(
            obligation_digest=obligation_digest(obligation),
            certificate_type="synthetic/ExactPortfolioUnion@1",
            payload_digest=sha256_digest(coverage_payload),
        )
        preparation = prepare_coordinator_join(
            plan,
            dossiers,
            child_journals,
            coverage_certificate,
            coverage_payload,
            validator,
        )
        handoff = preparation.handoff
        input_blobs = (
            ResearchOutputBlob.capture(
                "application/vnd.proofgraph.join-handoff+json",
                handoff.to_bytes(),
            ),
            ResearchOutputBlob.capture(
                "application/vnd.proofgraph.coverage+json",
                coverage_payload,
            ),
            *(
                ResearchOutputBlob.capture(
                    "application/vnd.proofgraph.child-dossier+json",
                    dossier.to_bytes(),
                )
                for dossier in dossiers
            ),
        )
        by_digest = {item.payload_digest: item for item in input_blobs}
        self.assertEqual(
            tuple(sorted(set(by_digest) - {handoff.payload_digest})),
            handoff.context_payload_digests,
        )
        envelope = ResearchNodeEnvelope(
            node_id="portfolio-parent-join",
            frontier_digest=parent_initial.initial_state_digest,
            target_digest=handoff.payload_digest,
            context_digests=handoff.context_payload_digests,
            instruction="Validate and consume the exact two-child handoff.",
            budget=self._budget(),
            tool_policy=ResearchToolPolicy(digest("portfolio-sandbox"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id=_ParentJoinAdapter.adapter_id,
            action_kind=plan.join_action_kind,
            strategy_id=plan.join_strategy_id,
            worker_identity_digest=plan.join_worker_identity_digest,
            checker_capability=plan.join_checker_capability,
            checker_identity_digest=plan.join_checker_identity_digest,
        ).with_digest()
        parent_action = ProposedResearchAction(
            binding,
            envelope,
            tuple(by_digest[key] for key in sorted(by_digest)),
        )
        evidence = parent_join_evidence(plan, handoff, parent_action)
        parent_adapter = _ParentJoinAdapter(parent_action)
        parent_fleet = ExperimentalDistributedCampaignFleet(
            coordinator,
            (
                DistributedCampaignSlot(
                    spec=parent_spec,
                    initial_graph=parent_initial,
                    adapter=parent_adapter,
                ),
            ),
        )
        parent_opened = parent_fleet.tick()
        self.assertEqual(len(parent_opened.published), 1, parent_opened)
        parent_process, parent_results = self._spawn_once(
            context=context,
            base_url=base_url,
            bearer=principal.bearer_token,
            route=route,
            root=root,
            label="portfolio-parent-worker",
            outputs={parent_action.binding.action_digest: evidence.to_bytes()},
        )
        parent_process.join(timeout=15)
        if parent_process.is_alive():
            parent_process.terminate()
            parent_process.join(timeout=5)
            self.fail("portfolio parent worker survived its time bound")
        self.assertEqual(parent_process.exitcode, 0)
        self.assertEqual(parent_results.get(timeout=5)[1], "completed")
        parent_settled = parent_fleet.tick()
        self.assertEqual(len(parent_settled.imported), 1)
        self.assertTrue(parent_settled.all_terminal)

        receipt = issue_coordinator_join_receipt(
            handoff,
            dossiers,
            child_journals,
            coverage_payload,
            validator,
            journal,
        )
        replay = issue_coordinator_join_receipt(
            handoff,
            dossiers,
            child_journals,
            coverage_payload,
            validator,
            journal,
        )
        self.assertEqual(receipt, replay)
        self.assertEqual(receipt.join_evidence_payload_digest, evidence.payload_digest)
        self.assertEqual(receipt.authority_effect, "none")
        self.assertFalse(receipt.closure_created)
        self.assertEqual(fixture.broker.counts.acknowledged, 3)


if __name__ == "__main__":
    unittest.main()
