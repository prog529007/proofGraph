from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignError, ResearchCampaignRunner
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.distributed_contract import (
    LocalResearchWorkExchange,
    ResearchWorkExchangeError,
    ResearchWorkOrder,
    work_order_for_open_decision,
)
from proofgraph_research.journal import (
    LEGACY_STEP_DECISION_PROFILE,
    STEP_DECISION_RECORD_KIND,
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStepDecision,
    ResearchStopReason,
)
from proofgraph_research.models import (
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
)
from proofgraph_research.observer import ResearchObserver


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class FixtureChecker:
    interface_version = "research.checker/1"
    capability = "fixture-check"

    def check(self, envelope, submission, resolved_inputs):  # type: ignore[no-untyped-def]
        if set(resolved_inputs) != {
            envelope.target_digest,
            *envelope.context_digests,
        }:
            raise ValueError("hidden or missing input")
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("fixture-valid",),
        )


class InvalidFixtureChecker(FixtureChecker):
    def check(self, envelope, submission, resolved_inputs):  # type: ignore[no-untyped-def]
        super().check(envelope, submission, resolved_inputs)
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.INVALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("fixture-invalid",),
        )


class TwoStepAdapter:
    interface_version = "research.domain-adapter/1"
    adapter_id = "fixture"
    coordinator_derivation_identity_digest = digest("fixture-derivation-v1")

    def __init__(
        self,
        *,
        coordinator_derivation_identity_digest: str | None = None,
    ) -> None:
        if coordinator_derivation_identity_digest is not None:
            self.coordinator_derivation_identity_digest = (
                coordinator_derivation_identity_digest
            )
        self.proposed_at_steps: list[int] = []

    def _action(
        self,
        state,
        *,
        suffix: str,
        payload: bytes,
    ) -> ProposedResearchAction:  # type: ignore[no-untyped-def]
        target = ResearchOutputBlob.capture("application/octet-stream", payload)
        envelope = ResearchNodeEnvelope(
            node_id=f"research-{suffix}",
            frontier_digest=state.frontier_digest,
            target_digest=target.payload_digest,
            context_digests=(),
            instruction=f"Run deterministic fixture action {suffix}.",
            budget=ResearchResourceBudget(
                max_output_blobs=2,
                max_output_blob_bytes=1024,
                max_total_output_bytes=1024,
                max_wall_time_ms=1000,
                max_peak_memory_bytes=1024 * 1024,
                max_tool_calls=0,
                max_network_requests=0,
            ),
            tool_policy=ResearchToolPolicy(digest("sandbox"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id=self.adapter_id,
            action_kind="search",
            strategy_id="fixture-worker",
            worker_identity_digest=digest("worker"),
            checker_capability="fixture-check",
            checker_identity_digest=digest("checker"),
        ).with_digest()
        return ProposedResearchAction(binding, envelope, (target,))

    def propose_actions(self, state, resolved_observations):  # type: ignore[no-untyped-def]
        self.proposed_at_steps.append(state.completed_steps)
        if state.completed_steps == 0:
            if resolved_observations:
                raise AssertionError("initial state unexpectedly has observations")
            return (
                self._action(state, suffix="step-0", payload=b"target-0"),
                self._action(state, suffix="distractor-0", payload=b"distractor"),
            )
        if state.completed_steps == 1:
            if len(resolved_observations) != 1:
                raise AssertionError("step one did not receive its learned observation")
            return (self._action(state, suffix="step-1", payload=b"target-1"),)
        return ()

    def derive_delta(self, state, attempt, resolved_inputs):  # type: ignore[no-untyped-def]
        suffix = str(state.completed_steps)
        observation = ResearchOutputBlob.capture(
            "application/json",
            f'{{"learned_step":{suffix}}}'.encode("ascii"),
        )
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=(
                None
                if attempt.check_result is None
                else attempt.check_result.check_digest
            ),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(observation.payload_digest,),
        ).with_digest()
        return DerivedResearchDelta(delta, (observation,))


class RawOutputObservationAdapter(TwoStepAdapter):
    """Feed an output byte-for-byte into the next adaptive proposal."""

    coordinator_derivation_identity_digest = digest("raw-output-derivation-v1")

    def propose_actions(self, state, resolved_observations):  # type: ignore[no-untyped-def]
        self.proposed_at_steps.append(state.completed_steps)
        if state.completed_steps == 0:
            return (self._action(state, suffix="step-0", payload=b"target-0"),)
        if tuple(resolved_observations.values()) != (b"research-step-0",):
            raise AssertionError("raw worker observation was not materialized")
        return ()

    def derive_delta(self, state, attempt, resolved_inputs):  # type: ignore[no-untyped-def]
        assert attempt.submission is not None
        output_digest = attempt.submission.outputs[0].payload_digest
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=(
                None
                if attempt.check_result is None
                else attempt.check_result.check_digest
            ),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(output_digest,),
        ).with_digest()
        return DerivedResearchDelta(delta)


class ExcessiveFrontierAdapter(TwoStepAdapter):
    coordinator_derivation_identity_digest = digest("excessive-frontier-derivation-v1")

    def propose_actions(self, state, resolved_observations):  # type: ignore[no-untyped-def]
        action = self._action(state, suffix="too-many", payload=b"too-many")
        return (action,) * 10_001


class SourceFallbackTwoStepAdapter(TwoStepAdapter):
    """Legacy local adapter with no explicit semantic-configuration closure."""

    coordinator_derivation_identity_digest = None


class ResearchCampaignLoopTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.ledger_path = root / "research.sqlite3"
        self.ledger = SQLiteLedger(self.ledger_path)
        self.store = FilesystemContentAddressedStore(root / "objects")
        self.journal = ResearchJournal(self.ledger, self.store)
        self.initial_graph = ResearchInitialGraph(
            root_question_digest=digest("question"),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()

    def tearDown(self) -> None:
        self.ledger.close()
        self.temporary.cleanup()

    def spec(
        self,
        *,
        max_failures: int = 3,
        max_total_output_bytes: int = 100_000,
    ) -> ResearchCampaignSpec:
        return ResearchCampaignSpec(
            root_question_digest=self.initial_graph.root_question_digest,
            initial_state_digest=self.initial_graph.initial_state_digest,
            initial_frontier_digest=self.initial_graph.initial_state_digest,
            adapter_id="fixture",
            limits=ResearchCampaignLimits(
                max_steps=5,
                max_failures=max_failures,
                max_wall_time_ms=10_000,
                max_total_output_bytes=max_total_output_bytes,
            ),
        ).with_digest()

    def executor(
        self,
        calls: list[str],
        *,
        fail: bool = False,
        checker=None,  # type: ignore[no-untyped-def]
        duplicate_outputs: bool = False,
    ):  # type: ignore[no-untyped-def]
        def worker(envelope):  # type: ignore[no-untyped-def]
            calls.append(envelope.node_id)
            if fail:
                raise RuntimeError("fixture failure")
            if duplicate_outputs:
                payload = envelope.node_id.encode("ascii")
                return (
                    ("application/octet-stream", payload),
                    ("application/x-proofgraph-duplicate", payload),
                )
            return (("application/octet-stream", envelope.node_id.encode("ascii")),)

        tick = 0

        def monotonic() -> int:
            nonlocal tick
            value = tick
            tick += 1_000_000
            return value

        registry = ResearchComponentRegistry(
            workers={digest("worker"): worker},
            checkers={digest("checker"): checker or FixtureChecker()},
        )
        return InProcessResearchExecutor(
            registry,
            monotonic_ns=monotonic,
            peak_memory_bytes=lambda: 4096,
        )

    def test_two_step_loop_uses_ordered_first_and_resumes_idempotently(self) -> None:
        calls: list[str] = []
        adapter = TwoStepAdapter()
        spec = self.spec()
        runner = ResearchCampaignRunner(self.journal, self.executor(calls))
        result = runner.run(spec, self.initial_graph, adapter)

        self.assertEqual(calls, ["research-step-0", "research-step-1"])
        self.assertEqual(adapter.proposed_at_steps, [0, 1, 2])
        self.assertEqual(result.state.completed_steps, 2)
        self.assertEqual(result.state.failed_steps, 0)
        self.assertEqual(len(result.state.opaque_observation_digests), 2)
        self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
        self.assertEqual(
            result.journal_state.decisions[0].selected_action_digest,
            result.journal_state.decisions[0].candidate_action_digests[0],
        )
        for terminal in result.journal_state.step_terminals:
            for output_digest in terminal.quarantined_blob_digests:
                self.assertEqual(
                    self.store.get(output_digest),
                    self.store.get_quarantined(output_digest),
                )
        for observation_digest in result.state.opaque_observation_digests:
            self.assertTrue(self.store.get(observation_digest))
        self.assertFalse(self.store.contains(digest("distractor")))

        repeated = runner.run(spec, self.initial_graph, adapter)
        self.assertEqual(repeated, result)
        self.assertEqual(calls, ["research-step-0", "research-step-1"])
        self.assertEqual(adapter.proposed_at_steps, [0, 1, 2])

    def test_live_run_replays_only_at_open_and_seal(self) -> None:
        calls: list[str] = []
        adapter = TwoStepAdapter()
        spec = self.spec()
        runner = ResearchCampaignRunner(self.journal, self.executor(calls))

        with patch.object(
            runner,
            "_replay_state",
            wraps=runner._replay_state,
        ) as replay:
            result = runner.run(spec, self.initial_graph, adapter)

        # Every durable append still validates through ResearchJournal.  The
        # semantic graph is reconstructed cold once when opening and once when
        # sealing, rather than once again after every completed step.
        self.assertEqual(replay.call_count, 2)
        cold_state = runner._replay_state(
            self.journal.resume(spec.campaign_digest)
        )
        self.assertEqual(result.state, cold_state)

    def test_open_decision_resumes_without_reproposing_the_step(self) -> None:
        calls: list[str] = []
        adapter = TwoStepAdapter()
        spec = self.spec()
        self.journal.persist_initial_graph(self.initial_graph)
        self.journal.append_campaign(spec)
        initial = self.journal.resume(spec.campaign_digest).initial_state
        proposals = adapter.propose_actions(initial, {})
        for proposal in proposals:
            self.journal.persist_proposed_action(proposal)
        selected = proposals[0]
        decision = ResearchStepDecision(
            campaign_digest=spec.campaign_digest,
            ordinal=0,
            frontier_digest=initial.frontier_digest,
            coordinator_derivation_identity_digest=(
                adapter.coordinator_derivation_identity_digest
            ),
            candidate_action_digests=tuple(
                item.binding.action_digest for item in proposals
            ),
            selected_action_digest=selected.binding.action_digest,
            selected_envelope_digest=selected.envelope.payload_digest,
            input_blob_digests=(selected.envelope.target_digest,),
            new_input_blob_digests=(selected.envelope.target_digest,),
        ).with_digest()
        self.journal.append_decision(decision)

        result = ResearchCampaignRunner(
            self.journal,
            self.executor(calls),
        ).run(spec, self.initial_graph, adapter)
        self.assertEqual(calls, ["research-step-0", "research-step-1"])
        # Manual proposal at step zero, then runner proposals only at states 1 and 2.
        self.assertEqual(adapter.proposed_at_steps, [0, 1, 2])
        self.assertEqual(result.state.completed_steps, 2)

    def test_local_exchange_can_execute_and_idempotently_return_an_open_step(self) -> None:
        calls: list[str] = []
        adapter = TwoStepAdapter()
        spec = self.spec()
        executor = self.executor(calls)
        runner = ResearchCampaignRunner(self.journal, executor)

        opened = runner.advance_to_open_decision(spec, self.initial_graph, adapter)
        self.assertIsInstance(opened, ResearchStepDecision)
        assert type(opened) is ResearchStepDecision
        self.assertEqual(calls, [])
        self.assertEqual(
            runner.advance_to_open_decision(spec, self.initial_graph, adapter),
            opened,
        )
        self.assertEqual(adapter.proposed_at_steps, [0])

        work, action = work_order_for_open_decision(
            self.journal,
            spec.campaign_digest,
            adapter=adapter,
        )
        exchange = LocalResearchWorkExchange(self.store)
        exchange.publish(work, action)
        claim = exchange.claim("local-worker-1", digest("worker"))
        self.assertIsNotNone(claim)
        assert claim is not None
        attempt = executor.execute(claim.action, claim.resolved_inputs())
        completion = exchange.complete(claim, attempt)
        self.assertEqual(completion.work_digest, work.work_digest)

        terminal = runner.accept_work_completion(
            spec.campaign_digest,
            adapter,
            work,
            completion,
            attempt,
        )
        self.assertEqual(terminal.action_digest, opened.selected_action_digest)
        self.assertEqual(
            runner.accept_work_completion(
                spec.campaign_digest,
                adapter,
                work,
                completion,
                attempt,
            ),
            terminal,
        )
        self.assertEqual(self.journal.resume(spec.campaign_digest).completed_steps, 1)

        second = runner.advance_to_open_decision(spec, self.initial_graph, adapter)
        self.assertIsInstance(second, ResearchStepDecision)
        assert type(second) is ResearchStepDecision
        self.assertEqual(second.ordinal, 1)
        result = runner.run(spec, self.initial_graph, adapter)
        self.assertEqual(calls, ["research-step-0", "research-step-1"])
        self.assertEqual(adapter.proposed_at_steps, [0, 1, 2])
        self.assertEqual(result.state.completed_steps, 2)

    def test_admission_closing_during_proposal_does_not_commit_decision(self) -> None:
        adapter = TwoStepAdapter()
        spec = self.spec()
        runner = ResearchCampaignRunner(self.journal, self.executor([]))
        gate = iter((True, True, False))

        opened = runner.advance_to_open_decision(
            spec,
            self.initial_graph,
            adapter,
            admission_open=lambda: next(gate),
        )

        self.assertIsNone(opened)
        retained = self.journal.resume(spec.campaign_digest)
        self.assertEqual(retained.decisions, ())
        self.assertEqual(retained.step_terminals, ())
        self.assertIsNone(retained.campaign_terminal)

        resumed = runner.advance_to_open_decision(
            spec,
            self.initial_graph,
            adapter,
            admission_open=lambda: True,
        )
        self.assertIsInstance(resumed, ResearchStepDecision)

    def test_in_flight_completion_cannot_cross_adapter_derivation_upgrade(self) -> None:
        calls: list[str] = []
        original = TwoStepAdapter()
        upgraded = TwoStepAdapter(
            coordinator_derivation_identity_digest=digest(
                "fixture-derivation-v2"
            )
        )
        spec = self.spec()
        executor = self.executor(calls)
        runner = ResearchCampaignRunner(self.journal, executor)
        opened = runner.advance_to_open_decision(
            spec,
            self.initial_graph,
            original,
        )
        self.assertIsInstance(opened, ResearchStepDecision)
        assert type(opened) is ResearchStepDecision

        with self.assertRaisesRegex(
            ResearchWorkExchangeError,
            "coordinator derivation identity differs",
        ):
            work_order_for_open_decision(
                self.journal,
                spec.campaign_digest,
                adapter=upgraded,
            )

        work, action = work_order_for_open_decision(
            self.journal,
            spec.campaign_digest,
            adapter=original,
        )
        exchange = LocalResearchWorkExchange(self.store)
        exchange.publish(work, action)
        claim = exchange.claim("local-worker-1", digest("worker"))
        assert claim is not None
        attempt = executor.execute(claim.action, claim.resolved_inputs())
        completion = exchange.complete(claim, attempt)

        with self.assertRaisesRegex(
            ResearchCampaignError,
            "decision coordinator derivation identity differs",
        ):
            runner.accept_work_completion(
                spec.campaign_digest,
                upgraded,
                work,
                completion,
                attempt,
            )
        self.assertEqual(
            self.journal.resume(spec.campaign_digest).open_decision,
            opened,
        )

        terminal = runner.accept_work_completion(
            spec.campaign_digest,
            original,
            work,
            completion,
            attempt,
        )
        self.assertEqual(
            runner.accept_work_completion(
                spec.campaign_digest,
                original,
                work,
                completion,
                attempt,
            ),
            terminal,
        )
        with self.assertRaisesRegex(
            ResearchCampaignError,
            "decision coordinator derivation identity differs",
        ):
            runner.accept_work_completion(
                spec.campaign_digest,
                upgraded,
                work,
                completion,
                attempt,
            )

    def test_source_fallback_remains_local_only(self) -> None:
        calls: list[str] = []
        adapter = SourceFallbackTwoStepAdapter()
        spec = self.spec()
        executor = self.executor(calls)
        runner = ResearchCampaignRunner(self.journal, executor)
        opened = runner.advance_to_open_decision(
            spec,
            self.initial_graph,
            adapter,
        )
        self.assertIsInstance(opened, ResearchStepDecision)
        assert type(opened) is ResearchStepDecision

        with self.assertRaisesRegex(
            ResearchWorkExchangeError,
            "explicitly declared coordinator derivation identity",
        ):
            work_order_for_open_decision(
                self.journal,
                spec.campaign_digest,
                adapter=adapter,
            )

        action = self.journal.load_proposed_action(opened.selected_action_digest)
        work = ResearchWorkOrder.bind(opened, action)
        exchange = LocalResearchWorkExchange(self.store)
        exchange.publish(work, action)
        claim = exchange.claim("local-worker-1", digest("worker"))
        assert claim is not None
        attempt = executor.execute(claim.action, claim.resolved_inputs())
        completion = exchange.complete(claim, attempt)
        with self.assertRaisesRegex(
            ResearchCampaignError,
            "explicitly declared coordinator derivation identity",
        ):
            runner.accept_work_completion(
                spec.campaign_digest,
                adapter,
                work,
                completion,
                attempt,
            )
        self.assertEqual(
            self.journal.resume(spec.campaign_digest).open_decision,
            opened,
        )

        result = runner.run(spec, self.initial_graph, adapter)
        self.assertEqual(result.state.completed_steps, 2)
        self.assertEqual(
            calls,
            ["research-step-0", "research-step-0", "research-step-1"],
        )

    def test_legacy_open_decision_is_readable_but_cannot_resume_or_publish(self) -> None:
        adapter = TwoStepAdapter()
        spec = self.spec()
        self.journal.persist_initial_graph(self.initial_graph)
        self.journal.append_campaign(spec)
        state = self.journal.resume(spec.campaign_digest).initial_state
        proposals = adapter.propose_actions(state, {})
        selected = proposals[0]
        for proposal in proposals:
            self.journal.persist_proposed_action(
                ProposedResearchAction(proposal.binding, proposal.envelope)
            )
        self.journal.persist_proposed_action(selected)
        legacy = ResearchStepDecision(
            campaign_digest=spec.campaign_digest,
            ordinal=0,
            frontier_digest=state.frontier_digest,
            coordinator_derivation_identity_digest=None,
            candidate_action_digests=tuple(
                item.binding.action_digest for item in proposals
            ),
            selected_action_digest=selected.binding.action_digest,
            selected_envelope_digest=selected.envelope.payload_digest,
            input_blob_digests=(selected.envelope.target_digest,),
            new_input_blob_digests=(selected.envelope.target_digest,),
            profile=LEGACY_STEP_DECISION_PROFILE,
        ).with_digest()
        self.journal.ledger.append_record(
            STEP_DECISION_RECORD_KIND,
            canonical_json_bytes(legacy.to_dict()),
            identity_field="decision_digest",
            expected_id=legacy.decision_digest,
        )
        self.assertEqual(
            self.journal.resume(spec.campaign_digest).open_decision,
            legacy,
        )

        runner = ResearchCampaignRunner(self.journal, self.executor([]))
        with self.assertRaisesRegex(
            ResearchCampaignError,
            "decision coordinator derivation identity differs",
        ):
            runner.advance_to_open_decision(
                spec,
                self.initial_graph,
                adapter,
            )
        with self.assertRaisesRegex(
            ResearchWorkExchangeError,
            "coordinator derivation identity differs",
        ):
            work_order_for_open_decision(
                self.journal,
                spec.campaign_digest,
                adapter=adapter,
            )
        self.assertEqual(
            self.journal.resume(spec.campaign_digest).open_decision,
            legacy,
        )

    def test_orphan_attempt_components_do_not_commit_state_and_are_reexecuted(self) -> None:
        calls: list[str] = []
        adapter = TwoStepAdapter()
        spec = self.spec()
        self.journal.persist_initial_graph(self.initial_graph)
        self.journal.append_campaign(spec)
        initial = self.journal.resume(spec.campaign_digest).initial_state
        proposals = adapter.propose_actions(initial, {})
        selected = proposals[0]
        for proposal in proposals:
            self.journal.persist_proposed_action(
                ProposedResearchAction(proposal.binding, proposal.envelope)
            )
        self.journal.persist_proposed_action(selected)
        decision = ResearchStepDecision(
            campaign_digest=spec.campaign_digest,
            ordinal=0,
            frontier_digest=initial.frontier_digest,
            coordinator_derivation_identity_digest=(
                adapter.coordinator_derivation_identity_digest
            ),
            candidate_action_digests=tuple(
                item.binding.action_digest for item in proposals
            ),
            selected_action_digest=selected.binding.action_digest,
            selected_envelope_digest=selected.envelope.payload_digest,
            input_blob_digests=(selected.envelope.target_digest,),
            new_input_blob_digests=(selected.envelope.target_digest,),
        ).with_digest()
        self.journal.append_decision(decision)

        persisted_action = self.journal.load_proposed_action(
            decision.selected_action_digest
        )
        resolved = {
            persisted_action.envelope.target_digest: self.store.get(
                persisted_action.envelope.target_digest
            )
        }
        executor = self.executor(calls)
        orphan_attempt = executor.execute(persisted_action, resolved)
        orphan_delta = adapter.derive_delta(initial, orphan_attempt, resolved)
        assert orphan_attempt.check_result is not None
        self.journal.persist_attempt(orphan_attempt)
        self.journal.persist_derived_delta(
            orphan_delta,
            promoted_output_digests=(
                orphan_attempt.check_result.checked_output_digests
            ),
        )
        open_state = self.journal.resume(spec.campaign_digest)
        self.assertEqual(open_state.step_terminals, ())
        self.assertEqual(open_state.open_decision, decision)

        result = ResearchCampaignRunner(self.journal, executor).run(
            spec,
            self.initial_graph,
            adapter,
        )
        self.assertEqual(
            calls,
            ["research-step-0", "research-step-0", "research-step-1"],
        )
        self.assertEqual(result.state.completed_steps, 2)

    def test_worker_failure_commits_inconclusive_research_and_hits_failure_limit(self) -> None:
        calls: list[str] = []
        adapter = TwoStepAdapter()
        spec = self.spec(max_failures=1)
        result = ResearchCampaignRunner(
            self.journal,
            self.executor(calls, fail=True),
        ).run(spec, self.initial_graph, adapter)
        self.assertEqual(calls, ["research-step-0"])
        self.assertEqual(adapter.proposed_at_steps, [0])
        self.assertEqual(result.state.completed_steps, 1)
        self.assertEqual(result.state.failed_steps, 1)
        self.assertIs(result.terminal.stop_reason, ResearchStopReason.FAILURE_LIMIT)
        self.assertEqual(result.journal_state.step_terminals[0].outcome.value, "failed")
        self.assertEqual(result.state.claims, ())
        self.assertEqual(result.state.edges, ())

        snapshot = ResearchObserver(
            self.journal,
            campaign_digest=spec.campaign_digest,
        ).snapshot()
        observed = snapshot.attempts[0]
        self.assertEqual(observed.diagnostic, "worker-failed:RuntimeError")
        self.assertIsNotNone(observed.failure_facts)
        assert observed.failure_facts is not None
        self.assertEqual(
            (
                observed.failure_facts[0].stage,
                observed.failure_facts[0].code,
                observed.failure_facts[0].detail,
            ),
            ("worker", "worker-failed", "RuntimeError"),
        )
        self.assertEqual(self.journal.resume(spec.campaign_digest), result.journal_state)

    def test_output_limit_is_reserved_before_any_worker_or_candidate_blob_write(self) -> None:
        calls: list[str] = []
        adapter = TwoStepAdapter()
        result = ResearchCampaignRunner(
            self.journal,
            self.executor(calls),
        ).run(
            self.spec(max_total_output_bytes=1),
            self.initial_graph,
            adapter,
        )
        self.assertEqual(calls, [])
        self.assertIs(result.terminal.stop_reason, ResearchStopReason.OUTPUT_LIMIT)
        self.assertEqual(result.journal_state.decisions, ())
        self.assertEqual(result.journal_state.total_output_bytes, 0)
        self.assertFalse(self.store.contains(digest("target-0")))
        self.assertFalse(self.store.contains(digest("distractor")))

    def test_excessive_frontier_is_rejected_before_candidate_blob_writes(self) -> None:
        calls: list[str] = []
        with self.assertRaisesRegex(ResearchCampaignError, "count cap"):
            ResearchCampaignRunner(
                self.journal,
                self.executor(calls),
            ).run(self.spec(), self.initial_graph, ExcessiveFrontierAdapter())
        self.assertEqual(calls, [])
        self.assertFalse(self.store.contains(digest("too-many")))

    def test_invalid_raw_output_can_drive_next_step_without_becoming_promoted(self) -> None:
        calls: list[str] = []
        adapter = RawOutputObservationAdapter()
        result = ResearchCampaignRunner(
            self.journal,
            self.executor(calls, checker=InvalidFixtureChecker()),
        ).run(self.spec(), self.initial_graph, adapter)
        self.assertEqual(calls, ["research-step-0"])
        self.assertEqual(adapter.proposed_at_steps, [0, 1])
        self.assertEqual(result.state.failed_steps, 1)
        terminal = result.journal_state.step_terminals[0]
        self.assertEqual(terminal.promoted_blob_digests, ())
        self.assertEqual(len(terminal.quarantined_blob_digests), 1)
        output_digest = terminal.quarantined_blob_digests[0]
        self.assertIn(output_digest, terminal.ordinary_blob_digests)
        self.assertEqual(
            self.store.get(output_digest),
            self.store.get_quarantined(output_digest),
        )

    def test_duplicate_submission_payloads_share_cas_but_charge_each_output(self) -> None:
        calls: list[str] = []
        adapter = RawOutputObservationAdapter()
        result = ResearchCampaignRunner(
            self.journal,
            self.executor(calls, duplicate_outputs=True),
        ).run(self.spec(), self.initial_graph, adapter)
        terminal = result.journal_state.step_terminals[0]
        self.assertEqual(len(terminal.quarantined_blob_digests), 1)
        output_size = len(b"research-step-0")
        self.assertEqual(
            terminal.charged_output_bytes,
            len(b"target-0") + (2 * output_size),
        )


if __name__ == "__main__":
    unittest.main()
