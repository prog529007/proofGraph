"""Adaptive, authority-inert research campaign loop.

The runner is intentionally a small coordinator over existing ProofGraph
storage, ledger, worker, checker, and graph primitives.  It is single-writer
and exactly-once only at the committed-state boundary: a crash after a worker
side effect but before the step terminal may execute that worker again.
Research workers must therefore be scratch-only/idempotent.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Protocol, runtime_checkable

from proofgraph.canonical import SchemaValidationError, validate_digest
from proofgraph.models import StrictModel
from proofgraph.research import ResearchOutputBlob

from .journal import (
    MAX_CANDIDATE_ACTIONS,
    ResearchCampaignSpec,
    ResearchCampaignTerminal,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchJournalState,
    ResearchStepDecision,
    ResearchStepOutcome,
    ResearchStepTerminal,
    ResearchStopReason,
    reduce_research_journal,
    research_frontier_digest,
)
from .distributed_contract import (
    ResearchWorkCompletion,
    ResearchWorkExchangeError,
    ResearchWorkOrder,
)
from .models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)
from .protocols import (
    ResearchDomainAdapter,
    coordinator_derivation_identity_digest,
    declared_coordinator_derivation_identity_digest,
)


class ResearchCampaignError(ValueError):
    """The experimental campaign cannot safely continue."""


class _ResearchAdmissionClosed(RuntimeError):
    """Internal signal that a scheduling window closed before commit."""


def _research_admission_is_open(
    admission_open: Callable[[], bool] | None,
) -> bool:
    if admission_open is None:
        return True
    if not callable(admission_open):
        raise ResearchCampaignError("research admission predicate is not callable")
    result = admission_open()
    if type(result) is not bool:
        raise ResearchCampaignError("research admission predicate returned non-bool")
    return result


@runtime_checkable
class ResearchAttemptExecutor(Protocol):
    """Execute one already-selected action and return frozen attempt facts."""

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt: ...


@dataclass(frozen=True, slots=True)
class ResearchCampaignResult:
    """Materialized research state plus its durable terminal marker."""

    spec: ResearchCampaignSpec
    state: ResearchStateView
    journal_state: ResearchJournalState
    terminal: ResearchCampaignTerminal

    def __post_init__(self) -> None:
        if type(self.spec) is not ResearchCampaignSpec:
            raise ResearchCampaignError("campaign result spec has wrong type")
        if type(self.state) is not ResearchStateView:
            raise ResearchCampaignError("campaign result state has wrong type")
        if type(self.journal_state) is not ResearchJournalState:
            raise ResearchCampaignError("campaign result journal state has wrong type")
        if type(self.terminal) is not ResearchCampaignTerminal:
            raise ResearchCampaignError("campaign result terminal has wrong type")
        if (
            self.spec != self.journal_state.spec
            or self.journal_state.campaign_terminal != self.terminal
            or self.state.campaign_digest != self.spec.campaign_digest
            or self.state.frontier_digest != self.journal_state.frontier_digest
            or self.state.completed_steps != self.journal_state.completed_steps
            or self.state.failed_steps != self.journal_state.failed_steps
        ):
            raise ResearchCampaignError("campaign result components differ")


class ResearchCampaignRunner:
    """Run or resume one deterministic ordered-first research campaign."""

    interface_version = "proofgraph.research.campaign-runner/1"

    def __init__(
        self,
        journal: ResearchJournal,
        attempt_executor: ResearchAttemptExecutor,
    ) -> None:
        if type(journal) is not ResearchJournal:
            raise ResearchCampaignError("campaign runner requires an exact journal")
        if not isinstance(attempt_executor, ResearchAttemptExecutor):
            raise ResearchCampaignError("campaign runner requires an attempt executor")
        self.journal = journal
        self.attempt_executor = attempt_executor

    def run(
        self,
        spec: ResearchCampaignSpec,
        initial_graph: ResearchInitialGraph,
        adapter: ResearchDomainAdapter,
    ) -> ResearchCampaignResult:
        """Start or resume *spec* until a deterministic stop condition."""

        self._require_configuration(spec, initial_graph, adapter)
        self._require_seed_payloads(initial_graph)
        self.journal.persist_initial_graph(initial_graph)
        self.journal.append_campaign(spec)

        # Establish one authoritative cold projection when the runner opens.
        # Journal append methods continue to verify every durable transition;
        # the immutable projections below only avoid rereading and semantically
        # replaying the complete prefix again at the top of every local step.
        journal_state = self.journal.resume(spec.campaign_digest)
        state = self._replay_state(journal_state)
        while True:
            if journal_state.campaign_terminal is not None:
                return ResearchCampaignResult(
                    spec,
                    state,
                    journal_state,
                    journal_state.campaign_terminal,
                )

            if journal_state.open_decision is None:
                stop_reason = _budget_stop_reason(journal_state)
                if stop_reason is not None:
                    return self._seal(journal_state, state, stop_reason)
                decision_or_stop = self._propose_and_commit_decision(
                    journal_state,
                    state,
                    adapter,
                )
                if decision_or_stop is None:
                    return self._seal(
                        journal_state,
                        state,
                        ResearchStopReason.NO_ACTIONS,
                    )
                if type(decision_or_stop) is ResearchStopReason:
                    return self._seal(journal_state, state, decision_or_stop)
                decision = decision_or_stop
                journal_state = reduce_research_journal(
                    journal_state.spec,
                    journal_state.initial_graph,
                    (*journal_state.decisions, decision),
                    journal_state.step_terminals,
                )
            else:
                decision = journal_state.open_decision

            terminal, state = self._execute_open_decision(
                state,
                decision,
                adapter,
            )
            journal_state = reduce_research_journal(
                journal_state.spec,
                journal_state.initial_graph,
                journal_state.decisions,
                (*journal_state.step_terminals, terminal),
            )
            self._require_projection_match(journal_state, state)

    def advance_to_open_decision(
        self,
        spec: ResearchCampaignSpec,
        initial_graph: ResearchInitialGraph,
        adapter: ResearchDomainAdapter,
        *,
        admission_open: Callable[[], bool] | None = None,
    ) -> ResearchStepDecision | ResearchCampaignResult | None:
        """Seed/resume and stop at one durable decision or campaign terminal.

        This is the coordinator-facing scheduling boundary.  It performs no
        selected worker execution.  A future distributed coordinator can
        publish the returned decision and later pass an exact checked attempt
        to :meth:`accept_checked_attempt`; the existing local ``run`` method is
        just the synchronous composition of those two operations.
        """

        if not _research_admission_is_open(admission_open):
            return None
        self._require_configuration(spec, initial_graph, adapter)
        self._require_seed_payloads(initial_graph)
        self.journal.persist_initial_graph(initial_graph)
        self.journal.append_campaign(spec)
        journal_state = self.journal.resume(spec.campaign_digest)
        state = self._replay_state(journal_state)
        if journal_state.campaign_terminal is not None:
            return ResearchCampaignResult(
                spec,
                state,
                journal_state,
                journal_state.campaign_terminal,
            )
        if journal_state.open_decision is not None:
            self._require_decision_derivation_identity(
                journal_state.open_decision,
                adapter,
            )
            return journal_state.open_decision
        stop_reason = _budget_stop_reason(journal_state)
        if stop_reason is not None:
            if not _research_admission_is_open(admission_open):
                return None
            return self._seal(journal_state, state, stop_reason)
        try:
            decision_or_stop = self._propose_and_commit_decision(
                journal_state,
                state,
                adapter,
                admission_open=admission_open,
            )
        except _ResearchAdmissionClosed:
            return None
        if decision_or_stop is None:
            if not _research_admission_is_open(admission_open):
                return None
            return self._seal(
                journal_state,
                state,
                ResearchStopReason.NO_ACTIONS,
            )
        if type(decision_or_stop) is ResearchStopReason:
            if not _research_admission_is_open(admission_open):
                return None
            return self._seal(journal_state, state, decision_or_stop)
        return decision_or_stop

    def accept_checked_attempt(
        self,
        campaign_digest: str,
        adapter: ResearchDomainAdapter,
        attempt: CheckedResearchAttempt,
    ) -> ResearchStepTerminal:
        """Validate, derive, and atomically close the matching open decision.

        The caller supplies frozen worker/checker facts, never graph authority.
        Delta derivation and the step terminal remain coordinator-local.  An
        exact retry of an already committed attempt returns its terminal, which
        gives the local composition an idempotent acknowledgement boundary.
        Distributed callers must use :meth:`accept_work_completion` so the
        returned work and completion manifests are also checked.
        """

        try:
            canonical_campaign = validate_digest(campaign_digest)
        except (TypeError, ValueError) as exc:
            raise ResearchCampaignError("checked attempt campaign is invalid") from exc
        if type(attempt) is not CheckedResearchAttempt:
            raise ResearchCampaignError("checked attempt has wrong type")
        attempt.__post_init__()
        journal_state = self.journal.resume(canonical_campaign)
        self._require_adapter(journal_state.spec, adapter)

        # Completion acknowledgements may be retried after the journal terminal
        # was durably written, including after the next decision was opened.
        decisions_by_digest = {
            decision.decision_digest: decision
            for decision in journal_state.decisions
        }
        for terminal in reversed(journal_state.step_terminals):
            if terminal.action_digest != attempt.action.binding.action_digest:
                continue
            persisted = self.journal.load_checked_attempt(
                action_digest=terminal.action_digest,
                submission_digest=terminal.submission_digest,
                telemetry_digest=terminal.telemetry_digest,
                check_result_digest=terminal.check_result_digest,
            )
            if persisted != attempt:
                raise ResearchCampaignError(
                    "checked attempt conflicts with an already committed action"
                )
            self._require_decision_derivation_identity(
                decisions_by_digest[terminal.decision_digest],
                adapter,
            )
            return terminal

        if journal_state.campaign_terminal is not None:
            raise ResearchCampaignError("campaign is terminal and has no matching attempt")
        if journal_state.open_decision is None:
            raise ResearchCampaignError("campaign has no open decision")
        self._require_decision_derivation_identity(
            journal_state.open_decision,
            adapter,
        )
        state = self._replay_state(journal_state)
        return self._commit_open_attempt(
            state,
            journal_state.open_decision,
            adapter,
            attempt,
        )[0]

    def accept_work_completion(
        self,
        campaign_digest: str,
        adapter: ResearchDomainAdapter,
        work: ResearchWorkOrder,
        completion: ResearchWorkCompletion,
        attempt: CheckedResearchAttempt,
    ) -> ResearchStepTerminal:
        """Accept one exact distributed completion at the single-writer seam."""

        if type(work) is not ResearchWorkOrder:
            raise ResearchCampaignError("work completion has wrong work-order type")
        if type(completion) is not ResearchWorkCompletion:
            raise ResearchCampaignError("work completion has wrong completion type")
        try:
            canonical_campaign = validate_digest(campaign_digest)
            work.require_valid_digest()
            completion.require_for(work, attempt)
        except (TypeError, ValueError) as exc:
            raise ResearchCampaignError("work completion is invalid") from exc
        if work.campaign_digest != canonical_campaign:
            raise ResearchCampaignError("work order names another campaign")

        journal_state = self.journal.resume(canonical_campaign)
        self._require_adapter(journal_state.spec, adapter)
        decision = next(
            (
                item
                for item in journal_state.decisions
                if item.decision_digest == work.decision_digest
            ),
            None,
        )
        if decision is None:
            raise ResearchCampaignError("work order names an unknown decision")
        self._require_declared_decision_derivation_identity(decision, adapter)
        action = self.journal.load_proposed_action(
            decision.selected_action_digest
        )
        try:
            expected_work = ResearchWorkOrder.bind(decision, action)
        except ResearchWorkExchangeError as exc:
            raise ResearchCampaignError("persisted work binding is invalid") from exc
        if work != expected_work:
            raise ResearchCampaignError("work order differs from its durable decision")
        return self.accept_checked_attempt(canonical_campaign, adapter, attempt)

    def _require_configuration(
        self,
        spec: ResearchCampaignSpec,
        initial_graph: ResearchInitialGraph,
        adapter: ResearchDomainAdapter,
    ) -> None:
        if type(spec) is not ResearchCampaignSpec:
            raise ResearchCampaignError("campaign spec has wrong type")
        if type(initial_graph) is not ResearchInitialGraph:
            raise ResearchCampaignError("initial graph has wrong type")
        spec.require_valid_digest()
        initial_graph.require_valid_digest()
        self._require_adapter(spec, adapter)
        if (
            initial_graph.initial_state_digest != spec.initial_state_digest
            or initial_graph.root_question_digest != spec.root_question_digest
            or spec.initial_frontier_digest != initial_graph.initial_state_digest
        ):
            raise ResearchCampaignError("initial graph differs from campaign spec")

    @staticmethod
    def _require_adapter(
        spec: ResearchCampaignSpec,
        adapter: ResearchDomainAdapter,
    ) -> None:
        if not isinstance(adapter, ResearchDomainAdapter):
            raise ResearchCampaignError("adapter does not implement ResearchDomainAdapter")
        if adapter.interface_version != "research.domain-adapter/1":
            raise ResearchCampaignError("adapter interface version differs")
        if adapter.adapter_id != spec.adapter_id:
            raise ResearchCampaignError("adapter ID differs from campaign spec")
        try:
            coordinator_derivation_identity_digest(adapter)
        except (TypeError, ValueError) as exc:
            raise ResearchCampaignError(
                "adapter coordinator derivation identity is invalid"
            ) from exc

    @staticmethod
    def _require_decision_derivation_identity(
        decision: ResearchStepDecision,
        adapter: ResearchDomainAdapter,
    ) -> None:
        if (
            decision.coordinator_derivation_identity_digest
            != coordinator_derivation_identity_digest(adapter)
        ):
            raise ResearchCampaignError(
                "decision coordinator derivation identity differs from adapter"
            )

    @staticmethod
    def _require_declared_decision_derivation_identity(
        decision: ResearchStepDecision,
        adapter: ResearchDomainAdapter,
    ) -> None:
        """Require the explicit semantic closure used by distributed work."""

        try:
            declared = declared_coordinator_derivation_identity_digest(adapter)
        except (TypeError, ValueError) as exc:
            raise ResearchCampaignError(
                "distributed work requires an explicitly declared coordinator "
                "derivation identity"
            ) from exc
        if decision.coordinator_derivation_identity_digest != declared:
            raise ResearchCampaignError(
                "decision coordinator derivation identity differs from adapter"
            )

    def _require_seed_payloads(self, initial_graph: ResearchInitialGraph) -> None:
        digests = {
            *(artifact.payload_digest for artifact in initial_graph.artifacts),
            *initial_graph.opaque_observation_digests,
        }
        for digest_value in digests:
            self.journal.store.get(digest_value)

    def _replay_state(self, journal_state: ResearchJournalState) -> ResearchStateView:
        state = journal_state.initial_state
        for decision, terminal in zip(
            journal_state.decisions[: len(journal_state.step_terminals)],
            journal_state.step_terminals,
            strict=True,
        ):
            action = self.journal.load_proposed_action(
                decision.selected_action_digest
            )
            resolved_inputs = self._resolved_inputs(action)
            action.require_for_state(
                state,
                adapter_id=journal_state.spec.adapter_id,
                resolved_inputs=resolved_inputs,
            )
            attempt = self.journal.load_checked_attempt(
                action_digest=terminal.action_digest,
                submission_digest=terminal.submission_digest,
                telemetry_digest=terminal.telemetry_digest,
                check_result_digest=terminal.check_result_digest,
            )
            delta = self.journal.load_delta(terminal.delta_digest)
            delta.require_for(state, attempt)
            self._require_replay_payloads(state, decision, terminal, attempt, delta)
            expected_outcome = _attempt_outcome(attempt)
            if terminal.outcome is not expected_outcome:
                raise ResearchCampaignError("replayed step outcome changed")
            expected_frontier = research_frontier_digest(
                state.frontier_digest,
                action.binding.action_digest,
                delta.delta_digest,
                expected_outcome,
            )
            if terminal.resulting_frontier_digest != expected_frontier:
                raise ResearchCampaignError("replayed semantic frontier changed")
            state = _apply_delta(
                state,
                attempt,
                delta,
                outcome=expected_outcome,
                resulting_frontier_digest=expected_frontier,
            )
        if (
            state.frontier_digest != journal_state.frontier_digest
            or state.completed_steps != journal_state.completed_steps
            or state.failed_steps != journal_state.failed_steps
        ):
            raise ResearchCampaignError("replayed state differs from journal counters")
        return state

    def _propose_and_commit_decision(
        self,
        journal_state: ResearchJournalState,
        state: ResearchStateView,
        adapter: ResearchDomainAdapter,
        *,
        admission_open: Callable[[], bool] | None = None,
    ) -> ResearchStepDecision | ResearchStopReason | None:
        observations = {
            digest_value: self.journal.store.get(digest_value)
            for digest_value in state.opaque_observation_digests
        }
        proposals = adapter.propose_actions(state, observations)
        if type(proposals) is not tuple or any(
            type(item) is not ProposedResearchAction for item in proposals
        ):
            raise ResearchCampaignError("adapter proposals must be an exact action tuple")
        if not proposals:
            return None
        if len(proposals) > MAX_CANDIDATE_ACTIONS:
            raise ResearchCampaignError("adapter proposal set exceeds its count cap")
        action_digests = tuple(item.binding.action_digest for item in proposals)
        if len(action_digests) != len(set(action_digests)):
            raise ResearchCampaignError("adapter proposed duplicate actions")

        resolved_by_action: dict[str, dict[str, bytes]] = {}
        for proposal in proposals:
            resolved = self._resolve_proposed_inputs(proposal)
            proposal.require_for_state(
                state,
                adapter_id=adapter.adapter_id,
                resolved_inputs=resolved,
            )
            resolved_by_action[proposal.binding.action_digest] = resolved

        selected = proposals[0]
        selected_inputs = resolved_by_action[selected.binding.action_digest]
        selected_input_bytes = sum(
            blob.size_bytes for blob in selected.new_input_blobs
        )
        remaining_output = (
            journal_state.spec.limits.max_total_output_bytes
            - journal_state.total_output_bytes
        )
        # The selected envelope's aggregate output allowance is also the
        # reservation for worker output plus adapter-derived bytes.  Reserving
        # it before writing the decision keeps the campaign aggregate a hard
        # cap instead of merely noticing an overshoot after execution.
        if (
            selected_input_bytes
            + selected.envelope.budget.max_total_output_bytes
            > remaining_output
        ):
            return ResearchStopReason.OUTPUT_LIMIT
        remaining_wall = (
            journal_state.spec.limits.max_wall_time_ms
            - journal_state.total_wall_time_ms
        )
        if selected.envelope.budget.max_wall_time_ms > remaining_wall:
            return ResearchStopReason.WALL_TIME_LIMIT

        if not _research_admission_is_open(admission_open):
            raise _ResearchAdmissionClosed

        # Decisions retain the full ordered candidate identity set, but only
        # the selected action's generated inputs become durable CAS bytes.
        # Persisting unselected payloads would let a large frontier consume
        # storage outside the campaign budget.
        for proposal in proposals:
            self.journal.persist_proposed_action(
                ProposedResearchAction(proposal.binding, proposal.envelope)
            )
        self.journal.persist_proposed_action(selected)
        decision = ResearchStepDecision(
            campaign_digest=journal_state.spec.campaign_digest,
            ordinal=journal_state.next_ordinal,
            previous_terminal_digest=journal_state.head_step_terminal_digest,
            frontier_digest=state.frontier_digest,
            coordinator_derivation_identity_digest=(
                coordinator_derivation_identity_digest(adapter)
            ),
            candidate_action_digests=action_digests,
            selected_action_digest=selected.binding.action_digest,
            selected_envelope_digest=selected.envelope.payload_digest,
            input_blob_digests=tuple(sorted(selected_inputs)),
            new_input_blob_digests=tuple(
                sorted(blob.payload_digest for blob in selected.new_input_blobs)
            ),
        ).with_digest()
        if not _research_admission_is_open(admission_open):
            raise _ResearchAdmissionClosed
        self.journal.append_decision(decision)
        return decision

    def _execute_open_decision(
        self,
        state: ResearchStateView,
        decision: ResearchStepDecision,
        adapter: ResearchDomainAdapter,
    ) -> tuple[ResearchStepTerminal, ResearchStateView]:
        self._require_decision_derivation_identity(decision, adapter)
        action = self.journal.load_proposed_action(decision.selected_action_digest)
        resolved_inputs = self._resolved_inputs(action)
        action.require_for_state(
            state,
            adapter_id=adapter.adapter_id,
            resolved_inputs=resolved_inputs,
        )
        attempt = self.attempt_executor.execute(action, resolved_inputs)
        if type(attempt) is not CheckedResearchAttempt:
            raise ResearchCampaignError("attempt executor returned another type")
        return self._commit_open_attempt(state, decision, adapter, attempt)

    def _commit_open_attempt(
        self,
        state: ResearchStateView,
        decision: ResearchStepDecision,
        adapter: ResearchDomainAdapter,
        attempt: CheckedResearchAttempt,
    ) -> tuple[ResearchStepTerminal, ResearchStateView]:
        """Coordinator-local derivation and terminal construction."""

        self._require_decision_derivation_identity(decision, adapter)
        action = self.journal.load_proposed_action(decision.selected_action_digest)
        resolved_inputs = self._resolved_inputs(action)
        action.require_for_state(
            state,
            adapter_id=adapter.adapter_id,
            resolved_inputs=resolved_inputs,
        )
        if type(attempt) is not CheckedResearchAttempt:
            raise ResearchCampaignError("attempt executor returned another type")
        attempt.__post_init__()
        if attempt.action != action:
            raise ResearchCampaignError("attempt executor ran another action")

        derived = adapter.derive_delta(state, attempt, resolved_inputs)
        if type(derived) is not DerivedResearchDelta:
            raise ResearchCampaignError("adapter returned another delta type")
        derived.require_for(state, attempt)
        submission_bytes = 0 if attempt.submission is None else sum(
            item.size_bytes for item in attempt.submission.outputs
        )
        derived_bytes = sum(blob.size_bytes for blob in derived.new_blobs)
        if (
            submission_bytes + derived_bytes
            > action.envelope.budget.max_total_output_bytes
        ):
            raise ResearchCampaignError(
                "worker and adapter outputs exceed the reserved node byte budget"
            )
        outcome = _attempt_outcome(attempt)
        promoted = (
            attempt.check_result.checked_output_digests
            if attempt.check_result is not None
            and attempt.check_result.verdict is ResearchCheckVerdict.VALID_CANDIDATE
            else ()
        )
        referenced_payloads = {
            *(artifact.payload_digest for artifact in derived.delta.artifacts),
            *derived.delta.opaque_observation_digests,
        }
        submission_payloads = (
            set()
            if attempt.submission is None
            else {item.payload_digest for item in attempt.submission.outputs}
        )
        materialized = tuple(sorted(referenced_payloads & submission_payloads))

        self.journal.persist_attempt(attempt)
        self.journal.persist_derived_delta(
            derived,
            promoted_output_digests=promoted,
            materialized_output_digests=materialized,
        )

        submission_digests = (
            ()
            if attempt.submission is None
            else tuple(sorted({
                item.payload_digest for item in attempt.submission.outputs
            }))
        )
        derived_digests = tuple(blob.payload_digest for blob in derived.new_blobs)
        ordinary = tuple(
            sorted(
                {
                    *decision.input_blob_digests,
                    *derived_digests,
                    *promoted,
                    *materialized,
                }
            )
        )
        charged_output_bytes = sum(
            len(self.journal.store.get(value))
            for value in decision.new_input_blob_digests
        ) + submission_bytes + derived_bytes
        charged_wall_time_ms = (
            action.envelope.budget.max_wall_time_ms
            if attempt.telemetry.wall_time_ms is None
            else min(
                attempt.telemetry.wall_time_ms,
                action.envelope.budget.max_wall_time_ms,
            )
        )
        terminal = ResearchStepTerminal(
            campaign_digest=decision.campaign_digest,
            ordinal=decision.ordinal,
            previous_terminal_digest=decision.previous_terminal_digest,
            decision_digest=decision.decision_digest,
            action_digest=decision.selected_action_digest,
            outcome=outcome,
            submission_digest=(
                None
                if attempt.submission is None
                else attempt.submission.payload_digest
            ),
            telemetry_digest=attempt.telemetry.payload_digest,
            check_result_digest=(
                None
                if attempt.check_result is None
                else attempt.check_result.check_digest
            ),
            delta_digest=derived.delta.delta_digest,
            resulting_frontier_digest=research_frontier_digest(
                state.frontier_digest,
                decision.selected_action_digest,
                derived.delta.delta_digest,
                outcome,
            ),
            ordinary_blob_digests=ordinary,
            quarantined_blob_digests=submission_digests,
            derived_blob_digests=derived_digests,
            promoted_blob_digests=promoted,
            charged_output_bytes=charged_output_bytes,
            charged_wall_time_ms=charged_wall_time_ms,
        ).with_digest()
        self.journal.append_step_terminal(terminal)
        self._require_replay_payloads(
            state,
            decision,
            terminal,
            attempt,
            derived.delta,
        )
        return terminal, _apply_delta(
            state,
            attempt,
            derived.delta,
            outcome=outcome,
            resulting_frontier_digest=terminal.resulting_frontier_digest,
        )

    @staticmethod
    def _require_projection_match(
        journal_state: ResearchJournalState,
        state: ResearchStateView,
    ) -> None:
        if (
            state.frontier_digest != journal_state.frontier_digest
            or state.completed_steps != journal_state.completed_steps
            or state.failed_steps != journal_state.failed_steps
        ):
            raise ResearchCampaignError(
                "incremental state differs from the verified journal projection"
            )

    def _resolved_inputs(
        self,
        action: ProposedResearchAction,
    ) -> dict[str, bytes]:
        required = {
            action.envelope.target_digest,
            *action.envelope.context_digests,
        }
        return {digest_value: self.journal.store.get(digest_value) for digest_value in required}

    def _resolve_proposed_inputs(
        self,
        action: ProposedResearchAction,
    ) -> dict[str, bytes]:
        """Resolve a proposal without persisting any newly proposed bytes."""

        bundled = {
            blob.payload_digest: blob.payload for blob in action.new_input_blobs
        }
        required = {
            action.envelope.target_digest,
            *action.envelope.context_digests,
        }
        return {
            digest_value: (
                bundled[digest_value]
                if digest_value in bundled
                else self.journal.store.get(digest_value)
            )
            for digest_value in required
        }

    def _require_replay_payloads(
        self,
        state: ResearchStateView,
        decision: ResearchStepDecision,
        terminal: ResearchStepTerminal,
        attempt: CheckedResearchAttempt,
        delta: ResearchGraphDelta,
    ) -> None:
        ordinary_available = {
            *(artifact.payload_digest for artifact in state.artifacts),
            *state.opaque_observation_digests,
            *terminal.ordinary_blob_digests,
        }
        referenced = {
            *(artifact.payload_digest for artifact in delta.artifacts),
            *delta.opaque_observation_digests,
        }
        derived = set(terminal.derived_blob_digests)
        if not referenced.issubset(ordinary_available):
            raise ResearchCampaignError("replayed delta references unavailable bytes")
        if not derived.issubset(referenced):
            raise ResearchCampaignError("replayed terminal names unreferenced derived bytes")

    def _seal(
        self,
        journal_state: ResearchJournalState,
        state: ResearchStateView,
        reason: ResearchStopReason,
    ) -> ResearchCampaignResult:
        terminal = ResearchCampaignTerminal(
            campaign_digest=journal_state.spec.campaign_digest,
            head_step_terminal_digest=journal_state.head_step_terminal_digest,
            completed_steps=journal_state.completed_steps,
            failed_steps=journal_state.failed_steps,
            total_output_bytes=journal_state.total_output_bytes,
            total_wall_time_ms=journal_state.total_wall_time_ms,
            stop_reason=reason,
        ).with_digest()
        self.journal.append_campaign_terminal(terminal)
        resumed = self.journal.resume(journal_state.spec.campaign_digest)
        replayed = self._replay_state(resumed)
        return ResearchCampaignResult(
            journal_state.spec,
            replayed,
            resumed,
            terminal,
        )


def _budget_stop_reason(
    state: ResearchJournalState,
) -> ResearchStopReason | None:
    limits = state.spec.limits
    if state.completed_steps >= limits.max_steps:
        return ResearchStopReason.STEP_LIMIT
    if (limits.max_failures == 0 and state.failed_steps > 0) or (
        limits.max_failures > 0 and state.failed_steps >= limits.max_failures
    ):
        return ResearchStopReason.FAILURE_LIMIT
    if state.total_wall_time_ms >= limits.max_wall_time_ms:
        return ResearchStopReason.WALL_TIME_LIMIT
    if state.total_output_bytes >= limits.max_total_output_bytes:
        return ResearchStopReason.OUTPUT_LIMIT
    return None


def _attempt_outcome(attempt: CheckedResearchAttempt) -> ResearchStepOutcome:
    if attempt.check_result is not None:
        if attempt.check_result.verdict is ResearchCheckVerdict.VALID_CANDIDATE:
            return ResearchStepOutcome.COMPLETED
        if attempt.check_result.verdict is ResearchCheckVerdict.INCONCLUSIVE:
            return ResearchStepOutcome.INCONCLUSIVE
    if attempt.telemetry.outcome == "inconclusive":
        return ResearchStepOutcome.INCONCLUSIVE
    return ResearchStepOutcome.FAILED


def _merge_records(
    existing: tuple[StrictModel, ...],
    additions: tuple[StrictModel, ...],
    *,
    identity_field: str,
) -> tuple[StrictModel, ...]:
    merged: dict[str, StrictModel] = {}
    for record in (*existing, *additions):
        identity = getattr(record, identity_field)
        prior = merged.get(identity)
        if prior is not None and prior != record:
            raise SchemaValidationError(
                f"research state has conflicting {identity_field} {identity}"
            )
        merged[identity] = record
    return tuple(merged[key] for key in sorted(merged))


def _apply_delta(
    state: ResearchStateView,
    attempt: CheckedResearchAttempt,
    delta: ResearchGraphDelta,
    *,
    outcome: ResearchStepOutcome,
    resulting_frontier_digest: str,
) -> ResearchStateView:
    delta.require_for(state, attempt)
    return ResearchStateView(
        campaign_digest=state.campaign_digest,
        root_question_digest=state.root_question_digest,
        frontier_digest=resulting_frontier_digest,
        completed_steps=state.completed_steps + 1,
        failed_steps=state.failed_steps
        + (0 if outcome is ResearchStepOutcome.COMPLETED else 1),
        completed_actions=tuple(
            _merge_records(
                state.completed_actions,
                (attempt.action.binding,),
                identity_field="action_digest",
            )
        ),
        artifacts=tuple(
            _merge_records(
                state.artifacts,
                delta.artifacts,
                identity_field="artifact_digest",
            )
        ),
        claims=tuple(
            _merge_records(
                state.claims,
                delta.claims,
                identity_field="claim_digest",
            )
        ),
        edges=tuple(
            _merge_records(
                state.edges,
                delta.edges,
                identity_field="edge_digest",
            )
        ),
        assessments=tuple(
            _merge_records(
                state.assessments,
                delta.assessments,
                identity_field="assessment_digest",
            )
        ),
        opaque_observation_digests=tuple(
            sorted(
                {
                    *state.opaque_observation_digests,
                    *delta.opaque_observation_digests,
                }
            )
        ),
    )


__all__ = [
    "ResearchAttemptExecutor",
    "ResearchCampaignError",
    "ResearchCampaignResult",
    "ResearchCampaignRunner",
]
