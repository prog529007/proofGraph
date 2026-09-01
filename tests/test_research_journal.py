from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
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
from proofgraph_research.journal import (
    LEGACY_STEP_DECISION_PROFILE,
    STEP_DECISION_PROFILE,
    STEP_DECISION_RECORD_KIND,
    ResearchCampaignSpec,
    ResearchCampaignTerminal,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchJournalIntegrityError,
    ResearchStepDecision,
    ResearchStepOutcome,
    ResearchStepTerminal,
    ResearchStopReason,
    research_frontier_digest,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    bind_check_outcome,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def action_for(frontier: str) -> ProposedResearchAction:
    target = ResearchOutputBlob.capture("application/octet-stream", b"target")
    envelope = ResearchNodeEnvelope(
        node_id="journal-test-1",
        frontier_digest=frontier,
        target_digest=target.payload_digest,
        context_digests=(),
        instruction="Return the deterministic candidate.",
        budget=ResearchResourceBudget(
            max_output_blobs=2,
            max_output_blob_bytes=1024,
            max_total_output_bytes=2048,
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
        adapter_id="fixture",
        action_kind="search",
        strategy_id="deterministic",
        worker_identity_digest=digest("worker"),
        checker_capability="fixture-check",
        checker_identity_digest=digest("checker"),
    ).with_digest()
    return ProposedResearchAction(binding, envelope, (target,))


class ResearchJournalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.ledger_path = root / "ledger.sqlite3"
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
        self.journal.persist_initial_graph(self.initial_graph)
        self.spec = ResearchCampaignSpec(
            root_question_digest=self.initial_graph.root_question_digest,
            initial_state_digest=self.initial_graph.initial_state_digest,
            initial_frontier_digest=self.initial_graph.initial_state_digest,
            adapter_id="fixture",
            limits=ResearchCampaignLimits(
                max_steps=4,
                max_failures=2,
                max_wall_time_ms=10_000,
                max_total_output_bytes=10_000,
            ),
        ).with_digest()
        self.journal.append_campaign(self.spec)

    def tearDown(self) -> None:
        self.ledger.close()
        self.temporary.cleanup()

    def commit_valid_step(
        self,
        *,
        append_terminal: bool = True,
        legacy_decision: bool = False,
        partial_telemetry: bool = False,
        telemetry_wall_time_ms: int = 4,
    ) -> tuple[ResearchStepDecision, ResearchStepTerminal]:
        action = action_for(self.spec.initial_frontier_digest)
        self.journal.persist_proposed_action(action)
        target_digest = action.envelope.target_digest
        decision = ResearchStepDecision(
            campaign_digest=self.spec.campaign_digest,
            ordinal=0,
            frontier_digest=self.spec.initial_frontier_digest,
            coordinator_derivation_identity_digest=(
                None
                if legacy_decision
                else digest("journal-coordinator-derivation")
            ),
            candidate_action_digests=(action.binding.action_digest,),
            selected_action_digest=action.binding.action_digest,
            selected_envelope_digest=action.envelope.payload_digest,
            input_blob_digests=(target_digest,),
            new_input_blob_digests=(target_digest,),
            profile=(
                LEGACY_STEP_DECISION_PROFILE
                if legacy_decision
                else STEP_DECISION_PROFILE
            ),
        ).with_digest()
        if legacy_decision:
            with self.assertRaisesRegex(
                ResearchJournalIntegrityError,
                "cannot append a new legacy research decision",
            ):
                self.journal.append_decision(decision)
            # Rehearse bytes written by the prior /1 implementation.  New code
            # may replay them but cannot create them through ResearchJournal.
            self.ledger.append_record(
                STEP_DECISION_RECORD_KIND,
                canonical_json_bytes(decision.to_dict()),
                identity_field="decision_digest",
                expected_id=decision.decision_digest,
            )
        else:
            self.journal.append_decision(decision)

        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", b"candidate"),),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("fixture-valid",),
            ),
        )
        budget_exceeded = (
            telemetry_wall_time_ms > action.envelope.budget.max_wall_time_ms
        )
        if partial_telemetry:
            measurement_state = (
                "partially_measured_budget_exceeded"
                if budget_exceeded
                else "partially_measured_external_import"
            )
        else:
            measurement_state = (
                "measured_budget_exceeded" if budget_exceeded else "measured"
            )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            measurement_state,
            telemetry_wall_time_ms,
            None if partial_telemetry else 4096,
            0,
            0,
        )
        attempt = CheckedResearchAttempt(action, submission, telemetry, check)
        self.journal.persist_attempt(attempt)

        derived = ResearchOutputBlob.capture("application/octet-stream", b"derived")
        delta = ResearchGraphDelta(
            action_digest=action.binding.action_digest,
            check_result_digest=check.check_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(derived.payload_digest,),
        ).with_digest()
        promoted = (submission.outputs[0].payload_digest,)
        self.journal.persist_delta(
            delta,
            new_blobs=(derived,),
            promoted_output_digests=promoted,
        )
        ordinary = tuple(sorted({target_digest, derived.payload_digest, *promoted}))
        terminal = ResearchStepTerminal(
            campaign_digest=self.spec.campaign_digest,
            ordinal=0,
            decision_digest=decision.decision_digest,
            action_digest=action.binding.action_digest,
            outcome=ResearchStepOutcome.COMPLETED,
            submission_digest=submission.payload_digest,
            telemetry_digest=telemetry.payload_digest,
            check_result_digest=check.check_digest,
            delta_digest=delta.delta_digest,
            resulting_frontier_digest=research_frontier_digest(
                decision.frontier_digest,
                action.binding.action_digest,
                delta.delta_digest,
                ResearchStepOutcome.COMPLETED,
            ),
            ordinary_blob_digests=ordinary,
            quarantined_blob_digests=promoted,
            derived_blob_digests=(derived.payload_digest,),
            promoted_blob_digests=promoted,
            charged_output_bytes=len(b"targetcandidate derived".replace(b" ", b"")),
            charged_wall_time_ms=min(
                telemetry_wall_time_ms,
                action.envelope.budget.max_wall_time_ms,
            ),
        ).with_digest()
        if append_terminal:
            self.journal.append_step_terminal(terminal)
        return decision, terminal

    def test_append_resume_and_semantic_frontier_survive_reopen(self) -> None:
        decision, terminal = self.commit_valid_step()
        state = self.journal.resume(self.spec.campaign_digest)
        self.assertEqual(state.frontier_digest, terminal.resulting_frontier_digest)
        self.assertNotEqual(state.frontier_digest, terminal.terminal_digest)
        self.assertEqual(state.initial_graph, self.initial_graph)
        self.assertEqual(state.failed_steps, 0)

        campaign_terminal = ResearchCampaignTerminal(
            campaign_digest=self.spec.campaign_digest,
            head_step_terminal_digest=terminal.terminal_digest,
            completed_steps=1,
            failed_steps=0,
            total_output_bytes=terminal.charged_output_bytes,
            total_wall_time_ms=4,
            stop_reason=ResearchStopReason.REQUESTED_STOP,
        ).with_digest()
        self.journal.append_campaign_terminal(campaign_terminal)
        self.ledger.close()
        self.ledger = SQLiteLedger(self.ledger_path)
        self.journal = ResearchJournal(self.ledger, self.store)
        resumed = self.journal.resume(self.spec.campaign_digest)
        self.assertEqual(resumed.decisions, (decision,))
        self.assertEqual(resumed.campaign_terminal, campaign_terminal)

    def test_partial_external_wall_time_is_charged_at_measured_value(self) -> None:
        _decision, terminal = self.commit_valid_step(partial_telemetry=True)

        self.assertEqual(terminal.charged_wall_time_ms, 4)
        self.assertNotEqual(
            terminal.charged_wall_time_ms,
            action_for(self.spec.initial_frontier_digest).envelope.budget.max_wall_time_ms,
        )
        resumed = self.journal.resume(self.spec.campaign_digest)
        self.assertEqual(resumed.total_wall_time_ms, 4)
        telemetry = self.journal.load_checked_attempt(
            action_digest=terminal.action_digest,
            submission_digest=terminal.submission_digest,
            telemetry_digest=terminal.telemetry_digest,
            check_result_digest=terminal.check_result_digest,
        ).telemetry
        self.assertEqual(
            telemetry.measurement_state,
            "partially_measured_external_import",
        )
        self.assertEqual(telemetry.wall_time_ms, 4)
        self.assertIsNone(telemetry.peak_memory_bytes)

    def test_over_budget_wall_time_is_retained_but_charge_is_bounded(self) -> None:
        _decision, terminal = self.commit_valid_step(telemetry_wall_time_ms=1001)

        self.assertEqual(terminal.charged_wall_time_ms, 1000)
        resumed = self.journal.resume(self.spec.campaign_digest)
        self.assertEqual(resumed.total_wall_time_ms, 1000)
        telemetry = self.journal.load_checked_attempt(
            action_digest=terminal.action_digest,
            submission_digest=terminal.submission_digest,
            telemetry_digest=terminal.telemetry_digest,
            check_result_digest=terminal.check_result_digest,
        ).telemetry
        self.assertEqual(telemetry.measurement_state, "measured_budget_exceeded")
        self.assertEqual(telemetry.wall_time_ms, 1001)

    def test_resume_reads_each_blob_namespace_once_per_integrity_pass(self) -> None:
        _, terminal = self.commit_valid_step()
        with (
            mock.patch.object(
                self.store,
                "get",
                wraps=self.store.get,
            ) as get_ordinary,
            mock.patch.object(
                self.store,
                "get_quarantined",
                wraps=self.store.get_quarantined,
            ) as get_quarantined,
        ):
            first = self.journal.resume(self.spec.campaign_digest)
            second = self.journal.resume(self.spec.campaign_digest)

        self.assertEqual(first, second)
        ordinary_calls = tuple(call.args[0] for call in get_ordinary.call_args_list)
        quarantined_calls = tuple(
            call.args[0] for call in get_quarantined.call_args_list
        )
        self.assertEqual(
            tuple(sorted(ordinary_calls)),
            tuple(sorted(terminal.ordinary_blob_digests * 2)),
        )
        self.assertEqual(
            tuple(sorted(quarantined_calls)),
            tuple(sorted(terminal.quarantined_blob_digests * 2)),
        )
        promoted = terminal.promoted_blob_digests[0]
        self.assertEqual(ordinary_calls.count(promoted), 2)
        self.assertEqual(quarantined_calls.count(promoted), 2)

    def test_resume_blob_cache_never_survives_an_integrity_pass(self) -> None:
        _, terminal = self.commit_valid_step()
        self.journal.resume(self.spec.campaign_digest)

        missing = terminal.derived_blob_digests[0]
        hexadecimal = missing.removeprefix("sha256:")
        blob_path = (
            self.store.layout.objects
            / hexadecimal[:2]
            / hexadecimal[2:]
        )
        blob_path.unlink()

        with self.assertRaisesRegex(ResearchJournalIntegrityError, missing):
            self.journal.resume(self.spec.campaign_digest)

    def test_legacy_closed_decision_preserves_bytes_and_replays_read_only(self) -> None:
        decision, terminal = self.commit_valid_step(legacy_decision=True)
        record = self.ledger.get_record(decision.decision_digest)
        self.assertEqual(record.canonical_bytes, canonical_json_bytes(decision.to_dict()))
        self.assertNotIn(
            b'"coordinator_derivation_identity_digest"',
            record.canonical_bytes,
        )
        self.assertIsNone(decision.coordinator_derivation_identity_digest)

        with self.assertRaisesRegex(
            ValueError,
            "current ResearchStepDecision requires",
        ):
            replace(
                decision,
                decision_digest="",
                profile=STEP_DECISION_PROFILE,
            )
        with self.assertRaisesRegex(
            ValueError,
            "legacy ResearchStepDecision cannot carry",
        ):
            replace(
                decision,
                decision_digest="",
                coordinator_derivation_identity_digest=digest("forged-identity"),
            )

        campaign_terminal = ResearchCampaignTerminal(
            campaign_digest=self.spec.campaign_digest,
            head_step_terminal_digest=terminal.terminal_digest,
            completed_steps=1,
            failed_steps=0,
            total_output_bytes=terminal.charged_output_bytes,
            total_wall_time_ms=terminal.charged_wall_time_ms,
            stop_reason=ResearchStopReason.REQUESTED_STOP,
        ).with_digest()
        self.journal.append_campaign_terminal(campaign_terminal)
        self.ledger.close()
        self.ledger = SQLiteLedger(self.ledger_path)
        self.journal = ResearchJournal(self.ledger, self.store)
        resumed = self.journal.resume(self.spec.campaign_digest)
        self.assertEqual(resumed.decisions, (decision,))
        self.assertEqual(resumed.step_terminals, (terminal,))
        self.assertEqual(resumed.campaign_terminal, campaign_terminal)

    def test_next_decision_links_terminal_but_uses_semantic_frontier(self) -> None:
        _, terminal = self.commit_valid_step()
        action = action_for(terminal.resulting_frontier_digest)
        self.journal.persist_proposed_action(action)
        next_decision = ResearchStepDecision(
            campaign_digest=self.spec.campaign_digest,
            ordinal=1,
            previous_terminal_digest=terminal.terminal_digest,
            frontier_digest=terminal.resulting_frontier_digest,
            coordinator_derivation_identity_digest=digest(
                "journal-coordinator-derivation"
            ),
            candidate_action_digests=(action.binding.action_digest,),
            selected_action_digest=action.binding.action_digest,
            selected_envelope_digest=action.envelope.payload_digest,
            input_blob_digests=(action.envelope.target_digest,),
            new_input_blob_digests=(action.envelope.target_digest,),
        ).with_digest()
        self.journal.append_decision(next_decision)
        self.assertEqual(
            self.journal.resume(self.spec.campaign_digest).open_decision,
            next_decision,
        )

    def test_missing_input_and_forged_fork_fail_closed(self) -> None:
        action = action_for(self.spec.initial_frontier_digest)
        # Persist only action metadata, deliberately omitting the proposed input blob.
        empty_action = ProposedResearchAction(action.binding, action.envelope)
        self.journal.persist_proposed_action(empty_action)
        decision = ResearchStepDecision(
            campaign_digest=self.spec.campaign_digest,
            ordinal=0,
            frontier_digest=self.spec.initial_frontier_digest,
            coordinator_derivation_identity_digest=digest(
                "journal-coordinator-derivation"
            ),
            candidate_action_digests=(action.binding.action_digest,),
            selected_action_digest=action.binding.action_digest,
            selected_envelope_digest=action.envelope.payload_digest,
            input_blob_digests=(action.envelope.target_digest,),
            new_input_blob_digests=(action.envelope.target_digest,),
        ).with_digest()
        with self.assertRaisesRegex(ResearchJournalIntegrityError, "missing ordinary"):
            self.journal.append_decision(decision)

        self.journal.persist_proposed_action(action)
        self.journal.append_decision(decision)
        fork = replace(decision, decision_digest="").with_digest()
        # Change exact bytes while retaining ordinal zero to forge a second branch.
        fork = replace(fork, new_input_blob_digests=()).with_digest()
        self.ledger.append_record(
            STEP_DECISION_RECORD_KIND,
            canonical_json_bytes(fork.to_dict()),
            identity_field="decision_digest",
            expected_id=fork.decision_digest,
        )
        with self.assertRaisesRegex(ResearchJournalIntegrityError, "fork or gap"):
            self.journal.resume(self.spec.campaign_digest)

    def test_terminal_facts_are_rederived_before_commit(self) -> None:
        _, terminal = self.commit_valid_step(append_terminal=False)
        mutations = (
            ("outcome", replace(terminal, terminal_digest="", outcome=ResearchStepOutcome.FAILED)),
            ("output charge", replace(terminal, terminal_digest="", charged_output_bytes=0)),
            (
                "campaign output cap",
                replace(
                    terminal,
                    terminal_digest="",
                    charged_output_bytes=(
                        self.spec.limits.max_total_output_bytes + 1
                    ),
                ),
            ),
            ("quarantine", replace(terminal, terminal_digest="", quarantined_blob_digests=())),
            (
                "ordinary",
                replace(
                    terminal,
                    terminal_digest="",
                    ordinary_blob_digests=tuple(
                        sorted(
                            {
                                *terminal.derived_blob_digests,
                                *terminal.promoted_blob_digests,
                            }
                        )
                    ),
                ),
            ),
        )
        for label, mutated in mutations:
            with self.subTest(label=label):
                with self.assertRaises(ResearchJournalIntegrityError):
                    self.journal.append_step_terminal(mutated.with_digest())
        self.assertEqual(
            self.journal.resume(self.spec.campaign_digest).step_terminals,
            (),
        )

    def test_manual_decision_cannot_bypass_the_remaining_budget_reserve(self) -> None:
        tiny_spec = ResearchCampaignSpec(
            root_question_digest=self.initial_graph.root_question_digest,
            initial_state_digest=self.initial_graph.initial_state_digest,
            initial_frontier_digest=self.initial_graph.initial_state_digest,
            adapter_id="fixture",
            limits=ResearchCampaignLimits(
                max_steps=1,
                max_failures=1,
                max_wall_time_ms=1,
                max_total_output_bytes=1,
            ),
        ).with_digest()
        self.journal.append_campaign(tiny_spec)
        action = action_for(tiny_spec.initial_frontier_digest)
        self.journal.persist_proposed_action(action)
        decision = ResearchStepDecision(
            campaign_digest=tiny_spec.campaign_digest,
            ordinal=0,
            frontier_digest=tiny_spec.initial_frontier_digest,
            coordinator_derivation_identity_digest=digest(
                "journal-coordinator-derivation"
            ),
            candidate_action_digests=(action.binding.action_digest,),
            selected_action_digest=action.binding.action_digest,
            selected_envelope_digest=action.envelope.payload_digest,
            input_blob_digests=(action.envelope.target_digest,),
            new_input_blob_digests=(action.envelope.target_digest,),
        ).with_digest()
        with self.assertRaisesRegex(
            ResearchJournalIntegrityError,
            "remaining campaign output reserve",
        ):
            self.journal.append_decision(decision)
        self.assertEqual(
            self.journal.resume(tiny_spec.campaign_digest).decisions,
            (),
        )


if __name__ == "__main__":
    unittest.main()
