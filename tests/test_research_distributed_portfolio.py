from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.coverage import (
    CoverageCheck,
    CoverageRelation,
    obligation_digest,
)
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
from proofgraph_research.distributed_portfolio import (
    ChildCampaignShardSpec,
    CoordinatorJoinHandoff,
    CoordinatorJoinReceipt,
    DistributedPortfolioError,
    PortfolioShardDisposition,
    PortfolioShardPlan,
    TerminalChildCampaignDossier,
    issue_coordinator_join_receipt,
    load_terminal_child_campaign_dossier,
    observe_distributed_portfolio,
    parent_join_evidence,
    prepare_coordinator_join,
)
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchCampaignTerminal,
    ResearchInitialGraph,
    ResearchJournal,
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


class SyntheticExactUnionCoverageValidator:
    """Small domain checker used only by the end-to-end portfolio fixture."""

    interface_version = "synthetic.portfolio-coverage/1"
    validator_digest = digest("portfolio-coverage-validator")
    domain_pack_and_version = "synthetic.portfolio@1"

    @staticmethod
    def payload(obligation: CoverageObligation) -> bytes:
        return canonical_json_bytes(
            {
                "child_scope_digests": [
                    item.normalized_scope_digest
                    for item in obligation.child_scopes
                ],
                "parent_scope_digest": (
                    obligation.parent_scope.normalized_scope_digest
                ),
                "relation": obligation.relation,
            }
        )

    def validate(
        self,
        obligation: CoverageObligation,
        certificate: CoverageCertificate,
        payload: bytes,
    ) -> CoverageCheck:
        relation = CoverageRelation(obligation.relation)
        accepted = (
            relation is CoverageRelation.EXACT_UNION_COVERAGE
            and certificate.certificate_type
            == "synthetic/ExactPortfolioUnion@1"
            and payload == self.payload(obligation)
        )
        return CoverageCheck(
            accepted,
            relation,
            "synthetic exact union accepted"
            if accepted
            else "synthetic exact union rejected",
        )


class ResearchDistributedPortfolioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.store = FilesystemContentAddressedStore(root / "shared-objects")
        self.root = root
        self.ledgers: list[SQLiteLedger] = []
        self.coverage_validator = SyntheticExactUnionCoverageValidator()

    def tearDown(self) -> None:
        for ledger in self.ledgers:
            ledger.close()
        self.temporary.cleanup()

    def new_campaign(
        self,
        label: str,
        *,
        terminal_mode: str | None,
    ) -> tuple[ResearchJournal, ResearchCampaignSpec]:
        ledger = SQLiteLedger(self.root / f"{label}.sqlite3")
        self.ledgers.append(ledger)
        journal = ResearchJournal(ledger, self.store)
        initial = ResearchInitialGraph(
            root_question_digest=digest(f"{label}-question"),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        journal.persist_initial_graph(initial)
        spec = ResearchCampaignSpec(
            root_question_digest=initial.root_question_digest,
            initial_state_digest=initial.initial_state_digest,
            initial_frontier_digest=initial.initial_state_digest,
            adapter_id="portfolio-fixture",
            limits=ResearchCampaignLimits(
                max_steps=8,
                max_failures=4,
                max_wall_time_ms=100_000,
                max_total_output_bytes=100 * 1024 * 1024,
            ),
        ).with_digest()
        journal.append_campaign(spec)
        if terminal_mode == "success":
            journal.append_campaign_terminal(
                ResearchCampaignTerminal(
                    campaign_digest=spec.campaign_digest,
                    completed_steps=0,
                    failed_steps=0,
                    total_output_bytes=0,
                    total_wall_time_ms=0,
                    stop_reason=ResearchStopReason.COMPLETED,
                ).with_digest()
            )
        elif terminal_mode == "failed":
            self.commit_failed_child_step(journal, spec, label)
        elif terminal_mode is not None:
            raise AssertionError(f"unknown terminal mode {terminal_mode}")
        return journal, spec

    def commit_failed_child_step(
        self,
        journal: ResearchJournal,
        spec: ResearchCampaignSpec,
        label: str,
    ) -> None:
        target = ResearchOutputBlob.capture(
            "application/octet-stream",
            f"{label}-target".encode("utf-8"),
        )
        envelope = ResearchNodeEnvelope(
            node_id=f"{label}-failed-1",
            frontier_digest=spec.initial_frontier_digest,
            target_digest=target.payload_digest,
            context_digests=(),
            instruction="Return an intentionally invalid child candidate.",
            budget=self.node_budget(),
            tool_policy=ResearchToolPolicy(digest("sandbox"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id=spec.adapter_id,
            action_kind="child-search",
            strategy_id="synthetic",
            worker_identity_digest=digest("child-worker"),
            checker_capability="child-check",
            checker_identity_digest=digest("child-checker"),
        ).with_digest()
        action = ProposedResearchAction(binding, envelope, (target,))
        journal.persist_proposed_action(action)
        decision = ResearchStepDecision(
            campaign_digest=spec.campaign_digest,
            ordinal=0,
            frontier_digest=spec.initial_frontier_digest,
            coordinator_derivation_identity_digest=digest("child-coordinator"),
            candidate_action_digests=(binding.action_digest,),
            selected_action_digest=binding.action_digest,
            selected_envelope_digest=envelope.payload_digest,
            input_blob_digests=(target.payload_digest,),
            new_input_blob_digests=(target.payload_digest,),
        ).with_digest()
        journal.append_decision(decision)
        submission = wrap_worker_outputs(
            envelope,
            binding.worker_identity_digest,
            (("application/octet-stream", b"invalid-child-candidate"),),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("synthetic-invalid",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            envelope.payload_digest,
            binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            3,
            4096,
            0,
            0,
        )
        journal.persist_attempt(
            CheckedResearchAttempt(action, submission, telemetry, check)
        )
        delta = ResearchGraphDelta(
            action_digest=binding.action_digest,
            check_result_digest=check.check_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        journal.persist_delta(delta)
        terminal = ResearchStepTerminal(
            campaign_digest=spec.campaign_digest,
            ordinal=0,
            decision_digest=decision.decision_digest,
            action_digest=binding.action_digest,
            outcome=ResearchStepOutcome.FAILED,
            submission_digest=submission.payload_digest,
            telemetry_digest=telemetry.payload_digest,
            check_result_digest=check.check_digest,
            delta_digest=delta.delta_digest,
            resulting_frontier_digest=research_frontier_digest(
                decision.frontier_digest,
                binding.action_digest,
                delta.delta_digest,
                ResearchStepOutcome.FAILED,
            ),
            ordinary_blob_digests=(target.payload_digest,),
            quarantined_blob_digests=(submission.outputs[0].payload_digest,),
            derived_blob_digests=(),
            promoted_blob_digests=(),
            charged_output_bytes=target.size_bytes + submission.outputs[0].size_bytes,
            charged_wall_time_ms=3,
        ).with_digest()
        journal.append_step_terminal(terminal)
        journal.append_campaign_terminal(
            ResearchCampaignTerminal(
                campaign_digest=spec.campaign_digest,
                head_step_terminal_digest=terminal.terminal_digest,
                completed_steps=1,
                failed_steps=1,
                total_output_bytes=terminal.charged_output_bytes,
                total_wall_time_ms=terminal.charged_wall_time_ms,
                # Even a superficially favorable stop marker must not erase
                # the exact failed-step count in the child dossier.
                stop_reason=ResearchStopReason.COMPLETED,
            ).with_digest()
        )

    @staticmethod
    def node_budget() -> ResearchResourceBudget:
        return ResearchResourceBudget(
            max_output_blobs=2,
            max_output_blob_bytes=1024 * 1024,
            max_total_output_bytes=4 * 1024 * 1024,
            max_wall_time_ms=10_000,
            max_peak_memory_bytes=128 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        )

    def make_portfolio(self, modes: tuple[str, ...] = ("success", "success")):
        parent_journal, parent_spec = self.new_campaign(
            "parent-" + "-".join(modes),
            terminal_mode=None,
        )
        child_entries = []
        for index, mode in enumerate(modes):
            label = f"child-{index}-{mode}-{'-'.join(modes)}"
            journal, spec = self.new_campaign(label, terminal_mode=mode)
            scope = ScopeRef(
                domain_pack_and_version="synthetic.portfolio@1",
                normalized_scope_digest=digest(f"scope-{index}-{'-'.join(modes)}"),
                scope_payload={"lemma": index},
            )
            child_entries.append((journal, spec, scope))

        parent_scope = ScopeRef(
            domain_pack_and_version="synthetic.portfolio@1",
            normalized_scope_digest=digest(f"parent-scope-{'-'.join(modes)}"),
            scope_payload={"theorem": "parent"},
        )
        shards = tuple(
            ChildCampaignShardSpec(
                shard_id=f"lemma-{index:02d}",
                parent_campaign_digest=parent_spec.campaign_digest,
                parent_root_question_digest=parent_spec.root_question_digest,
                child_campaign_spec=spec,
                child_scope=scope,
            ).with_digest()
            for index, (_, spec, scope) in enumerate(child_entries)
        )
        coverage_obligation = CoverageObligation(
            parent_scope=parent_scope,
            child_scopes=tuple(item.child_scope for item in shards),
            relation=CoverageRelation.EXACT_UNION_COVERAGE.value,
        )
        plan = PortfolioShardPlan(
            parent_campaign_spec=parent_spec,
            parent_scope=parent_scope,
            coordinator_identity_digest=digest("portfolio-coordinator"),
            child_shards=shards,
            coverage_obligation=coverage_obligation,
            coverage_validator_digest=self.coverage_validator.validator_digest,
            join_action_kind="join-lemmas",
            join_strategy_id="coordinator",
            join_worker_identity_digest=digest("join-worker"),
            join_checker_capability="join-check",
            join_checker_identity_digest=digest("join-checker"),
        ).with_digest()
        journals = {
            spec.campaign_digest: journal for journal, spec, _ in child_entries
        }
        dossiers = tuple(
            load_terminal_child_campaign_dossier(plan, shard.shard_digest, journals[
                shard.child_campaign_spec.campaign_digest
            ])
            for shard in plan.child_shards
        )
        coverage_payload = self.coverage_validator.payload(coverage_obligation)
        coverage_certificate = CoverageCertificate(
            obligation_digest=obligation_digest(coverage_obligation),
            certificate_type="synthetic/ExactPortfolioUnion@1",
            payload_digest=sha256_digest(coverage_payload),
        )
        return SimpleNamespace(
            parent_journal=parent_journal,
            parent_spec=parent_spec,
            plan=plan,
            child_journals=journals,
            dossiers=dossiers,
            coverage_payload=coverage_payload,
            coverage_certificate=coverage_certificate,
        )

    def prepare(self, fixture):
        return prepare_coordinator_join(
            fixture.plan,
            fixture.dossiers,
            fixture.child_journals,
            fixture.coverage_certificate,
            fixture.coverage_payload,
            self.coverage_validator,
        )

    def commit_parent_join_action(
        self,
        fixture,
        handoff: CoordinatorJoinHandoff,
        *,
        consume_evidence: bool = True,
    ) -> ResearchStepTerminal:
        blobs = [
            ResearchOutputBlob.capture(
                "application/vnd.proofgraph.join-handoff+json",
                handoff.to_bytes(),
            ),
            ResearchOutputBlob.capture(
                "application/vnd.proofgraph.coverage+json",
                fixture.coverage_payload,
            ),
            *(
                ResearchOutputBlob.capture(
                    "application/vnd.proofgraph.child-dossier+json",
                    dossier.to_bytes(),
                )
                for dossier in fixture.dossiers
            ),
        ]
        by_digest = {item.payload_digest: item for item in blobs}
        target = by_digest[handoff.payload_digest]
        contexts = tuple(sorted(set(by_digest) - {target.payload_digest}))
        self.assertEqual(contexts, handoff.context_payload_digests)
        envelope = ResearchNodeEnvelope(
            node_id="parent-join-1",
            frontier_digest=fixture.parent_spec.initial_frontier_digest,
            target_digest=target.payload_digest,
            context_digests=contexts,
            instruction="Validate and assemble the exact child lemma handoff.",
            budget=self.node_budget(),
            tool_policy=ResearchToolPolicy(digest("sandbox"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id=fixture.parent_spec.adapter_id,
            action_kind=fixture.plan.join_action_kind,
            strategy_id=fixture.plan.join_strategy_id,
            worker_identity_digest=fixture.plan.join_worker_identity_digest,
            checker_capability=fixture.plan.join_checker_capability,
            checker_identity_digest=fixture.plan.join_checker_identity_digest,
        ).with_digest()
        action = ProposedResearchAction(
            binding,
            envelope,
            tuple(by_digest[key] for key in sorted(by_digest)),
        )
        fixture.parent_journal.persist_proposed_action(action)
        decision = ResearchStepDecision(
            campaign_digest=fixture.parent_spec.campaign_digest,
            ordinal=0,
            frontier_digest=fixture.parent_spec.initial_frontier_digest,
            coordinator_derivation_identity_digest=(
                fixture.plan.coordinator_identity_digest
            ),
            candidate_action_digests=(binding.action_digest,),
            selected_action_digest=binding.action_digest,
            selected_envelope_digest=envelope.payload_digest,
            input_blob_digests=tuple(sorted(by_digest)),
            new_input_blob_digests=tuple(sorted(by_digest)),
        ).with_digest()
        fixture.parent_journal.append_decision(decision)

        evidence = parent_join_evidence(fixture.plan, handoff, action)
        submission = wrap_worker_outputs(
            envelope,
            binding.worker_identity_digest,
            (("application/vnd.proofgraph.parent-join-evidence+json", evidence.to_bytes()),),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("synthetic-join-valid",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            envelope.payload_digest,
            binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            5,
            8192,
            0,
            0,
        )
        fixture.parent_journal.persist_attempt(
            CheckedResearchAttempt(action, submission, telemetry, check)
        )
        evidence_payload_digest = submission.outputs[0].payload_digest
        delta = ResearchGraphDelta(
            action_digest=binding.action_digest,
            check_result_digest=check.check_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(
                (evidence_payload_digest,) if consume_evidence else ()
            ),
        ).with_digest()
        fixture.parent_journal.persist_delta(
            delta,
            promoted_output_digests=(evidence_payload_digest,),
        )
        ordinary = tuple(sorted({*by_digest, evidence_payload_digest}))
        terminal = ResearchStepTerminal(
            campaign_digest=fixture.parent_spec.campaign_digest,
            ordinal=0,
            decision_digest=decision.decision_digest,
            action_digest=binding.action_digest,
            outcome=ResearchStepOutcome.COMPLETED,
            submission_digest=submission.payload_digest,
            telemetry_digest=telemetry.payload_digest,
            check_result_digest=check.check_digest,
            delta_digest=delta.delta_digest,
            resulting_frontier_digest=research_frontier_digest(
                decision.frontier_digest,
                binding.action_digest,
                delta.delta_digest,
                ResearchStepOutcome.COMPLETED,
            ),
            ordinary_blob_digests=ordinary,
            quarantined_blob_digests=(evidence_payload_digest,),
            derived_blob_digests=(),
            promoted_blob_digests=(evidence_payload_digest,),
            charged_output_bytes=(
                sum(item.size_bytes for item in by_digest.values())
                + submission.outputs[0].size_bytes
            ),
            charged_wall_time_ms=5,
        ).with_digest()
        fixture.parent_journal.append_step_terminal(terminal)
        return terminal

    def test_terminal_dossiers_and_observation_replay_canonically(self) -> None:
        fixture = self.make_portfolio()
        replayed = tuple(
            load_terminal_child_campaign_dossier(
                fixture.plan,
                shard.shard_digest,
                fixture.child_journals[shard.child_campaign_spec.campaign_digest],
            )
            for shard in fixture.plan.child_shards
        )
        self.assertEqual(replayed, fixture.dossiers)
        self.assertEqual(
            TerminalChildCampaignDossier.from_bytes(replayed[0].to_bytes()),
            replayed[0],
        )
        first = observe_distributed_portfolio(
            fixture.plan,
            fixture.dossiers,
            fixture.child_journals,
        )
        second = observe_distributed_portfolio(
            fixture.plan,
            fixture.dossiers + fixture.dossiers,
            fixture.child_journals,
        )
        self.assertEqual(first, second)
        self.assertTrue(first.join_eligible)
        self.assertEqual(first.authority_effect, "none")
        self.assertFalse(first.closure_created)
        self.assertFalse(first.authoritative_status_created)

    def test_missing_child_is_visible_and_cannot_prepare_join(self) -> None:
        fixture = self.make_portfolio()
        partial = fixture.dossiers[:1]
        observation = observe_distributed_portfolio(
            fixture.plan,
            partial,
            fixture.child_journals,
        )
        self.assertFalse(observation.join_eligible)
        self.assertEqual(
            tuple(item.disposition for item in observation.shards),
            (
                PortfolioShardDisposition.READY,
                PortfolioShardDisposition.MISSING,
            ),
        )
        with self.assertRaisesRegex(DistributedPortfolioError, "not eligible"):
            prepare_coordinator_join(
                fixture.plan,
                partial,
                fixture.child_journals,
                fixture.coverage_certificate,
                fixture.coverage_payload,
                self.coverage_validator,
            )

    def test_conflicting_child_dossiers_are_quarantined_from_join(self) -> None:
        fixture = self.make_portfolio()
        original = fixture.dossiers[0]
        conflicting = replace(
            original,
            dossier_digest="",
            final_frontier_digest=digest("conflicting-child-frontier"),
        ).with_digest()
        observation = observe_distributed_portfolio(
            fixture.plan,
            (original, conflicting, fixture.dossiers[1]),
            fixture.child_journals,
        )
        dispositions = {
            item.shard_digest: item.disposition for item in observation.shards
        }
        self.assertEqual(
            dispositions[original.shard_digest],
            PortfolioShardDisposition.CONFLICT,
        )
        self.assertFalse(observation.join_eligible)

    def test_failed_child_terminal_cannot_satisfy_join(self) -> None:
        fixture = self.make_portfolio(("success", "failed"))
        observation = observe_distributed_portfolio(
            fixture.plan,
            fixture.dossiers,
            fixture.child_journals,
        )
        by_shard = {
            item.shard_digest: item.disposition for item in observation.shards
        }
        failed_dossier = next(
            item for item in fixture.dossiers if item.failed_steps == 1
        )
        ready_dossier = next(
            item for item in fixture.dossiers if item.failed_steps == 0
        )
        self.assertEqual(
            by_shard[ready_dossier.shard_digest],
            PortfolioShardDisposition.READY,
        )
        self.assertEqual(
            by_shard[failed_dossier.shard_digest],
            PortfolioShardDisposition.FAILED,
        )
        self.assertFalse(observation.join_eligible)

    def test_join_requires_accepted_exact_coverage(self) -> None:
        fixture = self.make_portfolio()
        bad_payload = b'{"not":"coverage"}'
        bad_certificate = CoverageCertificate(
            obligation_digest=obligation_digest(fixture.plan.coverage_obligation),
            certificate_type="synthetic/ExactPortfolioUnion@1",
            payload_digest=sha256_digest(bad_payload),
        )
        with self.assertRaisesRegex(DistributedPortfolioError, "lack accepted coverage"):
            prepare_coordinator_join(
                fixture.plan,
                fixture.dossiers,
                fixture.child_journals,
                bad_certificate,
                bad_payload,
                self.coverage_validator,
            )

    def test_shared_cas_children_are_inert_until_validated_parent_action(self) -> None:
        fixture = self.make_portfolio()
        preparation = self.prepare(fixture)
        handoff = preparation.handoff
        self.assertEqual(
            CoordinatorJoinHandoff.from_bytes(handoff.to_bytes()),
            handoff,
        )

        # Simulate a common object pool containing every coordinator input.
        # Presence here is deliberately insufficient: no parent decision,
        # checker result, terminal, or adapter delta exists yet.
        self.store.put(handoff.to_bytes(), expected_id=handoff.payload_digest)
        self.store.put(
            fixture.coverage_payload,
            expected_id=handoff.coverage_payload_digest,
        )
        for dossier in fixture.dossiers:
            self.store.put(dossier.to_bytes(), expected_id=dossier.payload_digest)
        with self.assertRaisesRegex(
            DistributedPortfolioError,
            "no validated parent join journal action",
        ):
            issue_coordinator_join_receipt(
                handoff,
                fixture.dossiers,
                fixture.child_journals,
                fixture.coverage_payload,
                self.coverage_validator,
                fixture.parent_journal,
            )

        self.commit_parent_join_action(fixture, handoff)
        receipt = issue_coordinator_join_receipt(
            handoff,
            fixture.dossiers,
            fixture.child_journals,
            fixture.coverage_payload,
            self.coverage_validator,
            fixture.parent_journal,
        )
        replayed = issue_coordinator_join_receipt(
            handoff,
            fixture.dossiers,
            fixture.child_journals,
            fixture.coverage_payload,
            self.coverage_validator,
            fixture.parent_journal,
        )
        self.assertIs(type(receipt), CoordinatorJoinReceipt)
        self.assertEqual(replayed, receipt)
        self.assertEqual(receipt.authority_effect, "none")
        self.assertFalse(receipt.closure_created)
        self.assertFalse(receipt.authoritative_status_created)
        parent_state = fixture.parent_journal.resume(
            fixture.parent_spec.campaign_digest
        )
        self.assertEqual(parent_state.completed_steps, 1)
        self.assertEqual(parent_state.initial_graph.claims, ())
        self.assertEqual(parent_state.initial_graph.edges, ())

    def test_checker_output_without_adapter_consumption_has_no_join_receipt(self) -> None:
        fixture = self.make_portfolio()
        handoff = self.prepare(fixture).handoff
        self.commit_parent_join_action(
            fixture,
            handoff,
            consume_evidence=False,
        )
        with self.assertRaisesRegex(
            DistributedPortfolioError,
            "adapter delta did not consume",
        ):
            issue_coordinator_join_receipt(
                handoff,
                fixture.dossiers,
                fixture.child_journals,
                fixture.coverage_payload,
                self.coverage_validator,
                fixture.parent_journal,
            )


if __name__ == "__main__":
    unittest.main()
