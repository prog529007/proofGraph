from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.journal import ResearchJournal, ResearchStopReason
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_target_pilots.models import TotalColoringCertificate
from proofgraph_target_pilots.research import (
    build_total_coloring_task,
    check_total_coloring_candidate,
    derive_recoloring_handoff,
)
from proofgraph_target_pilots.synthesis import (
    SYNTHESIS_CRITIC1_STAGE,
    SYNTHESIS_CRITIC2_STAGE,
    SYNTHESIS_PROPOSAL_STAGE,
    SYNTHESIS_REVISION_STAGE,
    SYNTHESIS_STAGES,
    TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE,
    TOTAL_COLORING_SYNTHESIS_PROPOSAL_MEDIA_TYPE,
    TOTAL_COLORING_SYNTHESIS_REVISION_MEDIA_TYPE,
    DeterministicTotalColoringSynthesisFixtureExecutor,
    TotalColoringSynthesisCampaignAdapter,
    TotalColoringSynthesisChecker,
    TotalColoringSynthesisCritique,
    TotalColoringSynthesisError,
    TotalColoringSynthesisPlan,
    TotalColoringSynthesisProposal,
    TotalColoringSynthesisRevision,
    TotalColoringSynthesisRouteTemplate,
    build_total_coloring_synthesis_action,
    build_total_coloring_synthesis_stage_task,
    fixture_total_coloring_synthesis_route_template,
    prepare_total_coloring_synthesis_campaign_seed,
    total_coloring_synthesis_output_media_type,
    total_coloring_synthesis_output_contract,
    total_coloring_synthesis_output_role,
)
from proofgraph_target_pilots.theorem import (
    TotalColoringLemmaCandidate,
    TotalColoringSkepticReport,
    build_total_coloring_lemma_task,
    build_total_coloring_skeptic_task,
)


REPOSITORY = Path(__file__).resolve().parent.parent


def _snapshot() -> bytes:
    return (
        REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
    ).read_bytes()[:-1]


def _base_sources(root_claim_digest: str) -> tuple[bytes, ...]:
    graph = SimpleGraph(
        vertex_count=7,
        edges=tuple((0, leaf) for leaf in range(1, 7)),
    )
    certificate = TotalColoringCertificate(
        graph_payload_digest=graph.payload_digest,
        vertex_colors=(0, 7, 7, 7, 7, 7, 7),
        edge_colors=(1, 2, 3, 4, 5, 6),
    )
    color_task = build_total_coloring_task(_snapshot(), graph)
    checked = check_total_coloring_candidate(
        color_task, _snapshot(), graph, certificate.to_bytes()
    )
    handoff = derive_recoloring_handoff(
        checked, graph, certificate.to_bytes()
    )
    lemma_task = build_total_coloring_lemma_task(
        root_claim_digest=root_claim_digest,
        target_snapshot_payload=_snapshot(),
        handoff_payloads=(handoff.to_bytes(),),
    )
    lemma = TotalColoringLemmaCandidate(
        task_payload_digest=lemma_task.payload_digest,
        source_handoff_payload_digests=(handoff.handoff_digest,),
        candidate_id="fixture-local-extension-lemma",
        hypotheses=("One typed local extension witness is available.",),
        conclusion="A bounded configuration may support a reduction.",
        mechanism="Generalize only after checking every boundary assignment.",
        proof_obligations=("Prove the configuration family is unavoidable.",),
    )
    skeptic_task = build_total_coloring_skeptic_task(
        root_claim_digest=root_claim_digest,
        target_snapshot_payload=_snapshot(),
        lemma_candidate_payload=lemma.to_bytes(),
        handoff_payloads=(handoff.to_bytes(),),
    )
    skeptic = TotalColoringSkepticReport(
        task_payload_digest=skeptic_task.payload_digest,
        lemma_candidate_payload_digest=lemma.payload_digest,
        disposition="blocked",
        blocking_obligations=("Unavoidability remains unproved.",),
        generalization_risks=("One witnessed coloring is not universal.",),
        recommended_next_actions=("Enumerate normalized boundary colorings.",),
    )
    return handoff.to_bytes(), lemma.to_bytes(), skeptic.to_bytes()


def _plan(campaign_id: str, root_claim_digest: str) -> TotalColoringSynthesisPlan:
    return TotalColoringSynthesisPlan(
        campaign_id=campaign_id,
        root_claim_digest=root_claim_digest,
        target_snapshot_digest=sha256_digest(_snapshot()),
        objective=(
            "Produce a falsifiable global proof architecture from exact typed "
            "research evidence."
        ),
        required_synthesis_questions=(
            "Which local configurations would yield a genuine reduction?",
            "Which coverage and universal extension lemmas remain?",
        ),
        required_nonclaims=(
            "Finite checked evidence is not a proof of the universal theorem.",
        ),
    )


def _routes():  # type: ignore[no-untyped-def]
    identities = {
        stage: sha256_digest(f"fixture-synthesis-{stage}-worker".encode("ascii"))
        for stage in SYNTHESIS_STAGES
    }
    return {
        stage: (
            fixture_total_coloring_synthesis_route_template(
                stage=stage,
                worker_identity_digest=identities[stage],
            ),
        )
        for stage in SYNTHESIS_STAGES
    }


def _aggregate_sources() -> tuple[bytes, ...]:
    revision = TotalColoringSynthesisRevision(
        task_payload_digest=sha256_digest(b"wave-b-revision-task"),
        proposal_payload_digest=sha256_digest(b"wave-b-proposal"),
        critic1_payload_digest=sha256_digest(b"wave-b-critic-one"),
        revision_id="wave-b-revision",
        revised_statement="A grouped synthesis revision.",
        hypotheses=("One grouped synthesis hypothesis.",),
        revised_mechanism="Retain only mechanisms that survived critic one.",
        addressed_objections=("One critic-one objection is addressed.",),
        remaining_obligations=("A coverage obligation remains.",),
        falsification_tests=("Search the next finite obstruction family.",),
    )
    critic = TotalColoringSynthesisCritique(
        task_payload_digest=sha256_digest(b"wave-b-critic-two-task"),
        subject_payload_digest=revision.payload_digest,
        critic_round=2,
        disposition="promising",
        objections=("Global coverage remains unresolved.",),
        counterexample_searches=("Test the next obstruction family.",),
        required_changes=(),
        surviving_strengths=("The mechanism is explicit and falsifiable.",),
    )
    return revision.to_bytes(), critic.to_bytes()


def _stage_chain(
    plan: TotalColoringSynthesisPlan,
    sources: tuple[bytes, ...],
):  # type: ignore[no-untyped-def]
    proposal_task = build_total_coloring_synthesis_stage_task(
        stage=SYNTHESIS_PROPOSAL_STAGE,
        objective_plan_payload=plan.to_bytes(),
        source_payloads=sources,
    )
    proposal = TotalColoringSynthesisProposal(
        task_payload_digest=proposal_task.payload_digest,
        objective_plan_payload_digest=proposal_task.objective_plan_payload_digest,
        imported_source_payload_digests=(
            proposal_task.imported_source_payload_digests
        ),
        proposal_id="contract-proposal",
        proposed_statement="One exact synthesis proposal.",
        hypotheses=("One explicit hypothesis.",),
        synthesis_mechanism="Combine only the digest-bound source mechanisms.",
        proof_obligations=("Prove the remaining coverage statement.",),
        falsification_tests=("Search for one excluded configuration.",),
    )
    critic1_task = build_total_coloring_synthesis_stage_task(
        stage=SYNTHESIS_CRITIC1_STAGE,
        objective_plan_payload=plan.to_bytes(),
        source_payloads=sources,
        proposal_payload=proposal.to_bytes(),
    )
    critic1 = TotalColoringSynthesisCritique(
        task_payload_digest=critic1_task.payload_digest,
        subject_payload_digest=proposal.payload_digest,
        critic_round=1,
        disposition="blocked",
        objections=("The coverage step is not yet justified.",),
        counterexample_searches=("Test configurations outside the source corpus.",),
        required_changes=("State and prove an unavoidable-set lemma.",),
        surviving_strengths=("The proposed mechanism is falsifiable.",),
    )
    revision_task = build_total_coloring_synthesis_stage_task(
        stage=SYNTHESIS_REVISION_STAGE,
        objective_plan_payload=plan.to_bytes(),
        source_payloads=sources,
        proposal_payload=proposal.to_bytes(),
        critic1_payload=critic1.to_bytes(),
    )
    revision = TotalColoringSynthesisRevision(
        task_payload_digest=revision_task.payload_digest,
        proposal_payload_digest=proposal.payload_digest,
        critic1_payload_digest=critic1.payload_digest,
        revision_id="contract-revision",
        revised_statement="One critic-bound synthesis revision.",
        hypotheses=("One explicit revised hypothesis.",),
        revised_mechanism="Separate coverage from reducibility.",
        addressed_objections=("The missing coverage step is now explicit.",),
        remaining_obligations=("Prove both coverage and reducibility.",),
        falsification_tests=("Search for a configuration outside the catalogue.",),
    )
    critic2_task = build_total_coloring_synthesis_stage_task(
        stage=SYNTHESIS_CRITIC2_STAGE,
        objective_plan_payload=plan.to_bytes(),
        source_payloads=sources,
        proposal_payload=proposal.to_bytes(),
        critic1_payload=critic1.to_bytes(),
        revision_payload=revision.to_bytes(),
    )
    critic2 = TotalColoringSynthesisCritique(
        task_payload_digest=critic2_task.payload_digest,
        subject_payload_digest=revision.payload_digest,
        critic_round=2,
        disposition="promising",
        objections=("A formal coverage proof is still absent.",),
        counterexample_searches=("Test the revised catalogue boundary.",),
        required_changes=(),
        surviving_strengths=("Critic one is addressed explicitly.",),
    )
    return (
        {
            SYNTHESIS_PROPOSAL_STAGE: proposal_task,
            SYNTHESIS_CRITIC1_STAGE: critic1_task,
            SYNTHESIS_REVISION_STAGE: revision_task,
            SYNTHESIS_CRITIC2_STAGE: critic2_task,
        },
        {
            SYNTHESIS_PROPOSAL_STAGE: proposal,
            SYNTHESIS_CRITIC1_STAGE: critic1,
            SYNTHESIS_REVISION_STAGE: revision,
            SYNTHESIS_CRITIC2_STAGE: critic2,
        },
    )


def _adapter(seed):  # type: ignore[no-untyped-def]
    routes = _routes()
    return TotalColoringSynthesisCampaignAdapter(
        seed,
        proposal_route_templates=routes[SYNTHESIS_PROPOSAL_STAGE],
        critic1_route_templates=routes[SYNTHESIS_CRITIC1_STAGE],
        revision_route_templates=routes[SYNTHESIS_REVISION_STAGE],
        critic2_route_templates=routes[SYNTHESIS_CRITIC2_STAGE],
    )


class TotalColoringSynthesisTests(unittest.TestCase):
    def _run(
        self,
        root: Path,
        *,
        plan: TotalColoringSynthesisPlan,
        source_payloads: tuple[bytes, ...],
    ):  # type: ignore[no-untyped-def]
        store = FilesystemContentAddressedStore(root / "objects")
        ledger = SQLiteLedger(root / "research.sqlite3")
        self.addCleanup(ledger.close)
        seed = prepare_total_coloring_synthesis_campaign_seed(
            objective_plan_payload=plan.to_bytes(),
            source_payloads=source_payloads,
            store=store,
        )
        result = ResearchCampaignRunner(
            ResearchJournal(ledger, store),
            DeterministicTotalColoringSynthesisFixtureExecutor(),
        ).run(seed.spec, seed.initial_graph, _adapter(seed))
        return store, seed, result

    def test_fixture_campaign_runs_exact_four_stage_causal_chain(self) -> None:
        root_claim = sha256_digest(b"fixture-synthesis-root")
        with tempfile.TemporaryDirectory() as temporary:
            store, seed, result = self._run(
                Path(temporary),
                plan=_plan("fixture-grouped-synthesis", root_claim),
                source_payloads=_base_sources(root_claim),
            )
            self.assertEqual(result.state.completed_steps, 4)
            self.assertEqual(result.state.failed_steps, 0)
            self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
            action_kinds = {
                item.action_kind for item in result.state.completed_actions
            }
            self.assertEqual(
                action_kinds,
                {
                    f"total-coloring-synthesis-{stage}"
                    for stage in SYNTHESIS_STAGES
                },
            )
            outputs = {
                item.provenance["stage"]: item
                for item in result.state.artifacts
                if item.provenance.get("stage") in SYNTHESIS_STAGES
            }
            self.assertEqual(set(outputs), set(SYNTHESIS_STAGES))
            proposal = TotalColoringSynthesisProposal.from_bytes(
                store.get(outputs[SYNTHESIS_PROPOSAL_STAGE].payload_digest)
            )
            critic1 = TotalColoringSynthesisCritique.from_bytes(
                store.get(outputs[SYNTHESIS_CRITIC1_STAGE].payload_digest)
            )
            revision = TotalColoringSynthesisRevision.from_bytes(
                store.get(outputs[SYNTHESIS_REVISION_STAGE].payload_digest)
            )
            critic2 = TotalColoringSynthesisCritique.from_bytes(
                store.get(outputs[SYNTHESIS_CRITIC2_STAGE].payload_digest)
            )
            self.assertEqual(critic1.subject_payload_digest, proposal.payload_digest)
            self.assertEqual(revision.proposal_payload_digest, proposal.payload_digest)
            self.assertEqual(revision.critic1_payload_digest, critic1.payload_digest)
            self.assertEqual(critic2.subject_payload_digest, revision.payload_digest)
            self.assertEqual(critic1.critic_round, 1)
            self.assertEqual(critic2.critic_round, 2)
            self.assertEqual(seed.source_kind, "checked-theorem-evidence")
            self.assertTrue(
                all(
                    item.declared_trust_requirements["authority_effect"] == "none"
                    for item in outputs.values()
                )
            )

    def test_revision_and_critic_two_feed_a_global_architecture_campaign(self) -> None:
        root_claim = sha256_digest(b"fixture-grouped-root")
        with tempfile.TemporaryDirectory() as first_temporary:
            first_store, _seed, first = self._run(
                Path(first_temporary),
                plan=_plan("fixture-grouped-synthesis", root_claim),
                source_payloads=_base_sources(root_claim),
            )
            outputs = {
                item.provenance["stage"]: item
                for item in first.state.artifacts
                if item.provenance.get("stage") in SYNTHESIS_STAGES
            }
            aggregate_sources = (
                first_store.get(outputs[SYNTHESIS_REVISION_STAGE].payload_digest),
                first_store.get(outputs[SYNTHESIS_CRITIC2_STAGE].payload_digest),
            )
            global_root = sha256_digest(b"fixture-global-root")
            with tempfile.TemporaryDirectory() as second_temporary:
                _store, seed, second = self._run(
                    Path(second_temporary),
                    plan=_plan("fixture-global-architecture", global_root),
                    source_payloads=aggregate_sources,
                )
                self.assertEqual(seed.source_kind, "revised-synthesis-evidence")
                self.assertEqual(second.state.completed_steps, 4)
                self.assertIs(
                    second.terminal.stop_reason, ResearchStopReason.NO_ACTIONS
                )

    def test_checker_rejects_source_digest_crosswire(self) -> None:
        root_claim = sha256_digest(b"fixture-crosswire-root")
        plan = _plan("fixture-crosswire-synthesis", root_claim)
        sources = _base_sources(root_claim)
        task = build_total_coloring_synthesis_stage_task(
            stage=SYNTHESIS_PROPOSAL_STAGE,
            objective_plan_payload=plan.to_bytes(),
            source_payloads=sources,
        )
        route = _routes()[SYNTHESIS_PROPOSAL_STAGE][0].for_task(task)
        action = build_total_coloring_synthesis_action(
            adapter_id="total-coloring-theorem-synthesis",
            frontier_digest=sha256_digest(b"fixture-frontier"),
            task_payload=task.to_bytes(),
            objective_plan_payload=plan.to_bytes(),
            source_payloads=sources,
            route=route,
        )
        bad = TotalColoringSynthesisProposal(
            task_payload_digest=task.payload_digest,
            objective_plan_payload_digest=task.objective_plan_payload_digest,
            imported_source_payload_digests=(sha256_digest(b"crosswire-source"),),
            proposal_id="crosswired-proposal",
            proposed_statement="A crosswired statement.",
            hypotheses=("A crosswired hypothesis.",),
            synthesis_mechanism="A crosswired mechanism.",
            proof_obligations=("Reject this crosswire.",),
            falsification_tests=("Compare exact source digests.",),
        )
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            ((TOTAL_COLORING_SYNTHESIS_PROPOSAL_MEDIA_TYPE, bad.to_bytes()),),
        )
        inputs = {
            item.payload_digest: item.payload for item in action.new_input_blobs
        }
        outcome = TotalColoringSynthesisChecker(
            SYNTHESIS_PROPOSAL_STAGE
        ).check(action.envelope, submission, inputs)
        self.assertIs(outcome.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)

    def test_sources_reject_free_form_and_crosswired_aggregate_critique(self) -> None:
        root_claim = sha256_digest(b"fixture-source-reject-root")
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            with self.assertRaises(TotalColoringSynthesisError):
                prepare_total_coloring_synthesis_campaign_seed(
                    objective_plan_payload=_plan(
                        "fixture-reject-synthesis", root_claim
                    ).to_bytes(),
                    source_payloads=(b"unchecked free-form predecessor prose",),
                    store=store,
                )

        revision = TotalColoringSynthesisRevision(
            task_payload_digest=sha256_digest(b"revision-task"),
            proposal_payload_digest=sha256_digest(b"proposal"),
            critic1_payload_digest=sha256_digest(b"critic1"),
            revision_id="fixture-revision",
            revised_statement="A revision.",
            hypotheses=("A hypothesis.",),
            revised_mechanism="A mechanism.",
            addressed_objections=("An objection.",),
            remaining_obligations=("An obligation.",),
            falsification_tests=("A test.",),
        )
        critique = TotalColoringSynthesisCritique(
            task_payload_digest=sha256_digest(b"critic2-task"),
            subject_payload_digest=sha256_digest(b"another-revision"),
            critic_round=2,
            disposition="blocked",
            objections=("An objection.",),
            counterexample_searches=("A search.",),
            required_changes=("A change.",),
            surviving_strengths=("A strength.",),
        )
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            with self.assertRaises(TotalColoringSynthesisError):
                prepare_total_coloring_synthesis_campaign_seed(
                    objective_plan_payload=_plan(
                        "fixture-crosswired-aggregate", root_claim
                    ).to_bytes(),
                    source_payloads=(revision.to_bytes(), critique.to_bytes()),
                    store=store,
                )

    def test_live_routes_expose_role_specific_media_and_independence(self) -> None:
        boundary = sha256_digest(b"fixture-live-boundary")
        templates = {
            stage: TotalColoringSynthesisRouteTemplate.live_codex(
                stage=stage,
                worker_identity_digest=sha256_digest(
                    f"live-{stage}-worker".encode("ascii")
                ),
                strategy_id=f"live-{stage}-v1",
                boundary_manifest_digest=boundary,
                max_wall_time_ms=60_000,
                max_tool_calls=8,
                max_network_requests=8,
            )
            for stage in SYNTHESIS_STAGES
        }
        self.assertEqual(
            total_coloring_synthesis_output_media_type(SYNTHESIS_REVISION_STAGE),
            TOTAL_COLORING_SYNTHESIS_REVISION_MEDIA_TYPE,
        )
        self.assertEqual(
            total_coloring_synthesis_output_media_type(SYNTHESIS_CRITIC2_STAGE),
            TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE,
        )
        self.assertEqual(
            total_coloring_synthesis_output_role(SYNTHESIS_CRITIC1_STAGE),
            "total_coloring_synthesis_critic1",
        )
        self.assertTrue(
            all(item.network_policy.mode == "unrestricted" for item in templates.values())
        )

        root_claim = sha256_digest(b"fixture-independent-worker-root")
        with tempfile.TemporaryDirectory() as temporary:
            seed = prepare_total_coloring_synthesis_campaign_seed(
                objective_plan_payload=_plan(
                    "fixture-independent-worker-synthesis", root_claim
                ).to_bytes(),
                source_payloads=_base_sources(root_claim),
                store=FilesystemContentAddressedStore(
                    Path(temporary) / "objects"
                ),
            )
            shared_worker = sha256_digest(b"fixture-reused-author-critic")
            routes = _routes()
            routes[SYNTHESIS_PROPOSAL_STAGE] = (
                fixture_total_coloring_synthesis_route_template(
                    stage=SYNTHESIS_PROPOSAL_STAGE,
                    worker_identity_digest=shared_worker,
                ),
            )
            routes[SYNTHESIS_CRITIC1_STAGE] = (
                fixture_total_coloring_synthesis_route_template(
                    stage=SYNTHESIS_CRITIC1_STAGE,
                    worker_identity_digest=shared_worker,
                ),
            )
            with self.assertRaises(TotalColoringSynthesisError):
                TotalColoringSynthesisCampaignAdapter(
                    seed,
                    proposal_route_templates=routes[SYNTHESIS_PROPOSAL_STAGE],
                    critic1_route_templates=routes[SYNTHESIS_CRITIC1_STAGE],
                    revision_route_templates=routes[SYNTHESIS_REVISION_STAGE],
                    critic2_route_templates=routes[SYNTHESIS_CRITIC2_STAGE],
                )

    def test_live_wave_b_and_c_contracts_match_every_strict_parser_field(self) -> None:
        boundary = sha256_digest(b"fixture-live-contract-boundary")
        parser_by_stage = {
            SYNTHESIS_PROPOSAL_STAGE: TotalColoringSynthesisProposal,
            SYNTHESIS_CRITIC1_STAGE: TotalColoringSynthesisCritique,
            SYNTHESIS_REVISION_STAGE: TotalColoringSynthesisRevision,
            SYNTHESIS_CRITIC2_STAGE: TotalColoringSynthesisCritique,
        }
        root_claim = sha256_digest(b"fixture-live-contract-root")
        cases = (
            (
                "wave-b-checked-theorem-evidence",
                _plan("wave-b-contract", root_claim),
                _base_sources(root_claim),
            ),
            (
                "wave-c-revised-synthesis-evidence",
                _plan("wave-c-contract", root_claim),
                _aggregate_sources(),
            ),
        )
        for family, plan, sources in cases:
            tasks, records = _stage_chain(plan, sources)
            for stage in SYNTHESIS_STAGES:
                with self.subTest(source_family=family, stage=stage):
                    task = tasks[stage]
                    contract_payload = total_coloring_synthesis_output_contract(task)
                    contract = json.loads(contract_payload.decode("utf-8"))
                    self.assertEqual(canonical_json_bytes(contract), contract_payload)
                    parser = parser_by_stage[stage]
                    self.assertEqual(
                        frozenset(contract["properties"]), parser._FIELDS
                    )
                    self.assertEqual(contract["required"], sorted(parser._FIELDS))
                    self.assertFalse(contract["additionalProperties"])
                    self.assertEqual(
                        contract["properties"]["profile"]["const"],
                        records[stage].profile,
                    )
                    self.assertEqual(
                        contract["properties"]["task_payload_digest"]["const"],
                        task.payload_digest,
                    )
                    self.assertEqual(
                        contract["x-causalBindings"],
                        {
                            "critic1_payload_digest": task.critic1_payload_digest,
                            "imported_source_payload_digests": list(
                                task.imported_source_payload_digests
                            ),
                            "objective_plan_payload_digest": (
                                task.objective_plan_payload_digest
                            ),
                            "proposal_payload_digest": task.proposal_payload_digest,
                            "revision_payload_digest": task.revision_payload_digest,
                            "stage": task.stage,
                            "task_payload_digest": task.payload_digest,
                        },
                    )
                    for key, value in (
                        ("authoritative_status_created", False),
                        ("authority_effect", "none"),
                        ("closure_created", False),
                        ("schema_version", 1),
                    ):
                        self.assertEqual(
                            contract["properties"][key]["const"], value
                        )
                    route = TotalColoringSynthesisRouteTemplate.live_codex(
                        stage=stage,
                        worker_identity_digest=sha256_digest(
                            f"{family}-{stage}-worker".encode("ascii")
                        ),
                        strategy_id=f"{family}-{stage}",
                        boundary_manifest_digest=boundary,
                        max_wall_time_ms=60_000,
                        max_tool_calls=8,
                        max_network_requests=8,
                    ).for_task(task)
                    self.assertIn(
                        "<semantic_output_contract>\n"
                        + contract_payload.decode("utf-8")
                        + "\n</semantic_output_contract>",
                        route.instruction,
                    )


if __name__ == "__main__":
    unittest.main()
