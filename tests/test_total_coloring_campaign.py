from __future__ import annotations

from pathlib import Path
import json
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import ResearchJournal, ResearchStopReason
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_target_pilots.campaign import (
    TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
    TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
    TotalColoringCampaignError,
    TotalColoringCampaignExecutor,
    TotalColoringCandidateChecker,
    TotalColoringCandidateRoute,
    TotalColoringResearchCampaignAdapter,
    build_total_coloring_candidate_action,
    build_total_coloring_handoff_action,
    fixture_total_coloring_candidate_route,
    prepare_total_coloring_campaign_seed,
    total_coloring_codex_output_role_specs,
    total_coloring_handoff_checker_identity,
    total_coloring_handoff_worker_identity,
)
from proofgraph_target_pilots.models import TotalColoringCertificate
from proofgraph_target_pilots.research import (
    check_total_coloring_candidate,
    derive_recoloring_handoff,
)
from proofgraph_target_pilots.theorem import (
    LEMMA_STAGE,
    SKEPTIC_STAGE,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringLemmaChecker,
    TotalColoringLemmaTask,
    TotalColoringSkepticChecker,
    TotalColoringSkepticReport,
    TotalColoringSkepticTask,
    TotalColoringTheoremError,
    TotalColoringTheoremRouteTemplate,
    build_total_coloring_lemma_action,
    build_total_coloring_lemma_task,
    build_total_coloring_skeptic_action,
    build_total_coloring_skeptic_task,
    fixture_total_coloring_theorem_route_template,
    total_coloring_theorem_output_role_specs,
)


REPOSITORY = Path(__file__).resolve().parent.parent


def _snapshot() -> bytes:
    payload = (
        REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
    ).read_bytes()
    return payload[:-1]


def _star() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=7,
        edges=tuple((0, leaf) for leaf in range(1, 7)),
    )


def _certificate(graph: SimpleGraph) -> TotalColoringCertificate:
    return TotalColoringCertificate(
        graph_payload_digest=graph.payload_digest,
        vertex_colors=(0, 7, 7, 7, 7, 7, 7),
        edge_colors=(1, 2, 3, 4, 5, 6),
    )


class TotalColoringCampaignTests(unittest.TestCase):
    def test_measured_campaign_canary_is_canonical_and_causally_bound(self) -> None:
        payload = (
            REPOSITORY
            / "benchmarks/poc/total_coloring_campaign_canary_2026_08_30/result.json"
        ).read_bytes()
        report = json.loads(payload)
        from proofgraph.canonical import canonical_json_bytes

        self.assertEqual(payload, canonical_json_bytes(report) + b"\n")
        self.assertEqual(report["campaign"]["completed_steps"], 4)
        self.assertEqual(report["campaign"]["failed_steps"], 0)
        self.assertEqual(report["campaign"]["stop_reason"], "no_actions")
        causal = report["causal_bindings"]
        self.assertEqual(
            causal["candidate_certificate_payload_digest"],
            causal["handoff_certificate_payload_digest"],
        )
        self.assertEqual(
            causal["lemma_source_handoff_payload_digests"],
            [causal["handoff_payload_digest"]],
        )
        self.assertEqual(
            causal["skeptic_lemma_payload_digest"],
            causal["lemma_payload_digest"],
        )
        self.assertFalse(report["mathematical_authority"])

    def test_live_action_surface_binds_exact_inputs_and_network_route(self) -> None:
        graph = _star()
        snapshot = _snapshot()
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            seed = prepare_total_coloring_campaign_seed(
                target_snapshot_payload=snapshot,
                graph=graph,
                store=store,
            )
        route = TotalColoringCandidateRoute.live_codex(
            seed.task,
            worker_identity_digest=sha256_digest(b"live-codex-worker"),
            boundary_manifest_digest=sha256_digest(b"inspected-boundary"),
            max_wall_time_ms=60_000,
            max_tool_calls=16,
            max_network_requests=16,
        )
        action = build_total_coloring_candidate_action(
            frontier_digest=seed.initial_graph.initial_state_digest,
            task_payload=seed.task.to_bytes(),
            target_snapshot_payload=snapshot,
            graph_payload=graph.to_bytes(),
            formula_payload=seed.formula_payload,
            route=route,
        )

        self.assertEqual(action.envelope.target_digest, seed.task.task_digest)
        self.assertEqual(len(action.envelope.context_digests), 3)
        self.assertEqual(len(action.new_input_blobs), 4)
        self.assertEqual(action.envelope.network_policy.mode, "unrestricted")
        self.assertGreater(action.envelope.budget.max_network_requests, 0)
        self.assertIn(
            "codex.web_search", action.envelope.tool_policy.allowed_tool_ids
        )
        roles = total_coloring_codex_output_role_specs()
        self.assertEqual(len(roles), 1)
        self.assertEqual(roles[0].role, "total_coloring_certificate")
        self.assertEqual(
            roles[0].media_types, (TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,)
        )

    def test_candidate_checker_accepts_only_direct_dual_replayed_bytes(self) -> None:
        graph = _star()
        snapshot = _snapshot()
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            seed = prepare_total_coloring_campaign_seed(
                target_snapshot_payload=snapshot,
                graph=graph,
                store=store,
            )
        worker_identity = sha256_digest(b"fixture-candidate-worker")
        route = fixture_total_coloring_candidate_route(
            worker_identity_digest=worker_identity
        )
        action = build_total_coloring_candidate_action(
            frontier_digest=seed.initial_graph.initial_state_digest,
            task_payload=seed.task.to_bytes(),
            target_snapshot_payload=snapshot,
            graph_payload=graph.to_bytes(),
            formula_payload=seed.formula_payload,
            route=route,
        )
        resolved = {item.payload_digest: item.payload for item in action.new_input_blobs}
        certificate = _certificate(graph)
        submission = wrap_worker_outputs(
            action.envelope,
            worker_identity,
            ((TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE, certificate.to_bytes()),),
        )
        outcome = TotalColoringCandidateChecker().check(
            action.envelope, submission, resolved
        )
        self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
        self.assertEqual(
            outcome.checked_output_digests, (certificate.payload_digest,)
        )

        invalid = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(0,) * graph.vertex_count,
            edge_colors=(0,) * len(graph.edges),
        )
        bad_submission = wrap_worker_outputs(
            action.envelope,
            worker_identity,
            ((TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE, invalid.to_bytes()),),
        )
        rejected = TotalColoringCandidateChecker().check(
            action.envelope, bad_submission, resolved
        )
        self.assertIs(rejected.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)
        self.assertEqual(rejected.checked_output_digests, ())

    def test_live_theorem_templates_bind_dynamic_checked_predecessors(self) -> None:
        graph = _star()
        snapshot = _snapshot()
        certificate = _certificate(graph)
        from proofgraph_target_pilots.research import build_total_coloring_task

        color_task = build_total_coloring_task(snapshot, graph)
        checked = check_total_coloring_candidate(
            color_task, snapshot, graph, certificate.to_bytes()
        )
        handoff = derive_recoloring_handoff(
            checked, graph, certificate.to_bytes()
        )
        root_claim = sha256_digest(b"root-total-coloring-claim")
        boundary = sha256_digest(b"inspected-live-boundary")
        lemma_task = build_total_coloring_lemma_task(
            root_claim_digest=root_claim,
            target_snapshot_payload=snapshot,
            handoff_payloads=(handoff.to_bytes(),),
        )
        lemma_template = TotalColoringTheoremRouteTemplate.live_codex(
            stage=LEMMA_STAGE,
            worker_identity_digest=sha256_digest(b"live-lemma-worker"),
            strategy_id="codex-total-coloring-lemma-v1",
            boundary_manifest_digest=boundary,
            max_wall_time_ms=60_000,
            max_tool_calls=16,
            max_network_requests=16,
        )
        lemma_action = build_total_coloring_lemma_action(
            adapter_id="total-coloring-delta6-instance",
            frontier_digest=sha256_digest(b"lemma-frontier"),
            task_payload=lemma_task.to_bytes(),
            target_snapshot_payload=snapshot,
            handoff_payloads=(handoff.to_bytes(),),
            route=lemma_template.for_task(lemma_task),
        )
        self.assertEqual(lemma_action.envelope.network_policy.mode, "unrestricted")
        self.assertIn(
            "codex.web_search", lemma_action.envelope.tool_policy.allowed_tool_ids
        )
        self.assertEqual(
            total_coloring_theorem_output_role_specs(LEMMA_STAGE)[0].media_types,
            (TOTAL_COLORING_LEMMA_MEDIA_TYPE,),
        )

        lemma = TotalColoringLemmaCandidate(
            task_payload_digest=lemma_task.payload_digest,
            source_handoff_payload_digests=(handoff.handoff_digest,),
            candidate_id="fixture-lemma",
            hypotheses=("A checked local missing-color profile is available.",),
            conclusion="A specified fan rotation preserves a partial coloring.",
            mechanism="Specify and audit the alternating fan rotation.",
            proof_obligations=("Prove conflict preservation at every fan edge.",),
        )
        skeptic_task = build_total_coloring_skeptic_task(
            root_claim_digest=root_claim,
            target_snapshot_payload=snapshot,
            lemma_candidate_payload=lemma.to_bytes(),
            handoff_payloads=(handoff.to_bytes(),),
        )
        skeptic_template = TotalColoringTheoremRouteTemplate.live_codex(
            stage=SKEPTIC_STAGE,
            worker_identity_digest=sha256_digest(b"live-skeptic-worker"),
            strategy_id="codex-total-coloring-skeptic-v1",
            boundary_manifest_digest=boundary,
            max_wall_time_ms=60_000,
            max_tool_calls=16,
            max_network_requests=16,
        )
        skeptic_action = build_total_coloring_skeptic_action(
            adapter_id="total-coloring-delta6-instance",
            frontier_digest=sha256_digest(b"skeptic-frontier"),
            task_payload=skeptic_task.to_bytes(),
            target_snapshot_payload=snapshot,
            lemma_candidate_payload=lemma.to_bytes(),
            handoff_payloads=(handoff.to_bytes(),),
            route=skeptic_template.for_task(skeptic_task),
        )
        self.assertEqual(
            skeptic_action.envelope.context_digests,
            tuple(
                sorted(
                    (
                        sha256_digest(snapshot),
                        handoff.handoff_digest,
                        lemma.payload_digest,
                    )
                )
            ),
        )
        self.assertEqual(
            total_coloring_theorem_output_role_specs(SKEPTIC_STAGE)[0].media_types,
            (TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,),
        )

    def test_generic_campaign_runs_candidate_then_exact_causal_handoff(self) -> None:
        graph = _star()
        certificate = _certificate(graph)
        snapshot = _snapshot()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = FilesystemContentAddressedStore(root / "objects")
            ledger = SQLiteLedger(root / "research.sqlite3")
            self.addCleanup(ledger.close)
            journal = ResearchJournal(ledger, store)
            seed = prepare_total_coloring_campaign_seed(
                target_snapshot_payload=snapshot,
                graph=graph,
                store=store,
            )
            worker_identity = sha256_digest(b"fixture-candidate-worker")
            route = fixture_total_coloring_candidate_route(
                worker_identity_digest=worker_identity
            )

            def candidate_worker(_envelope):  # type: ignore[no-untyped-def]
                return (
                    (
                        TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
                        certificate.to_bytes(),
                    ),
                )

            candidate_executor = InProcessResearchExecutor(
                ResearchComponentRegistry(
                    workers={worker_identity: candidate_worker},
                    checkers={
                        route.checker_identity_digest: TotalColoringCandidateChecker()
                    },
                )
            )
            adapter = TotalColoringResearchCampaignAdapter(seed, (route,))
            result = ResearchCampaignRunner(
                journal,
                TotalColoringCampaignExecutor(candidate_executor),
            ).run(seed.spec, seed.initial_graph, adapter)

            self.assertEqual(result.state.completed_steps, 2)
            self.assertEqual(result.state.failed_steps, 0)
            self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
            handoffs = tuple(
                item
                for item in result.state.artifacts
                if item.media_type == TOTAL_COLORING_HANDOFF_MEDIA_TYPE
            )
            self.assertEqual(len(handoffs), 1)
            self.assertEqual(
                handoffs[0].provenance["certificate_payload_digest"],
                certificate.payload_digest,
            )
            self.assertTrue(store.get(handoffs[0].payload_digest))
            self.assertEqual(
                {item.action_kind for item in result.state.completed_actions},
                {"total-coloring-candidate", "total-coloring-handoff"},
            )

    def test_bounded_discovery_campaign_adds_structured_lemma_and_skeptic(self) -> None:
        graph = _star()
        certificate = _certificate(graph)
        snapshot = _snapshot()
        candidate_worker_identity = sha256_digest(b"fixture-candidate-worker")
        lemma_worker_identity = sha256_digest(b"fixture-lemma-worker")
        skeptic_worker_identity = sha256_digest(b"fixture-skeptic-worker")
        candidate_route = fixture_total_coloring_candidate_route(
            worker_identity_digest=candidate_worker_identity
        )
        lemma_template = fixture_total_coloring_theorem_route_template(
            stage=LEMMA_STAGE,
            worker_identity_digest=lemma_worker_identity,
        )
        skeptic_template = fixture_total_coloring_theorem_route_template(
            stage=SKEPTIC_STAGE,
            worker_identity_digest=skeptic_worker_identity,
        )

        class FixtureModelExecutor:
            def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
                kind = action.binding.action_kind
                if kind == "total-coloring-candidate":
                    payload = certificate.to_bytes()
                    media_type = TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
                    checker = TotalColoringCandidateChecker()
                elif kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
                    task = TotalColoringLemmaTask.from_bytes(
                        resolved_inputs[action.envelope.target_digest]
                    )
                    payload = TotalColoringLemmaCandidate(
                        task_payload_digest=task.payload_digest,
                        source_handoff_payload_digests=(
                            task.source_handoff_payload_digests
                        ),
                        candidate_id="missing-color-fan-extension",
                        hypotheses=(
                            "A degree-six vertex has a missing color in its "
                            "closed total-color neighborhood.",
                        ),
                        conclusion=(
                            "A bounded alternating fan either extends the "
                            "partial total coloring or exposes a smaller obstruction."
                        ),
                        mechanism=(
                            "Use the checked missing-color profile as the local "
                            "state and rotate colors along a fan; this fixture "
                            "records the causal shape only."
                        ),
                        proof_obligations=(
                            "Define a decreasing obstruction measure.",
                            "Prove every fan rotation preserves all total-color conflicts.",
                        ),
                    ).to_bytes()
                    media_type = TOTAL_COLORING_LEMMA_MEDIA_TYPE
                    checker = TotalColoringLemmaChecker()
                elif kind == TOTAL_COLORING_SKEPTIC_ACTION_KIND:
                    task = TotalColoringSkepticTask.from_bytes(
                        resolved_inputs[action.envelope.target_digest]
                    )
                    payload = TotalColoringSkepticReport(
                        task_payload_digest=task.payload_digest,
                        lemma_candidate_payload_digest=(
                            task.lemma_candidate_payload_digest
                        ),
                        disposition="blocked",
                        blocking_obligations=(
                            "The proposed obstruction measure has not been shown to decrease.",
                        ),
                        generalization_risks=(
                            "One star handoff does not cover interacting degree-six neighborhoods.",
                        ),
                        recommended_next_actions=(
                            "Search for a two-center fan counterexample and refine the measure.",
                        ),
                    ).to_bytes()
                    media_type = TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
                    checker = TotalColoringSkepticChecker()
                else:
                    raise AssertionError(f"unsupported fixture action {kind}")

                def worker(_envelope):  # type: ignore[no-untyped-def]
                    return ((media_type, payload),)

                executor = InProcessResearchExecutor(
                    ResearchComponentRegistry(
                        workers={action.binding.worker_identity_digest: worker},
                        checkers={action.binding.checker_identity_digest: checker},
                    )
                )
                return executor.execute(action, resolved_inputs)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = FilesystemContentAddressedStore(root / "objects")
            ledger = SQLiteLedger(root / "research.sqlite3")
            self.addCleanup(ledger.close)
            seed = prepare_total_coloring_campaign_seed(
                target_snapshot_payload=snapshot,
                graph=graph,
                store=store,
                max_steps=6,
            )
            adapter = TotalColoringResearchCampaignAdapter(
                seed,
                (candidate_route,),
                lemma_route_templates=(lemma_template,),
                skeptic_route_templates=(skeptic_template,),
            )
            result = ResearchCampaignRunner(
                ResearchJournal(ledger, store),
                TotalColoringCampaignExecutor(FixtureModelExecutor()),
            ).run(seed.spec, seed.initial_graph, adapter)

            self.assertEqual(result.state.completed_steps, 4)
            self.assertEqual(result.state.failed_steps, 0)
            self.assertIs(result.terminal.stop_reason, ResearchStopReason.NO_ACTIONS)
            self.assertEqual(
                {item.action_kind for item in result.state.completed_actions},
                {
                    "total-coloring-candidate",
                    "total-coloring-handoff",
                    TOTAL_COLORING_LEMMA_ACTION_KIND,
                    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
                },
            )
            lemma_artifact = next(
                item
                for item in result.state.artifacts
                if item.media_type == TOTAL_COLORING_LEMMA_MEDIA_TYPE
            )
            skeptic_artifact = next(
                item
                for item in result.state.artifacts
                if item.media_type == TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
            )
            report = TotalColoringSkepticReport.from_bytes(
                store.get(skeptic_artifact.payload_digest)
            )
            self.assertEqual(
                report.lemma_candidate_payload_digest,
                lemma_artifact.payload_digest,
            )
            self.assertEqual(report.disposition, "blocked")

    def test_skeptic_task_refuses_unstructured_predecessor_prose(self) -> None:
        with self.assertRaises((TotalColoringTheoremError, ValueError)):
            build_total_coloring_skeptic_task(
                root_claim_digest=sha256_digest(b"claim"),
                target_snapshot_payload=_snapshot(),
                lemma_candidate_payload=b"plausible free-form lemma prose",
                handoff_payloads=(b"also not a checked handoff",),
            )

    def test_handoff_action_rejects_byte_substitution(self) -> None:
        graph = _star()
        certificate = _certificate(graph)
        task_payload = _snapshot()
        from proofgraph_target_pilots.research import build_total_coloring_task

        task = build_total_coloring_task(task_payload, graph)
        checked = check_total_coloring_candidate(
            task, task_payload, graph, certificate.to_bytes()
        )
        replacement = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(7, 0, 0, 0, 0, 0, 0),
            edge_colors=(1, 2, 3, 4, 5, 6),
        )
        with self.assertRaises(TotalColoringCampaignError):
            build_total_coloring_handoff_action(
                frontier_digest=sha256_digest(b"frontier"),
                checked_candidate_payload=checked.to_bytes(),
                graph_payload=graph.to_bytes(),
                certificate_payload=replacement.to_bytes(),
            )

    def test_distributed_handoff_route_identities_are_explicit(self) -> None:
        self.assertTrue(total_coloring_handoff_worker_identity().startswith("sha256:"))
        self.assertTrue(total_coloring_handoff_checker_identity().startswith("sha256:"))
        self.assertNotEqual(
            total_coloring_handoff_worker_identity(),
            total_coloring_handoff_checker_identity(),
        )


if __name__ == "__main__":
    unittest.main()
