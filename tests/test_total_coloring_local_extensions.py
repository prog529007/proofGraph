from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.models import SimpleGraph
from proofgraph_target_pilots.models import TotalColoringCertificate
from proofgraph_target_pilots.research import (
    HANDOFF_PROFILE,
    TotalColoringLocalConfiguration,
    TotalColoringPartialColoringProjection,
    TotalColoringRecoloringHandoff,
    TotalColoringResearchError,
    build_total_coloring_task,
    check_total_coloring_candidate,
    derive_total_coloring_partial_coloring_projection,
    derive_recoloring_handoff,
    verify_total_coloring_partial_coloring_projection,
    verify_total_coloring_partial_coloring_projection_independent,
    verify_total_coloring_local_extension,
    verify_total_coloring_local_extension_independent,
)
from proofgraph_target_pilots.theorem import (
    TotalColoringLemmaCandidate,
    TotalColoringSkepticReport,
    TotalColoringTheoremError,
    build_total_coloring_lemma_action,
    build_total_coloring_lemma_task,
    build_total_coloring_skeptic_action,
    build_total_coloring_skeptic_task,
    fixture_total_coloring_theorem_route,
    fixture_total_coloring_theorem_route_template,
)


REPOSITORY = Path(__file__).resolve().parent.parent


def _snapshot() -> bytes:
    return (
        REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
    ).read_bytes()[:-1]


def _star() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=7,
        edges=tuple((0, leaf) for leaf in range(1, 7)),
    )


def _star_certificate(graph: SimpleGraph) -> TotalColoringCertificate:
    return TotalColoringCertificate(
        graph_payload_digest=graph.payload_digest,
        vertex_colors=(0, 7, 7, 7, 7, 7, 7),
        edge_colors=(1, 2, 3, 4, 5, 6),
    )


def _rotated_star_certificate(graph: SimpleGraph) -> TotalColoringCertificate:
    return TotalColoringCertificate(
        graph_payload_digest=graph.payload_digest,
        vertex_colors=(1, 0, 0, 0, 0, 0, 0),
        edge_colors=(2, 3, 4, 5, 6, 7),
    )


def _handoff(
    graph: SimpleGraph, certificate: TotalColoringCertificate
) -> TotalColoringRecoloringHandoff:
    snapshot = _snapshot()
    task = build_total_coloring_task(snapshot, graph)
    checked = check_total_coloring_candidate(
        task, snapshot, graph, certificate.to_bytes()
    )
    return derive_recoloring_handoff(checked, graph, certificate.to_bytes())


class TotalColoringLocalExtensionTests(unittest.TestCase):
    def test_handoff_retains_exact_evidence_and_typed_local_extensions(self) -> None:
        graph = _star()
        certificate = _star_certificate(graph)
        handoff = _handoff(graph, certificate)

        self.assertEqual(HANDOFF_PROFILE, handoff.profile)
        self.assertTrue(HANDOFF_PROFILE.endswith("@2"))
        self.assertEqual(handoff.schema_version, 2)
        self.assertEqual(handoff.graph_evidence, graph)
        self.assertEqual(handoff.certificate_evidence, certificate)
        self.assertEqual(
            handoff.checked_candidate_evidence.check_digest,
            handoff.checked_candidate_digest,
        )
        self.assertEqual(len(handoff.local_extension_obligations), 7)

        center = handoff.local_extension_obligations[0]
        self.assertEqual(center.configuration.local_vertex_indices, (0,))
        self.assertEqual(center.configuration.local_edge_indices, tuple(range(6)))
        self.assertEqual(
            center.configuration.boundary_vertex_indices, tuple(range(1, 7))
        )
        self.assertEqual(center.configuration.boundary_edge_indices, ())
        self.assertEqual(
            center.boundary_vertex_colors,
            tuple((vertex, 7) for vertex in range(1, 7)),
        )
        self.assertEqual(center.extension_vertex_colors, ((0, 0),))
        self.assertEqual(
            center.extension_edge_colors,
            tuple((index, index + 1) for index in range(6)),
        )

        leaf = handoff.local_extension_obligations[1]
        self.assertEqual(leaf.configuration.local_vertex_indices, (1,))
        self.assertEqual(leaf.configuration.local_edge_indices, (0,))
        self.assertEqual(leaf.configuration.boundary_vertex_indices, (0,))
        self.assertEqual(
            leaf.configuration.boundary_edge_indices, (1, 2, 3, 4, 5)
        )
        self.assertEqual(leaf.boundary_vertex_colors, ((0, 0),))
        self.assertEqual(
            leaf.boundary_edge_colors,
            ((1, 2), (2, 3), (3, 4), (4, 5), (5, 6)),
        )
        self.assertNotEqual(
            center.partial_coloring_payload_digest,
            leaf.partial_coloring_payload_digest,
        )
        configuration_payload = leaf.configuration.to_bytes()
        self.assertEqual(
            TotalColoringLocalConfiguration.from_bytes(configuration_payload),
            leaf.configuration,
        )
        projection = derive_total_coloring_partial_coloring_projection(
            graph, certificate, leaf.configuration
        )
        self.assertEqual(
            projection.payload_digest, leaf.partial_coloring_payload_digest
        )
        self.assertEqual(
            TotalColoringPartialColoringProjection.from_bytes(
                projection.to_bytes()
            ),
            projection,
        )
        self.assertTrue(
            verify_total_coloring_partial_coloring_projection(
                graph, certificate, leaf.configuration, projection
            )
        )
        self.assertTrue(
            verify_total_coloring_partial_coloring_projection_independent(
                graph, certificate, leaf.configuration, projection
            )
        )
        self.assertEqual(
            TotalColoringRecoloringHandoff.from_bytes(handoff.to_bytes()), handoff
        )

        for obligation in handoff.local_extension_obligations:
            self.assertTrue(
                verify_total_coloring_local_extension(
                    graph, certificate, obligation
                )
            )
            self.assertTrue(
                verify_total_coloring_local_extension_independent(
                    graph, certificate, obligation
                )
            )

    def test_dual_replayers_reject_certificate_and_boundary_crosswires(self) -> None:
        graph = _star()
        certificate = _star_certificate(graph)
        handoff = _handoff(graph, certificate)
        rotated = _rotated_star_certificate(graph)
        rotated_handoff = _handoff(graph, rotated)

        crosswired = rotated_handoff.local_extension_obligations[1]
        self.assertFalse(
            verify_total_coloring_local_extension(graph, certificate, crosswired)
        )
        self.assertFalse(
            verify_total_coloring_local_extension_independent(
                graph, certificate, crosswired
            )
        )
        rotated_projection = derive_total_coloring_partial_coloring_projection(
            graph, rotated, crosswired.configuration
        )
        self.assertFalse(
            verify_total_coloring_partial_coloring_projection(
                graph,
                certificate,
                crosswired.configuration,
                rotated_projection,
            )
        )
        self.assertFalse(
            verify_total_coloring_partial_coloring_projection_independent(
                graph,
                certificate,
                crosswired.configuration,
                rotated_projection,
            )
        )

        original = handoff.local_extension_obligations[1]
        wrong_boundary = replace(
            original,
            boundary_edge_colors=(
                (1, 3),
                *original.boundary_edge_colors[1:],
            ),
        )
        self.assertFalse(
            verify_total_coloring_local_extension(
                graph, certificate, wrong_boundary
            )
        )
        self.assertFalse(
            verify_total_coloring_local_extension_independent(
                graph, certificate, wrong_boundary
            )
        )

        wrong_partial = replace(
            original,
            partial_coloring_payload_digest=sha256_digest(b"another-partial"),
        )
        self.assertFalse(
            verify_total_coloring_local_extension(graph, certificate, wrong_partial)
        )
        self.assertFalse(
            verify_total_coloring_local_extension_independent(
                graph, certificate, wrong_partial
            )
        )

    def test_handoff_decoder_rejects_embedded_evidence_tampering(self) -> None:
        graph = _star()
        handoff = _handoff(graph, _star_certificate(graph))

        def decoded() -> dict[str, object]:
            value = json.loads(handoff.to_bytes())
            self.assertIs(type(value), dict)
            return value

        wrong_graph = decoded()
        graph_evidence = wrong_graph["graph_evidence"]
        self.assertIs(type(graph_evidence), dict)
        graph_evidence["edges"] = graph_evidence["edges"][:-1]  # type: ignore[index]
        with self.assertRaises((TotalColoringResearchError, ValueError)):
            TotalColoringRecoloringHandoff.from_bytes(
                canonical_json_bytes(wrong_graph)
            )

        wrong_order = decoded()
        obligations = wrong_order["local_extension_obligations"]
        self.assertIs(type(obligations), list)
        obligations[1], obligations[2] = obligations[2], obligations[1]  # type: ignore[index]
        with self.assertRaises((TotalColoringResearchError, ValueError)):
            TotalColoringRecoloringHandoff.from_bytes(
                canonical_json_bytes(wrong_order)
            )

        wrong_boundary = decoded()
        obligations = wrong_boundary["local_extension_obligations"]
        first_leaf = obligations[1]  # type: ignore[index]
        first_leaf["boundary_edge_colors"][0][1] = 3  # type: ignore[index]
        with self.assertRaises((TotalColoringResearchError, ValueError)):
            TotalColoringRecoloringHandoff.from_bytes(
                canonical_json_bytes(wrong_boundary)
            )

        old_palette_only = {
            "certificate_payload_digest": handoff.certificate_payload_digest,
            "checked_candidate_digest": handoff.checked_candidate_digest,
            "graph_payload_digest": handoff.graph_payload_digest,
            "profile": "proofgraph.targets/TotalColoringRecoloringHandoff@1",
            "schema_version": 1,
            "vertex_missing_colors": [
                list(row) for row in handoff.vertex_missing_colors
            ],
            "vertex_used_colors": [list(row) for row in handoff.vertex_used_colors],
        }
        with self.assertRaises((TotalColoringResearchError, ValueError)):
            TotalColoringRecoloringHandoff.from_bytes(
                canonical_json_bytes(old_palette_only)
            )

    def test_theorem_tasks_bind_every_exact_extension_obligation(self) -> None:
        graph = _star()
        handoff = _handoff(graph, _star_certificate(graph))
        root_claim = sha256_digest(b"total-coloring-root-claim")
        lemma_task = build_total_coloring_lemma_task(
            root_claim_digest=root_claim,
            target_snapshot_payload=_snapshot(),
            handoff_payloads=(handoff.to_bytes(),),
        )
        expected = tuple(
            sorted(
                obligation.payload_digest
                for obligation in handoff.local_extension_obligations
            )
        )
        self.assertEqual(
            lemma_task.source_extension_obligation_payload_digests, expected
        )
        self.assertEqual(lemma_task.schema_version, 2)

        lemma = TotalColoringLemmaCandidate(
            task_payload_digest=lemma_task.payload_digest,
            source_handoff_payload_digests=(handoff.handoff_digest,),
            candidate_id="fixture-local-extension",
            hypotheses=("One exact checked local extension is available.",),
            conclusion="A proposed local condition may support extension.",
            mechanism="Analyze only the exact typed boundary evidence first.",
            proof_obligations=("Generalize beyond the finite witness.",),
        )
        skeptic_task = build_total_coloring_skeptic_task(
            root_claim_digest=root_claim,
            target_snapshot_payload=_snapshot(),
            lemma_candidate_payload=lemma.to_bytes(),
            handoff_payloads=(handoff.to_bytes(),),
        )
        self.assertEqual(
            skeptic_task.source_extension_obligation_payload_digests, expected
        )

        crosswired_task = replace(
            lemma_task,
            source_extension_obligation_payload_digests=(
                sha256_digest(b"crosswired-obligation"),
            ),
        )
        route = fixture_total_coloring_theorem_route(
            stage="lemma",
            worker_identity_digest=sha256_digest(b"fixture-lemma-worker"),
        )
        with self.assertRaises(TotalColoringTheoremError):
            build_total_coloring_lemma_action(
                adapter_id="total-coloring-delta6-instance",
                frontier_digest=sha256_digest(b"frontier"),
                task_payload=crosswired_task.to_bytes(),
                target_snapshot_payload=_snapshot(),
                handoff_payloads=(handoff.to_bytes(),),
                route=route,
            )

    def test_focused_theorem_tasks_bind_instruction_and_reject_crosswire(self) -> None:
        graph = _star()
        handoff = _handoff(graph, _star_certificate(graph))
        objective = "Test one exact endpoint Kempe swap at a degree-six boundary."
        configuration_kind = "kempe-chain"
        lemma_task = build_total_coloring_lemma_task(
            root_claim_digest=sha256_digest(b"focused-root"),
            target_snapshot_payload=_snapshot(),
            handoff_payloads=(handoff.to_bytes(),),
            campaign_objective=objective,
            configuration_kind_focus=configuration_kind,
        )
        self.assertEqual(lemma_task.schema_version, 3)
        self.assertEqual(lemma_task.campaign_objective, objective)
        self.assertEqual(lemma_task.configuration_kind_focus, configuration_kind)
        lemma_template = fixture_total_coloring_theorem_route_template(
            stage="lemma",
            worker_identity_digest=sha256_digest(b"focused-lemma-worker"),
        )
        lemma_route = lemma_template.for_task(lemma_task)
        self.assertIn(objective, lemma_route.instruction)
        self.assertIn(configuration_kind, lemma_route.instruction)
        self.assertIn(
            repr(tuple(sorted(TotalColoringLemmaCandidate._FIELDS))),
            lemma_route.instruction,
        )
        self.assertIn(
            "source_extension_obligation_payload_digests field must not appear",
            lemma_route.instruction,
        )
        self.assertIn(
            "[a-z][a-z0-9_.:/@+-]{0,127}",
            lemma_route.instruction,
        )
        self.assertIn(
            "1 through 64 unique strings",
            lemma_route.instruction,
        )
        self.assertIn("at most 4096 UTF-8 bytes", lemma_route.instruction)
        build_total_coloring_lemma_action(
            adapter_id="total-coloring-delta6-instance",
            frontier_digest=sha256_digest(b"focused-lemma-frontier"),
            task_payload=lemma_task.to_bytes(),
            target_snapshot_payload=_snapshot(),
            handoff_payloads=(handoff.to_bytes(),),
            route=lemma_route,
        )
        with self.assertRaisesRegex(TotalColoringTheoremError, "crosswires"):
            build_total_coloring_lemma_action(
                adapter_id="total-coloring-delta6-instance",
                frontier_digest=sha256_digest(b"focused-lemma-frontier"),
                task_payload=replace(
                    lemma_task, campaign_objective="A different campaign objective."
                ).to_bytes(),
                target_snapshot_payload=_snapshot(),
                handoff_payloads=(handoff.to_bytes(),),
                route=lemma_route,
            )

        lemma = TotalColoringLemmaCandidate(
            task_payload_digest=lemma_task.payload_digest,
            source_handoff_payload_digests=(handoff.handoff_digest,),
            candidate_id="focused-fixture-lemma",
            hypotheses=("The exact focused local configuration is present.",),
            conclusion="A focused recoloring mechanism is proposed.",
            mechanism="Audit the exact focused Kempe-chain configuration.",
            proof_obligations=("Prove the proposed mechanism for the focus.",),
        )
        skeptic_task = build_total_coloring_skeptic_task(
            root_claim_digest=lemma_task.root_claim_digest,
            target_snapshot_payload=_snapshot(),
            lemma_candidate_payload=lemma.to_bytes(),
            handoff_payloads=(handoff.to_bytes(),),
            campaign_objective=objective,
            configuration_kind_focus=configuration_kind,
        )
        skeptic_template = fixture_total_coloring_theorem_route_template(
            stage="skeptic",
            worker_identity_digest=sha256_digest(b"focused-skeptic-worker"),
        )
        skeptic_route = skeptic_template.for_task(skeptic_task)
        self.assertIn("Explicitly audit", skeptic_route.instruction)
        self.assertIn(objective, skeptic_route.instruction)
        self.assertIn(
            repr(tuple(sorted(TotalColoringSkepticReport._FIELDS))),
            skeptic_route.instruction,
        )
        self.assertIn(
            "source_handoff_payload_digests, "
            "source_extension_obligation_payload_digests",
            skeptic_route.instruction,
        )
        self.assertIn(
            "an array of at most 64 unique strings",
            skeptic_route.instruction,
        )
        self.assertIn("at most 4096 UTF-8 bytes", skeptic_route.instruction)
        self.assertIn(
            "may be empty only when it is 'promising'",
            skeptic_route.instruction,
        )
        build_total_coloring_skeptic_action(
            adapter_id="total-coloring-delta6-instance",
            frontier_digest=sha256_digest(b"focused-skeptic-frontier"),
            task_payload=skeptic_task.to_bytes(),
            target_snapshot_payload=_snapshot(),
            lemma_candidate_payload=lemma.to_bytes(),
            handoff_payloads=(handoff.to_bytes(),),
            route=skeptic_route,
        )


if __name__ == "__main__":
    unittest.main()
