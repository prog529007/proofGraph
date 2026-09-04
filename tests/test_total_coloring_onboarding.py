from __future__ import annotations

import json
import os
from pathlib import Path
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_sat.cadical import OUTCOME_FOUND_ASSIGNMENT
from proofgraph_sat.independent import independent_evaluate_assignment
from proofgraph_sat.models import SATModelCertificate
from proofgraph_sat.sat import evaluate_assignment
from proofgraph_graphs.models import SimpleGraph
from proofgraph_target_pilots.models import TotalColoringCertificate
from proofgraph_target_pilots.research import (
    TotalColoringResearchError,
    build_total_coloring_task,
    check_total_coloring_candidate,
    derive_recoloring_handoff,
)
from proofgraph_target_pilots.total_coloring import (
    decode_target_model,
    encode_total_coloring_cnf,
    run_cadical_candidate_producer,
)


REPOSITORY = Path(__file__).resolve().parent.parent


def _edge_graph() -> SimpleGraph:
    return SimpleGraph(vertex_count=2, edges=((0, 1),))


def _star_six() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=7,
        edges=tuple((0, leaf) for leaf in range(1, 7)),
    )


def _model_for_colors(
    graph: SimpleGraph, colors: tuple[int, ...], *, color_count: int
) -> SATModelCertificate:
    encoding = encode_total_coloring_cnf(graph, color_count=color_count)
    values = "".join(
        "1" if selected == color else "0"
        for selected in colors
        for color in range(color_count)
    )
    return SATModelCertificate(
        formula_payload_digest=encoding.formula.payload_digest,
        values=values,
        variable_count=encoding.formula.variable_count,
    )


class TotalColoringOnboardingTests(unittest.TestCase):
    def test_target_snapshot_is_canonical_and_freezes_exact_negation(self) -> None:
        payload = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()
        self.assertTrue(payload.endswith(b"\n"))
        decoded = json.loads(payload)
        self.assertEqual(canonical_json_bytes(decoded), payload[:-1])
        self.assertEqual(decoded["authority_effect"], "none")
        self.assertFalse(decoded["mathematical_authority"])
        self.assertIn("every map", decoded["exact_negation"])
        self.assertEqual(decoded["status"]["as_of"], "2026-08-30")

    def test_measured_report_is_canonical_and_bound_to_snapshot(self) -> None:
        report_payload = (
            REPOSITORY
            / "benchmarks/poc/total_coloring_onboarding_2026_08_30/result.json"
        ).read_bytes()
        self.assertTrue(report_payload.endswith(b"\n"))
        report = json.loads(report_payload)
        self.assertEqual(canonical_json_bytes(report), report_payload[:-1])
        snapshot = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]
        self.assertEqual(report["target_snapshot_digest"], sha256_digest(snapshot))
        self.assertFalse(report["mathematical_authority"])
        self.assertEqual(
            report["summary"]["negative_control_authority"],
            "none-no-proof-requested",
        )
        self.assertEqual(report["summary"]["target_handoffs_derived"], 3)
        self.assertTrue(
            all(
                item["target_handoff"] is not None
                for item in report["cases"]
                if item["color_count"] == 8
            )
        )

    def test_exact_encoder_shape_and_positive_control_model(self) -> None:
        graph = _edge_graph()
        encoding = encode_total_coloring_cnf(graph, color_count=3)
        self.assertEqual(encoding.object_count, 3)
        self.assertEqual(encoding.formula.variable_count, 9)
        self.assertEqual(len(encoding.conflict_pairs), 3)
        self.assertEqual(len(encoding.formula.clauses), 21)
        self.assertEqual(
            encode_total_coloring_cnf(graph, color_count=3).formula.payload,
            encoding.formula.payload,
        )
        model = _model_for_colors(graph, (0, 1, 2), color_count=3)
        self.assertTrue(evaluate_assignment(encoding.formula.payload, model.values))
        self.assertTrue(
            independent_evaluate_assignment(encoding.formula.payload, model.values)
        )

    def test_undercolored_edge_is_an_exact_negative_control(self) -> None:
        encoding = encode_total_coloring_cnf(_edge_graph(), color_count=2)
        self.assertEqual(encoding.formula.variable_count, 6)
        self.assertEqual(len(encoding.formula.clauses), 12)
        satisfying = [
            assignment
            for assignment in range(1 << encoding.formula.variable_count)
            if evaluate_assignment(
                encoding.formula.payload,
                format(assignment, f"0{encoding.formula.variable_count}b")[::-1],
            )
        ]
        self.assertEqual(satisfying, [])

    def test_model_candidate_is_checked_then_consumed_by_handoff(self) -> None:
        graph = _star_six()
        colors = (0, 7, 7, 7, 7, 7, 7, 1, 2, 3, 4, 5, 6)
        model = _model_for_colors(graph, colors, color_count=8)
        encoding = encode_total_coloring_cnf(graph)
        certificate = decode_target_model(graph, encoding, model)
        snapshot = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]
        task = build_total_coloring_task(snapshot, graph)
        checked = check_total_coloring_candidate(
            task, snapshot, graph, certificate.to_bytes()
        )
        handoff = derive_recoloring_handoff(
            checked, graph, certificate.to_bytes()
        )
        self.assertEqual(handoff.checked_candidate_digest, checked.check_digest)
        self.assertEqual(handoff.vertex_used_colors[0], tuple(range(7)))
        self.assertEqual(handoff.vertex_missing_colors[0], (7,))
        self.assertEqual(handoff.certificate_payload_digest, certificate.payload_digest)

    def test_checked_candidate_cannot_be_substituted_at_handoff(self) -> None:
        graph = _star_six()
        certificate = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(0, 7, 7, 7, 7, 7, 7),
            edge_colors=(1, 2, 3, 4, 5, 6),
        )
        snapshot = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]
        task = build_total_coloring_task(snapshot, graph)
        checked = check_total_coloring_candidate(
            task, snapshot, graph, certificate.to_bytes()
        )
        replacement = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(7, 0, 0, 0, 0, 0, 0),
            edge_colors=(1, 2, 3, 4, 5, 6),
        )
        with self.assertRaises(TotalColoringResearchError):
            derive_recoloring_handoff(checked, graph, replacement.to_bytes())

    @unittest.skipUnless(
        os.environ.get("PROOFGRAPH_RUN_TOTAL_COLOR_SOLVER") == "1",
        "set PROOFGRAPH_RUN_TOTAL_COLOR_SOLVER=1 for the local solver probe",
    )
    def test_local_solver_produces_strictly_replayed_model(self) -> None:
        encoding = encode_total_coloring_cnf(_edge_graph(), color_count=3)
        run = run_cadical_candidate_producer(
            encoding,
            executable=Path("/usr/bin/cadical"),
            timeout_seconds=5,
        )
        self.assertEqual(run.result.outcome, OUTCOME_FOUND_ASSIGNMENT)
        self.assertIsNotNone(run.result.model_certificate)


if __name__ == "__main__":
    unittest.main()
