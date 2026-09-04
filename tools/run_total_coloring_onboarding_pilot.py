#!/usr/bin/env python3
"""Run the bounded, authority-inert Total Coloring onboarding measurement."""

from __future__ import annotations

import argparse
from pathlib import Path
import statistics
import sys
from typing import Any

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_sat.cadical import (
    OUTCOME_FOUND_ASSIGNMENT,
    OUTCOME_REFUTED_CANDIDATE,
)
from proofgraph_graphs.models import SimpleGraph
from proofgraph_target_pilots.research import (
    build_total_coloring_task,
    check_total_coloring_candidate,
    derive_recoloring_handoff,
)
from proofgraph_target_pilots.total_coloring import (
    PILOT_SOLVER_AUTHORITY,
    decode_target_model,
    encode_total_coloring_cnf,
    require_found_assignment,
    run_cadical_candidate_producer,
)


PROFILE = "proofgraph.targets/TotalColoringOnboardingPilotResult@1"


def _complete_bipartite(left_order: int, right_order: int) -> SimpleGraph:
    return SimpleGraph(
        vertex_count=left_order + right_order,
        edges=tuple(
            (left, left_order + right)
            for left in range(left_order)
            for right in range(right_order)
        ),
    )


def _complete_graph(order: int) -> SimpleGraph:
    return SimpleGraph(
        vertex_count=order,
        edges=tuple(
            (left, right)
            for left in range(order)
            for right in range(left + 1, order)
        ),
    )


def _cases() -> tuple[tuple[str, SimpleGraph, int, str], ...]:
    edge = SimpleGraph(vertex_count=2, edges=((0, 1),))
    star = SimpleGraph(
        vertex_count=7,
        edges=tuple((0, leaf) for leaf in range(1, 7)),
    )
    return (
        ("positive-control-k2-three-colors", edge, 3, OUTCOME_FOUND_ASSIGNMENT),
        ("negative-control-k2-two-colors", edge, 2, OUTCOME_REFUTED_CANDIDATE),
        ("target-star-k1-6", star, 8, OUTCOME_FOUND_ASSIGNMENT),
        ("target-complete-k7", _complete_graph(7), 8, OUTCOME_FOUND_ASSIGNMENT),
        (
            "target-complete-bipartite-k6-6",
            _complete_bipartite(6, 6),
            8,
            OUTCOME_FOUND_ASSIGNMENT,
        ),
    )


def _maximum_degree(graph: SimpleGraph) -> int:
    degrees = [0] * graph.vertex_count
    for left, right in graph.edges:
        degrees[left] += 1
        degrees[right] += 1
    return max(degrees, default=0)


def _run_case(
    case_id: str,
    graph: SimpleGraph,
    color_count: int,
    expected: str,
    *,
    target_snapshot: bytes,
    executable: Path,
    timeout_seconds: int,
    repetitions: int,
) -> tuple[dict[str, Any], tuple[str, str, str]]:
    encoding = encode_total_coloring_cnf(graph, color_count=color_count)
    runs = [
        run_cadical_candidate_producer(
            encoding,
            executable=executable,
            timeout_seconds=timeout_seconds,
        )
        for _ in range(repetitions)
    ]
    outcomes = tuple(run.result.outcome for run in runs)
    if any(outcome != expected for outcome in outcomes):
        raise RuntimeError(f"{case_id}: solver outcome differs from the frozen control")
    solver_identity = (
        runs[0].solver_path,
        runs[0].solver_version,
        runs[0].solver_binary_digest,
    )
    if any(
        (run.solver_path, run.solver_version, run.solver_binary_digest)
        != solver_identity
        for run in runs
    ):
        raise RuntimeError(f"{case_id}: solver identity changed within the run")

    model_digests = tuple(
        run.result.model_certificate.payload_digest
        for run in runs
        if run.result.model_certificate is not None
    )
    if model_digests and len(set(model_digests)) != 1:
        raise RuntimeError(f"{case_id}: deterministic seed produced different models")

    target_records: dict[str, Any] | None = None
    if color_count == 8:
        model = require_found_assignment(runs[0])
        certificate = decode_target_model(graph, encoding, model)
        certificate_payload = certificate.to_bytes()
        task = build_total_coloring_task(target_snapshot, graph)
        checked = check_total_coloring_candidate(
            task,
            target_snapshot,
            graph,
            certificate_payload,
        )
        handoff = derive_recoloring_handoff(checked, graph, certificate_payload)
        target_records = {
            "certificate_payload_digest": certificate.payload_digest,
            "checked_candidate_digest": checked.check_digest,
            "handoff_digest": handoff.handoff_digest,
            "minimum_missing_colors_at_vertex": min(
                (len(row) for row in handoff.vertex_missing_colors), default=8
            ),
            "task_digest": task.task_digest,
        }

    times = tuple(run.wall_time_ms for run in runs)
    record: dict[str, Any] = {
        "case_id": case_id,
        "color_count": color_count,
        "edge_count": len(graph.edges),
        "expected_outcome": expected,
        "formula_byte_count": len(encoding.formula.payload),
        "formula_clause_count": len(encoding.formula.clauses),
        "formula_payload_digest": encoding.formula.payload_digest,
        "formula_variable_count": encoding.formula.variable_count,
        "graph_payload_digest": graph.payload_digest,
        "maximum_degree": _maximum_degree(graph),
        "model_payload_digest": model_digests[0] if model_digests else None,
        "observed_outcome": outcomes[0],
        "repetitions": repetitions,
        "result_payload_digest": runs[0].result.result_payload_digest,
        "target_handoff": target_records,
        "vertex_count": graph.vertex_count,
        "wall_time_ms": {
            "maximum": max(times),
            "median": int(statistics.median(times)),
            "minimum": min(times),
            "samples": list(times),
        },
    }
    return record, solver_identity


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--solver", type=Path, default=Path("/usr/bin/cadical"))
    parser.add_argument("--timeout-seconds", type=int, default=10)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--run-date", default="2026-08-30")
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    if arguments.repetitions < 1 or arguments.repetitions > 5:
        raise SystemExit("--repetitions must be in 1..5")
    repository = Path(__file__).resolve(strict=True).parent.parent
    target_path = repository / "problems/total_coloring_delta6_pilot/target.json"
    target_snapshot = target_path.read_bytes()
    # The checked-in snapshot is canonical JSON followed by one repository LF.
    if not target_snapshot.endswith(b"\n"):
        raise RuntimeError("target snapshot must end in one repository newline")
    target_payload = target_snapshot[:-1]
    solver = arguments.solver
    if not solver.is_absolute():
        raise SystemExit("--solver must be an absolute path")

    records: list[dict[str, Any]] = []
    solver_identity: tuple[str, str, str] | None = None
    for case in _cases():
        record, identity = _run_case(
            *case,
            target_snapshot=target_payload,
            executable=solver,
            timeout_seconds=arguments.timeout_seconds,
            repetitions=arguments.repetitions,
        )
        if solver_identity is None:
            solver_identity = identity
        elif solver_identity != identity:
            raise RuntimeError("solver identity changed across pilot cases")
        records.append(record)
    if solver_identity is None:
        raise RuntimeError("pilot case inventory is empty")

    report = {
        "authority_effect": "none",
        "budget": {
            "case_count": len(records),
            "network_requests": 0,
            "repetitions_per_case": arguments.repetitions,
            "timeout_seconds_per_solver_run": arguments.timeout_seconds,
        },
        "cases": records,
        "closure_created": False,
        "mathematical_authority": False,
        "profile": PROFILE,
        "run_date": arguments.run_date,
        "schema_version": 1,
        "solver": {
            "binary_payload_digest": solver_identity[2],
            "path": solver_identity[0],
            "producer_authority": PILOT_SOLVER_AUTHORITY,
            "version": solver_identity[1],
        },
        "summary": {
            "all_frozen_outcomes_matched": True,
            "negative_control_authority": "none-no-proof-requested",
            "target_candidates_checked": sum(
                item["target_handoff"] is not None for item in records
            ),
            "target_handoffs_derived": sum(
                item["target_handoff"] is not None for item in records
            ),
        },
        "target_snapshot_digest": sha256_digest(target_payload),
    }
    sys.stdout.buffer.write(canonical_json_bytes(report) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
