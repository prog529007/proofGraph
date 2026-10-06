#!/usr/bin/env python3
"""Bounded, real-model campaign smoke test. Never use open research as a canary.

Uses the ordinary launcher, real deadline, authentication leases, checkpoints,
accumulators and editor. Run once in each mode; receipts describe only this
small workload, not 24-hour reliability or mathematical discovery.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

from proofgraph.canonical import sha256_digest
from proofgraph_research.adaptive_local import _parser, main as launch
from proofgraph_research.experiment_spec import write_new


KNOWN = {"sum_1_to_10": 55, "triangle_edges": 3, "path_on_four_vertices_edges": 3}
PROBLEM = """Known-answer engineering qualification, not open mathematical research.
Check sum(1,...,10)=55, that a triangle has three edges, and that a path on four
vertices has three edges. Use Python, run a tiny Lean example, and make one
hosted web search for the official Python documentation. Internet is allowed.
Write outputs/known-answer.json with exactly these integer fields:
{\"sum_1_to_10\":55,\"triangle_edges\":3,\"path_on_four_vertices_edges\":3}.
Keep all outputs small. Use the provided packet emitter and its validator.
Write a short work/progress.md checkpoint before finishing; subsequent sessions
must inspect restored work and inherited evidence. In adaptive mode, the first
research node should propose four independent verification successors (arithmetic,
triangle, path, and combined review). Successors should check the supplied facts
and finish without more successors. In single-stream mode, independently check
the previous session and preserve the checkpoint. Do not invent open problems
or run expensive searches. Finish each session promptly once its check is done.
Accumulators and the final editor should give a brief report that these are
known answers, describe checks actually performed, and preserve known-answer.json
as an auxiliary output; no novelty or general reliability claim is warranted.
"""


def assess(root: Path, exit_code: int) -> dict:
    # The canonical launcher filename is read from its public path layout.
    from proofgraph_research.adaptive_local import AdaptiveLocalPaths
    status_path = AdaptiveLocalPaths.under(root).status
    status = json.loads(status_path.read_bytes()) if status_path.exists() else {}
    path = root / "synthesis/findings.json"
    findings = json.loads(path.read_bytes()) if path.exists() else {}
    synthesis = status.get("deadline_synthesis", {})
    final = findings.get("synthesis_result") or {}
    accumulator_ids = set(synthesis.get("accumulator_explorations", []))
    accumulators = findings.get("accumulator_results", [])
    accumulation_complete = (
        bool(accumulator_ids) and len(accumulators) == len(accumulator_ids)
        and {item.get("exploration_digest") for item in accumulators} == accumulator_ids
        and all(item.get("disposition") == "progress" and item.get("packet")
                and not item.get("artifact_retrieval_incomplete") for item in accumulators)
        and not final.get("late_accumulator_terminals")
    )
    known_answer = False
    for output in final.get("outputs", []):
        try:
            value = json.loads(output.get("text") or "")
        except (ValueError, TypeError):
            continue
        if value == KNOWN and all(type(item) is int for item in value.values()):
            known_answer = True
    checks = {
        "launcher_exited_cleanly": exit_code == 0,
        "finalized": status.get("status") == "finalized",
        "editorial_complete": synthesis.get("editorial_complete") is True,
        "evidence_inventory_exported": synthesis.get("evidence_inventory_exported") is True,
        "all_accumulators_completed_before_editor": accumulation_complete,
        "multiple_research_nodes": status.get("terminal_nodes", 0) >= 2,
        "known_answer_preserved_by_editor": known_answer,
        "no_research_failures": findings.get("coverage", {}).get("status_counts", {}).get("failed", 0) == 0,
    }
    return {"profile": "proofgraph.campaign-qualification/1",
            "passed": all(checks.values()), "checks": checks,
            "terminal_nodes": status.get("terminal_nodes", 0),
            "status": status.get("status"), "diagnostic": status.get("diagnostic"),
            "findings_digest": sha256_digest(path.read_bytes()) if path.exists() else None,
            "full_duration_soak_qualified": False, "mathematical_discovery": False}


def main(argv=None):
    parser = _parser()
    parser.description = __doc__
    parser.set_defaults(model_profile="gpt-6-astra-xhigh", ui_port=0,
                        node_wall_time_ms=600_000, run_wall_time_ms=1_800_000,
                        synthesis_reserve_ms=1_380_000,
                        node_memory_high_bytes=2 * 1024**3,
                        node_memory_bytes=3 * 1024**3, node_swap_bytes=0,
                        host_memory_reserve_bytes=4 * 1024**3)
    args = parser.parse_args(argv)
    if args.resume or args.problem or args.preflight_only:
        parser.error("qualification requires a fresh, fixed known-answer campaign")
    root = args.run_root.expanduser().absolute()
    if root.exists():
        parser.error("qualification run root must be new")
    problem = root.with_name(root.name + "-known-answer.txt")
    problem.parent.mkdir(parents=True, exist_ok=True)
    with problem.open("x") as stream:
        stream.write(PROBLEM)
    # Feed the same parsed defaults to the ordinary CLI, including the selected
    # model; do not replace the execution boundary with a fake worker.
    options = list(sys.argv[1:] if argv is None else argv)
    options += ["--problem", str(problem)]
    for flag in ("model-profile", "ui-port", "node-wall-time-ms", "run-wall-time-ms",
                 "synthesis-reserve-ms", "node-memory-high-bytes", "node-memory-bytes",
                 "node-swap-bytes", "host-memory-reserve-bytes"):
        options += ["--" + flag, str(getattr(args, flag.replace("-", "_")))]
    result = launch(options)
    receipt = assess(root, result)
    receipt.update(model_profile=args.model_profile, research_mode=args.research_mode,
                   workers=args.workers, allocation_ms=args.run_wall_time_ms,
                   synthesis_reserve_ms=args.synthesis_reserve_ms)
    write_new(root.with_name(root.name + "-qualification.json"), receipt)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
