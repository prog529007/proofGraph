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
import threading
import time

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

CONVERGENCE_PROBLEM = '''Known-answer engineering qualification of collaboration,
not an open-problem benchmark or a novelty claim. Internet is allowed.
Keep every research session small and finish promptly (aim for 2-4 minutes).
The root has a special handoff role: do not build a long dossier or duplicate
these shared instructions in each successor. Use a short Python loop to create
the eight intents with short objectives (<150 characters), short expected outputs
and rationales, and budget_hint=null. Two sentences of summary suffice. The root
may omit the optional discovery notebook; leave that to the mathematical leaves.
The ROOT must check sum(1,...,10)=55, triangle edge count=3, and path-on-four
edge count=3, use a tiny Python computation, a tiny Lean example, and one hosted
web search for Python documentation. Preserve outputs/known-answer.json exactly:
{"sum_1_to_10":55,"triangle_edges":3,"path_on_four_vertices_edges":3}.
Then promptly emit EIGHT independent successor intents, one for each elementary
linear-arboricity calculation: P4, P5, P6, C3, C4, C5, K1,3, K1,4.
Use deepen/alternative kinds, not eight critics. Each successor must construct
an explicit partition of the edges into linear forests and give the matching
elementary lower bound, saving a short proof and constructive JSON output.
Report these well-known facts honestly, with a discovery notebook for the claim
and submitted proof digest. All nodes preserve known-answer.json above.
Each first-generation calculation should propose ONE continuation: compare its
proof with another completed, non-ancestor branch using the campaign memory
helper, retrieving that branch's exact proof artifact. These second-generation
continuations must save outputs/memory-reuse.json containing source_node_digest,
artifact_digest, and a short account of how they used the actual retrieved bytes.
If another branch is not in the activation snapshot, do not invent one; state
that and finish. At least one continuation should propose a small JOIN of two
completed source nodes from its allowed dependency list, to integrate the path,
cycle, or star formulas. JOIN nodes must inspect both exact inputs, produce a
self-contained short theorem-progress.md and stop (no further successors).
Review only a consequential formula/generalization, not every intermediate step.
Do not sleep to fill the time, run expensive searches, or create unrelated work.
Workers have a shared bounded deadline; use the supplied packet emitter.
The accumulators and editor should preserve the exact known-answer.json and
summarize these known constructions and the actual cross-branch evidence used.
The editor's readable report must distinguish working memory, reported proofs,
checks actually performed, and what this small test does NOT establish.
Lead with the actual path, cycle, and star linear-arboricity formulas, their
parameter ranges and short proofs. Keep the engineering limitations to a short
section; a coverage inventory or 'synthesis in progress' placeholder is not a report.
'''


def assess_convergence(root, receipt):
    """Inspect the actual journal and artifacts, not an agent's success claim."""
    from proofgraph.ledger import SQLiteLedger
    from proofgraph.storage import FilesystemContentAddressedStore
    from proofgraph_research.adaptive import AdaptiveJournal
    from proofgraph_research.adaptive_local import AdaptiveLocalPaths
    from proofgraph_research.journal import ResearchJournal
    from proofgraph_research.discovery_memory import MEMORY_PROFILE, campaign_records
    paths = AdaptiveLocalPaths.under(root)
    manifest = json.loads(paths.manifest.read_bytes())
    ledger = SQLiteLedger(paths.ledger)
    try:
        store = FilesystemContentAddressedStore(paths.store)
        journal = ResearchJournal(ledger, store)
        state = AdaptiveJournal(ledger).resume(manifest["exploration_digest"])
        nodes = {n.node_digest: n for n in state.materialized_nodes}
        snapshots = {}
        for activation in state.activations:
            initial = journal.resume(activation.node_campaign_digest).initial_graph
            for digest in initial.opaque_observation_digests:
                try:
                    value = json.loads(store.get(digest))
                except (ValueError, UnicodeError):
                    continue
                if type(value) is dict and value.get("profile") == MEMORY_PROFILE:
                    snapshots[activation.node_digest] = value
        rows = campaign_records(state, journal)
        reuses = []
        for row in rows:
            node = nodes[row["node_digest"]]
            memory = snapshots.get(node.node_digest, {})
            known = {r["node_digest"]: r for r in memory.get("nodes", [])}
            for artifact in row["artifacts"]:
                try:
                    value = json.loads(store.get(artifact["digest"]))
                except (ValueError, UnicodeError):
                    continue
                if type(value) is not dict:
                    continue
                source = value.get("source_node_digest")
                if source in known and source not in node.parent_node_digests and source != state.root_node.node_digest and any(
                    a["digest"] == value.get("artifact_digest") for a in known[source]["artifacts"]
                ):
                    reuses.append({"consumer": node.node_digest, "source": source, "artifact": value["artifact_digest"]})
        completed = {t.node_digest for t in state.node_terminals if t.checked_packet_digest}
        checks = {
            "eight_worker_configuration": state.spec.budget.max_concurrent_nodes == 8,
            "eight_root_branches": sum(n.parent_node_digests == (state.root_node.node_digest,) for n in nodes.values()) >= 8,
            "all_activations_bind_memory": len(snapshots) == len(state.activations),
            "cross_branch_reuse_report_with_exact_source": bool(reuses),
            "completed_cross_branch_join": any(n.kind.value == "join" and n.node_digest in completed and len(n.dependency_node_digests) >= 2 for n in nodes.values()),
            "structured_claim_annotations": any(c.get("importance") and c.get("evidence_digests") for row in rows for c in row["claims"]),
        }
        receipt["checks"].update(checks)
        findings = json.loads((root / "synthesis/findings.json").read_bytes())
        prose = "\n".join(output.get("text") or "" for output in
            (findings.get("synthesis_result") or {}).get("outputs", [])
            if "markdown" in str(output.get("media_type", "")) or str(output.get("path", "")).endswith(".md")).lower()
        # This is a minimal content check, not a proof grader. A status-only
        # scaffold plus the known-answer JSON is not useful consolidation.
        receipt["checks"]["readable_known_graph_synthesis"] = all(word in prose for word in ("linear", "path", "cycle", "star"))
        receipt.update(profile="proofgraph.convergence-qualification/1", cross_branch_reuses=reuses,
                       memory_snapshots=len(snapshots), checked_research_sources=len(rows))
        receipt["passed"] = all(receipt["checks"].values())
    finally:
        ledger.close()
    return receipt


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
    parser.add_argument("--convergence", action="store_true", help="eight-worker Sol/xhigh memory and convergence qualification")
    supplied = list(sys.argv[1:] if argv is None else argv)
    convergence = "--convergence" in supplied
    parser.set_defaults(model_profile="gpt-6-astra-xhigh", ui_port=0,
                        node_wall_time_ms=600_000, run_wall_time_ms=1_800_000,
                        synthesis_reserve_ms=1_380_000,
                        node_memory_high_bytes=2 * 1024**3,
                        node_memory_bytes=3 * 1024**3, node_swap_bytes=0,
                        host_memory_reserve_bytes=4 * 1024**3)
    if convergence:
        parser.set_defaults(model_profile="gpt-6.1-sol-xhigh", workers=8, max_concurrent=8,
                            max_nodes=40, max_children=8, max_depth=6,
                            node_wall_time_ms=600_000, synthesis_reserve_ms=900_000)
    args = parser.parse_args(argv)
    if args.resume or args.problem or args.preflight_only:
        parser.error("qualification requires a fresh, fixed known-answer campaign")
    root = args.run_root.expanduser().absolute()
    if root.exists():
        parser.error("qualification run root must be new")
    problem = root.with_name(root.name + "-known-answer.txt")
    problem.parent.mkdir(parents=True, exist_ok=True)
    with problem.open("x") as stream:
        stream.write(CONVERGENCE_PROBLEM if convergence else PROBLEM)
    # Feed the same parsed defaults to the ordinary CLI, including the selected
    # model; do not replace the execution boundary with a fake worker.
    options = [option for option in supplied if option != "--convergence"]
    options += ["--problem", str(problem)]
    for flag in ("model-profile", "ui-port", "node-wall-time-ms", "run-wall-time-ms",
                 "synthesis-reserve-ms", "node-memory-high-bytes", "node-memory-bytes",
                 "node-swap-bytes", "host-memory-reserve-bytes", "workers", "max-concurrent", "max-nodes", "max-children", "max-depth"):
        value = getattr(args, flag.replace("-", "_"))
        options += ["--" + flag, "unlimited" if value is None else str(value)]
    samples = []
    stopped = threading.Event()
    def sample():
        from proofgraph_research.adaptive_local import AdaptiveLocalPaths
        path = AdaptiveLocalPaths.under(root).status
        while not stopped.wait(1):
            try:
                value = json.loads(path.read_bytes())
                row = {"at_unix_ms": time.time_ns() // 1_000_000, "phase": value["status"],
                       "leased": value["broker"]["leased"], "terminal_nodes": value["terminal_nodes"]}
                samples.append(row)
            except (OSError, ValueError, KeyError):
                continue
    sampler = threading.Thread(target=sample, name="qualification-sampler", daemon=True)
    if convergence:
        sampler.start()
    try:
        result = launch(options)
    finally:
        stopped.set()
        if convergence:
            sampler.join(timeout=2)
    receipt = assess(root, result)
    if convergence:
        receipt = assess_convergence(root, receipt)
        peak = max((row["leased"] for row in samples if row["phase"] == "running"), default=0)
        receipt["peak_research_leases"] = peak
        receipt["checks"]["eight_parallel_research_leases"] = peak == 8
        receipt["passed"] = all(receipt["checks"].values())
        write_new(root.with_name(root.name + "-samples.json"), {"samples": samples})
    receipt.update(model_profile=args.model_profile, research_mode=args.research_mode,
                   workers=args.workers, allocation_ms=args.run_wall_time_ms,
                   synthesis_reserve_ms=args.synthesis_reserve_ms)
    write_new(root.with_name(root.name + "-qualification.json"), receipt)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
