"""A small, derived proof-obligation agenda, not a theorem prover.

Goals and gaps are worker reports. Exact versions prevent a repaired premise
from silently closing an old proof. Scheduling advice never changes truth labels.
"""
from __future__ import annotations

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from .proof_package import claim_ledger, dependency_closure

PLAN_PROFILE = "proofgraph.discovery-proof-plan/1"
MAX_GOALS = 2
MAX_OBLIGATIONS = 32


def obligation_id(version, statement):
    return sha256_digest(canonical_json_bytes({"version": version, "obligation": statement}))


def proof_plan(records, ledger=None):
    """Keep at most two explicit integration targets and a closed-result shelf.

    Only root/integration nodes select campaign focus. Without an explicit focus,
    root-relevant claims with reported gaps supply a conservative fallback. A
    focus persists across ordinary discoveries; a disputed target stays visible.
    """
    ledger = claim_ledger(records) if ledger is None else ledger
    states = ledger["claims"]
    focus = []
    for row in records:
        if row.get("kind") in ("root", "join", "synthesize") and row.get("focus_claims"):
            focus = row["focus_claims"]
    if not focus:
        focus = list(dict.fromkeys(c["version"] for row in reversed(records) for c in row.get("claims", ())
            if c.get("importance") == "root" and c.get("open_gaps")
            and not states[c["version"]]["superseded_by"]))[:MAX_GOALS]
    goals, obligations = [], {}
    for version in focus[:MAX_GOALS]:
        if version not in states:
            continue
        goal = states[version]
        closure = dependency_closure(ledger, [version])
        gaps = []
        for target in sorted(closure):
            if target not in states:
                continue
            claim = states[target]
            statements = list(claim["open_gaps"])
            if claim["needs_reconciliation"]:
                statements.insert(0, "Resolve the disputed, superseded, or unavailable support of this exact claim version.")
            for statement in statements:
                gap = obligation_id(target, statement)
                if gap not in obligations and len(obligations) >= MAX_OBLIGATIONS:
                    continue
                obligations.setdefault(gap, {"id": gap, "target": target, "statement": statement,
                    "goal_versions": [], "source_nodes": claim["source_nodes"],
                    "needs_reconciliation": claim["needs_reconciliation"]})
                if version not in obligations[gap]["goal_versions"]:
                    obligations[gap]["goal_versions"].append(version)
                gaps.append(gap)
        goals.append({"version": version, "statement": goal["statement"], "assumptions": goal["assumptions"],
            "closure_status": goal["closure_status"], "issues": goal["issues"], "obligations": sorted(set(gaps))})
    complete = [s["version"] for s in states.values()
        if s["importance"] == "root" and s["closure_status"] == "declared_support_complete"]
    return {"profile": PLAN_PROFILE, "mathematical_correctness_certified": False,
        "goals": goals, "obligations": list(obligations.values()), "best_complete_candidates": complete[-8:],
        "coverage": {"obligation_limit": MAX_OBLIGATIONS,
            "truncated": len(obligations) == MAX_OBLIGATIONS},
        "note": "A scheduling agenda of reported obligations, not a proof of sufficiency or novelty."}


def plan_task_signals(plan, tasks):
    """Match exact gap IDs, or legacy exact target+gap text; never fuzzy truth."""
    gaps = {g["id"]: g for g in plan["obligations"]}
    result = {}
    for node, task in tasks.items():
        addressed = set(task.get("addresses", ())) & gaps.keys()
        addressed.update(key for key, gap in gaps.items()
            if gap["target"] in task.get("targets", ()) and gap["statement"] in task.get("closes_gaps", ()))
        goals = {v for key in addressed for v in gaps[key]["goal_versions"]}
        last_gap = any(g["version"] in goals and g["obligations"]
            and set(g["obligations"]) <= addressed for g in plan["goals"])
        result[node] = {"plan_obligations": sorted(addressed), "plan_goal_count": len(goals),
            "plan_last_gap": last_gap}
    return result
