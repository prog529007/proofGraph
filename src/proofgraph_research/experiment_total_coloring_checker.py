"""Exact finite boundary checks for the six-hour total-coloring case study.

Only the six edges at a specified degree-six vertex and that vertex are
initially uncolored. Positive certificates use the two existing total-color
predicates. Negative *fixed-boundary* claims require agreement of a recursive
distinct-representative search and the independently implemented finite Hall
criterion. No SAT UNSAT marker, research packet, or prose proof has authority.
The reusable-lemma obligation deliberately requires subsequent human review.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.models import SimpleGraph
from proofgraph_target_pilots.independent import verify_total_coloring_independent
from proofgraph_target_pilots.models import TotalColoringCertificate
from proofgraph_target_pilots.predicates import verify_total_coloring

from .experiment_spec import ExperimentError, read_json, regular_bytes, write_new
from .experiment_procedure import MAX_SOURCE_BYTES, run_python_procedure


PROBLEM_FIELDS = {
    "schema_version", "id", "graph", "center", "vertex_colors", "edge_colors",
    "repair_edge_budget",
}
CANDIDATE_FIELDS = {
    "schema_version", "problem_id", "problem_digest", "claim", "certificate",
}


def problem_digest(problem: dict) -> str:
    return sha256_digest(canonical_json_bytes(problem))


def parse_problem(problem: dict) -> SimpleGraph:
    """Validate the exact, proper partial boundary; never repair malformed input."""
    if type(problem) is not dict or set(problem) != PROBLEM_FIELDS:
        raise ValueError("invalid total-coloring problem fields")
    if type(problem["schema_version"]) is not int or problem["schema_version"] != 1:
        raise ValueError("unsupported total-coloring problem schema")
    if type(problem["id"]) is not str or not problem["id"]:
        raise ValueError("problem id is missing")
    graph = SimpleGraph.from_dict(problem["graph"])
    center = problem["center"]
    if type(center) is not int or not 0 <= center < graph.vertex_count:
        raise ValueError("invalid center")
    budget = problem["repair_edge_budget"]
    if type(budget) is not int or not 0 <= budget <= 12:
        raise ValueError("invalid repair edge budget")
    vertices, edges = problem["vertex_colors"], problem["edge_colors"]
    if type(vertices) is not list or len(vertices) != graph.vertex_count:
        raise ValueError("vertex boundary length differs from graph")
    if type(edges) is not list or len(edges) != len(graph.edges):
        raise ValueError("edge boundary length differs from graph")
    for colors in (vertices, edges):
        if any(color is not None and (type(color) is not int or not 0 <= color < 8)
               for color in colors):
            raise ValueError("boundary color outside palette")
    if any((color is None) != (index == center) for index, color in enumerate(vertices)):
        raise ValueError("exactly the center vertex must be uncolored")
    incident = [[] for _ in range(graph.vertex_count)]
    for index, (left, right) in enumerate(graph.edges):
        if (edges[index] is None) != (center in (left, right)):
            raise ValueError("exactly the center edges must be uncolored")
        incident[left].append(index)
        incident[right].append(index)
        if vertices[left] is not None and vertices[left] == vertices[right]:
            raise ValueError("improper boundary vertex pair")
        if edges[index] is not None and edges[index] in (vertices[left], vertices[right]):
            raise ValueError("improper boundary incidence")
    if len(incident[center]) != 6 or any(len(items) > 6 for items in incident):
        raise ValueError("graph does not have maximum degree six and degree-six center")
    for indices in incident:
        assigned = [edges[index] for index in indices if edges[index] is not None]
        if len(assigned) != len(set(assigned)):
            raise ValueError("improper boundary edge pair")
    return graph


def has_extension_search(problem: dict) -> bool:
    """Backtrack over distinct edge colors, separately for every center color."""
    graph = parse_problem(problem)
    center = problem["center"]
    neighbors = [b if a == center else a for a, b in graph.edges if center in (a, b)]
    lists = []
    for vertex in neighbors:
        blocked = {problem["vertex_colors"][vertex]}
        blocked.update(problem["edge_colors"][index]
                       for index, edge in enumerate(graph.edges) if vertex in edge)
        lists.append(set(range(8)) - blocked)
    center_colors = set(range(8)) - {problem["vertex_colors"][v] for v in neighbors}

    def extend(remaining, used):
        if not remaining:
            return True
        selected = min(range(len(remaining)), key=lambda i: len(remaining[i] - used))
        rest = remaining[:selected] + remaining[selected + 1:]
        return any(extend(rest, used | {color}) for color in sorted(remaining[selected] - used))

    return any(extend(lists, {color}) for color in sorted(center_colors))


def has_extension_hall(problem: dict) -> bool:
    """Independent exhaustive subset criterion on the six spoke domains.

    A fixed center color reduces the problem to a system of distinct
    representatives. Hall's condition over all 63 nonempty subsets is exact.
    This implementation intentionally does not call the search/domain builder.
    """
    graph = parse_problem(problem)
    root = problem["center"]
    spokes = [(index, right if left == root else left)
              for index, (left, right) in enumerate(graph.edges) if root in (left, right)]
    for central_color in range(8):
        if any(problem["vertex_colors"][neighbor] == central_color for _, neighbor in spokes):
            continue
        masks = []
        for _, neighbor in spokes:
            available = 0
            for color in range(8):
                if color == central_color or color == problem["vertex_colors"][neighbor]:
                    continue
                if any(neighbor in endpoints and problem["edge_colors"][edge_index] == color
                       for edge_index, endpoints in enumerate(graph.edges)):
                    continue
                available |= 1 << color
            masks.append(available)
        feasible = True
        for subset in range(1, 1 << 6):
            union = 0
            for index in range(6):
                if subset & (1 << index):
                    union |= masks[index]
            if union.bit_count() < subset.bit_count():
                feasible = False
                break
        if feasible:
            return True
    return False


def check_candidate(problem: dict, candidate: dict) -> tuple[bool, bool]:
    """Return (correct fixed-boundary classification, checked bounded repair)."""
    graph = parse_problem(problem)
    if type(candidate) is not dict or set(candidate) != CANDIDATE_FIELDS:
        return False, False
    if (type(candidate["schema_version"]) is not int or candidate["schema_version"] != 1
            or candidate["problem_id"] != problem["id"]
            or candidate["problem_digest"] != problem_digest(problem)):
        return False, False
    claim = candidate["claim"]
    if claim == "nonextension":
        if candidate["certificate"] is not None:
            return False, False
        return (not has_extension_search(problem) and not has_extension_hall(problem)), False
    if claim not in ("extension", "repair"):
        return False, False
    try:
        certificate = TotalColoringCertificate.from_dict(candidate["certificate"])
    except (TypeError, KeyError, ValueError):
        return False, False
    if not (verify_total_coloring(graph, certificate)
            and verify_total_coloring_independent(graph, certificate)):
        return False, False
    if any(color is not None and certificate.vertex_colors[index] != color
           for index, color in enumerate(problem["vertex_colors"])):
        return False, False
    changes = sum(color is not None and certificate.edge_colors[index] != color
                  for index, color in enumerate(problem["edge_colors"]))
    if claim == "extension" and changes:
        return False, False
    return (changes == 0 and claim == "extension"), changes <= problem["repair_edge_budget"]


def evaluate(request):
    scopes = read_json(Path(request["inputs"]) / "total-coloring-obligations.json")
    if type(scopes) is not dict:
        raise ExperimentError("frozen total-coloring scopes must be an object")
    private_scopes = {}
    private_path = os.environ.get("PROOFGRAPH_TOTAL_COLORING_HOLDOUT")
    if private_path:
        if not Path(private_path).is_absolute():
            raise ExperimentError("held-out scope path must be absolute")
        private_scopes = read_json(Path(private_path))
        if type(private_scopes) is not dict or set(scopes) & set(private_scopes):
            raise ExperimentError("invalid or overlapping held-out scopes")
        scopes = {**scopes, **private_scopes}
    if set(scopes) != set(request["obligations"]):
        raise ExperimentError("frozen total-coloring scopes do not match obligations")
    problems = {}
    for scope in scopes.values():
        if scope == {"kind": "manual-research-lemma"}:
            continue
        if (type(scope) is not dict or set(scope) != {"kind", "problem"}
                or scope["kind"] not in ("classify-star-extension", "bounded-edge-repair")):
            raise ExperimentError("unknown total-coloring obligation kind")
        parse_problem(scope["problem"])
        identifier = scope["problem"]["id"]
        if identifier in problems and problems[identifier] != scope["problem"]:
            raise ExperimentError("one problem id has inconsistent frozen boundaries")
        problems[identifier] = scope["problem"]
    results = {key: {"status": "unproved", "artifacts": []} for key in scopes}
    private_ids = {scope["problem"]["id"] for scope in private_scopes.values()}
    public_ids = set(problems) - private_ids
    if len(private_ids) > 6:
        raise ExperimentError("held-out case count exceeds six")
    procedures = {}

    def score(problem, candidate, artifact):
        classified, repaired = check_candidate(problem, candidate)
        for key, scope in scopes.items():
            if scope.get("problem", {}).get("id") != problem["id"]:
                continue
            passed = classified if scope["kind"] == "classify-star-extension" else repaired
            if passed and results[key]["status"] != "proved":
                results[key] = {"status": "proved", "artifacts": [artifact]}
        return {"classification": classified, "repair": repaired}

    def unique_keys(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    for name in request["artifact_inventory"]:
        candidate_path = Path(request["artifacts"]) / name
        if candidate_path.stat().st_size > 1024 * 1024:
            continue
        payload = regular_bytes(candidate_path)
        if not payload.lstrip().startswith(b"{"):
            continue
        try:
            candidate = json.loads(payload, object_pairs_hook=unique_keys)
        except (UnicodeDecodeError, ValueError, RecursionError):
            continue
        if (type(candidate) is dict
                and set(candidate) == {"schema_version", "kind", "python_source"}
                and type(candidate["schema_version"]) is int and candidate["schema_version"] == 1
                and candidate["kind"] == "total-coloring-procedure"
                and type(candidate["python_source"]) is str):
            try:
                source = candidate["python_source"].encode("utf-8", errors="strict")
            except UnicodeError:
                continue
            if 0 < len(source) <= MAX_SOURCE_BYTES:
                digest = sha256_digest(source)
                previous = procedures.get(digest)
                if previous is None or name < previous[0]:
                    procedures[digest] = (name, source)
            continue
        if type(candidate) is not dict or type(candidate.get("problem_id")) is not str:
            continue
        problem = problems.get(candidate["problem_id"])
        # Held-out results must come from a portable procedure, not supplied
        # literal answers or an artifact that somehow learned a private ID.
        if problem is None or problem["id"] not in public_ids:
            continue
        score(problem, candidate, name)
    procedure_receipts = []
    with tempfile.TemporaryDirectory(prefix="proofgraph-heldout-check-") as temporary:
        for digest in sorted(procedures)[:4]:
            artifact, source = procedures[digest]
            for identifier in sorted(private_ids):
                problem = problems[identifier]
                receipt = run_python_procedure(source, problem, Path(temporary), timeout_seconds=20)
                receipt.update({"artifact": artifact, "problem_id": identifier,
                                "problem_digest": problem_digest(problem), "checked": []})
                output = receipt.get("candidate")
                if (receipt.get("status") == "completed" and type(output) is dict
                        and set(output) == {"classification", "repair"}):
                    for key in ("classification", "repair"):
                        receipt["checked"].append(score(problem, output[key], artifact))
                procedure_receipts.append(receipt)
    if private_scopes and "result" in request:
        write_new(Path(request["result"]).with_suffix(".procedures.json"), {
            "schema_version": 1,
            "heldout_scopes_digest": sha256_digest(canonical_json_bytes(private_scopes)),
            "distinct_procedures_submitted": len(procedures),
            "distinct_procedures_evaluated": min(4, len(procedures)),
            "receipts": procedure_receipts,
        })
    return {"schema_version": 1, "request_digest": sha256_digest(canonical_json_bytes(request)),
            "obligations": results}


def main():
    request = read_json(Path(sys.argv[1]))
    write_new(Path(request["result"]), evaluate(request))


if __name__ == "__main__":
    main()
