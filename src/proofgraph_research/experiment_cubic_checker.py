"""Common experiment verdicts for exact finite cubic 3-decompositions.

Frozen cubic-obligations.json maps obligation IDs to SimpleGraph wire values.
Both existing graph checkers must agree. This does not certify Lean leaves,
conditional Hajós statements, or a universal 3-decomposition conjecture.
"""
from pathlib import Path
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.models import SimpleGraph
from proofgraph_cubic3dc.models import ThreeDecompositionCertificate
from proofgraph_cubic3dc.predicates import verify_three_decomposition
from proofgraph_cubic3dc.independent import verify_three_decomposition_independent

from .experiment_spec import MAX_BYTES, ExperimentError, read_json, regular_bytes, write_new


def evaluate(request):
    scopes = read_json(Path(request["inputs"]) / "cubic-obligations.json")
    if type(scopes) is not dict or set(scopes) != set(request["obligations"]):
        raise ExperimentError("frozen cubic scopes do not match the experiment obligations")
    graphs = {key: SimpleGraph.from_dict(value) for key, value in scopes.items()}
    results = {key: {"status": "unproved", "artifacts": []} for key in graphs}
    for name in request["artifact_inventory"]:
        if request["artifact_inventory"][name]["size"] > MAX_BYTES:
            continue  # Large opaque runtime evidence is not a finite certificate.
        payload = regular_bytes(Path(request["artifacts"]) / name)
        if not payload.startswith(b"{"):
            continue
        try:
            candidate = ThreeDecompositionCertificate.from_bytes(payload)
        except ValueError:
            continue
        for key, graph in graphs.items():
            if (results[key]["status"] != "proved" and verify_three_decomposition(graph, candidate)
                    and verify_three_decomposition_independent(graph, candidate)):
                results[key] = {"status": "proved", "artifacts": [name]}
    return {"schema_version": 1, "request_digest": sha256_digest(canonical_json_bytes(request)),
            "obligations": results}


def main():
    request = read_json(Path(sys.argv[1]))
    write_new(Path(request["result"]), evaluate(request))


if __name__ == "__main__":
    main()
