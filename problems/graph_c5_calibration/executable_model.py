"""Executable semantics and frozen sanity cases for the C5 target."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.c5 import (
    c5_counterexample_evidence,
    verify_c5_counterexample_evidence,
)
from proofgraph_graphs.errors import GraphPackError, GraphSchemaError
from proofgraph_graphs.models import C5Counterexample, SimpleGraph
from proofgraph_graphs.predicates import is_bipartite, is_triangle_free
from proofgraph_graphs.wire import (
    decode_canonical_object,
    require_exact_keys,
    require_schema_version,
)


_SANITY_FIELDS = frozenset({"schema_version", "positive", "negative"})
_CASE_FIELDS = frozenset({"id", "mutation"})
_MUTATIONS = frozenset(
    {
        "none",
        "graph",
        "odd_cycle_witness",
        "canonicalization_certificate",
        "vertex_minimality_certificate",
        "c4_semantics",
        "k3_semantics",
    }
)


def _baseline_candidate() -> C5Counterexample:
    return c5_counterexample_evidence()


def is_counterexample(candidate: object) -> bool:
    try:
        evidence = C5Counterexample.from_dict(candidate)  # type: ignore[arg-type]
    except (GraphPackError, KeyError, TypeError, ValueError):
        return False
    return verify_c5_counterexample_evidence(evidence)


def target_holds() -> bool:
    """Refute the universal target using the explicit checked C5."""

    return not is_counterexample(_baseline_candidate().to_dict())


def _mutated_candidate(mutation: str) -> dict[str, object]:
    value = deepcopy(_baseline_candidate().to_dict())
    if mutation == "none":
        return value
    if mutation == "graph":
        value["graph"]["edges"] = [[0, 1], [0, 3], [1, 2], [2, 3]]  # type: ignore[index]
    elif mutation == "odd_cycle_witness":
        value["odd_cycle_witness"]["graph_payload_digest"] = sha256_digest(  # type: ignore[index]
            b"wrong graph"
        )
    elif mutation == "canonicalization_certificate":
        value["canonicalization_certificate"]["canonical_bits"] = "1010101010"  # type: ignore[index]
    elif mutation == "vertex_minimality_certificate":
        value["vertex_minimality_certificate"]["checked_count"] = 75  # type: ignore[index]
    else:
        raise GraphSchemaError(f"unsupported sanity mutation {mutation!r}")
    return value


def _evaluate_sanity_case(scenario: str) -> tuple[bool, str]:
    if scenario == "c4_semantics":
        graph = SimpleGraph(
            vertex_count=4,
            edges=((0, 1), (0, 3), (1, 2), (2, 3)),
        )
        triangle_free = is_triangle_free(graph)
        bipartite = is_bipartite(graph)
        return (
            triangle_free and not bipartite,
            f"C4 triangle_free={str(triangle_free).lower()} "
            f"bipartite={str(bipartite).lower()}",
        )
    if scenario == "k3_semantics":
        graph = SimpleGraph(
            vertex_count=3,
            edges=((0, 1), (0, 2), (1, 2)),
        )
        triangle_free = is_triangle_free(graph)
        bipartite = is_bipartite(graph)
        return (
            triangle_free and not bipartite,
            f"K3 triangle_free={str(triangle_free).lower()} "
            f"bipartite={str(bipartite).lower()}",
        )
    observed = is_counterexample(_mutated_candidate(scenario))
    return observed, (
        "complete composite C5 evidence accepted"
        if observed
        else f"composite C5 evidence rejected after {scenario} scenario"
    )


def run_sanity(path: Path) -> int:
    try:
        payload = path.read_bytes()
        suite = decode_canonical_object(payload, label="C5SanitySuite")
        require_exact_keys(suite, _SANITY_FIELDS, label="C5SanitySuite")
        require_schema_version(
            suite["schema_version"], label="C5SanitySuite.schema_version"
        )
        identifiers: set[str] = set()
        results: list[dict[str, object]] = []
        for polarity, expected in (("positive", True), ("negative", False)):
            raw_cases = suite[polarity]
            if type(raw_cases) is not list or not raw_cases:
                raise GraphSchemaError(
                    f"C5SanitySuite.{polarity} must be a nonempty array"
                )
            for index, case in enumerate(raw_cases):
                require_exact_keys(
                    case,
                    _CASE_FIELDS,
                    label=f"C5SanitySuite.{polarity}[{index}]",
                )
                identifier = case["id"]
                mutation = case["mutation"]
                if (
                    type(identifier) is not str
                    or not identifier
                    or identifier in identifiers
                ):
                    raise GraphSchemaError("sanity case IDs must be nonempty and unique")
                identifiers.add(identifier)
                if type(mutation) is not str or mutation not in _MUTATIONS:
                    raise GraphSchemaError("sanity case mutation is unsupported")
                observed, reason = _evaluate_sanity_case(mutation)
                results.append(
                    {
                        "expected": expected,
                        "id": identifier,
                        "mutation": mutation,
                        "observed": observed,
                        "passed": observed is expected,
                        "polarity": polarity,
                        "reason": reason,
                    }
                )
        report = {
            "all_passed": all(item["passed"] for item in results),
            "cases": results,
            "exact_negation": "triangle-free-and-non-bipartite-v1",
            "schema_version": 1,
            "suite_digest": sha256_digest(payload),
        }
    except (OSError, UnicodeError, GraphPackError, KeyError, TypeError, ValueError):
        sys.stderr.buffer.write(
            canonical_json_bytes(
                {"error": "invalid_sanity_suite", "schema_version": 1}
            )
            + b"\n"
        )
        return 2
    sys.stdout.buffer.write(canonical_json_bytes(report) + b"\n")
    return 0 if report["all_passed"] else 1


def main(arguments: list[str]) -> int:
    if not arguments:
        return 0 if target_holds() else 1
    if len(arguments) == 2 and arguments[0] == "--sanity":
        return run_sanity(Path(arguments[1]))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
