"""Identical initial mathematics for the prospective Stahl discovery case study."""

from __future__ import annotations

import importlib.util
from itertools import combinations
from pathlib import Path

from proofgraph.canonical import canonical_json_bytes, sha256_digest


N = 11
K = 4
MULTIPLICITY = 45
SOURCE_URL = "https://arxiv.org/abs/2407.05730"


def checker_source():
    """Derive the public profile from this benchmark's immutable repo snapshot."""
    source_snapshot_root = Path(__file__).resolve().parents[2]
    loader = importlib.util.spec_from_file_location(
        "stahl_public_lrat_profile", Path(__file__).with_name("lrat_profile.py"))
    profile = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(profile)
    return profile.derive_source((source_snapshot_root / "sat_lrat_c/checker.c").read_bytes())


def obligations():
    parameters = {"n": N, "k": K, "multiplicity": MULTIPLICITY}
    return {
        "lower125": {**parameters, "palette_size": 124, "kind": "uncolorable"},
        "lower126": {**parameters, "palette_size": 125, "kind": "uncolorable"},
        "counterexample125": {**parameters, "palette_size": 125, "kind": "colorable"},
    }


def graph():
    """Vertices are lexicographically ordered four-element subsets of 1..11."""
    vertices = list(combinations(range(1, N + 1), K))
    masks = [sum(1 << (point - 1) for point in vertex) for vertex in vertices]
    edges = [[left, right] for left in range(len(vertices))
             for right in range(left + 1, len(vertices))
             if not masks[left] & masks[right]]
    return {"schema_version": 1, "n": N, "k": K,
            "vertices": [list(vertex) for vertex in vertices], "edges": edges}


def public_files(*, hours=24, source_root=None):
    if type(hours) is not int or hours not in (6, 12, 24):
        raise ValueError("campaign hours must be 6, 12, or 24")
    graph_bytes = canonical_json_bytes(graph()) + b"\n"
    obligation_bytes = canonical_json_bytes(obligations()) + b"\n"
    checker_bytes = checker_source()
    provenance = {
        "schema_version": 1,
        "case_study": "prospective-open-problem-discovery",
        "n": N, "k": K, "multiplicity": MULTIPLICITY,
        "reported_starting_interval": [124, 126],
        "conjectured_value": 126,
        "literature_cutoff_date": "2026-10-03",
        "primary_source": SOURCE_URL,
        "graph_digest": sha256_digest(graph_bytes),
        "obligations_digest": sha256_digest(obligation_bytes),
        "lrat_checker_source_digest": sha256_digest(checker_bytes),
        "lrat_checker_profile": "stahl-full-lrat-text-v1",
        "previous_run_findings_supplied": False,
        "novelty_requires_literature_and_expert_review": True,
        "external_challenged_candidate": {
            "url": "https://www.proofatlas.ai/collaboration/stahl-multichromatic-kneser-graph-conjecture/",
            "reported_claim": "chi_45(KG(11,4)) = 126",
            "status": "challenged_uncertified_candidate",
            "verification_blocker": "missing class definitions/certificate lists",
            "supplied_to_both_arms": True,
            "imported_argument_repair_is_not_independent_discovery": True,
        },
    }
    task = Path(__file__).with_name("RESEARCH_TASK.md").read_text()
    marker = "{{CAMPAIGN_HOURS}}"
    if task.count(marker) != 1:
        raise ValueError("research task must contain exactly one campaign duration marker")
    task = task.replace(marker, str(hours))
    if source_root is None:
        source_root = Path(__file__).resolve().parents[2] / "src"
    encoder = Path(source_root) / "proofgraph_research/stahl_problem.py"
    return {
        "problem.txt": task.encode(),
        "stahl-obligations.json": obligation_bytes,
        "graph.json": graph_bytes,
        "acceptance.md": Path(__file__).with_name("ACCEPTANCE.md").read_bytes(),
        "sources.md": Path(__file__).with_name("SOURCES.md").read_bytes(),
        "provenance.json": canonical_json_bytes(provenance) + b"\n",
        "stahl_encoder.py": encoder.read_bytes(),
        "normalize-cadical-lrat.py": (Path(source_root) / "proofgraph_research/stahl_lrat_normalize.py").read_bytes(),
        "stahl_lrat_checker.c": checker_bytes,
    }


def obligation_ids():
    return sorted(obligations())
