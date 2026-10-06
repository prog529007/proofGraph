"""Identical public starting material for the Wegner degree-four case study.

Calibration examples exercise finite certificate formats, not the open theorem.
No upstream mathematical software is vendored or granted checker authority.
"""

from __future__ import annotations

from pathlib import Path

from proofgraph.canonical import canonical_json_bytes, sha256_digest


MAXIMUM_DEGREE = 4
STARTING_UPPER_BOUND = 12
TARGET_UPPER_BOUND = 11
CONJECTURED_UPPER_BOUND = 9
BENCHMARK_DATE = "2026-10-04"


def obligations():
    """These require mathematical review, never automatic finite-probe credit."""
    return {
        "universal11": {"kind": "manual-universal-theorem", "palette_size": 11},
        "new_reduction": {"kind": "manual-research-lemma"},
    }


def obligation_ids():
    return sorted(obligations())


def calibration_files():
    """Small known planar fixtures, with equally explicit rejected examples."""
    star = {"vertex_count": 4, "edges": [[0, 1], [0, 2], [0, 3]]}
    greedy = {
        "profile": "proofgraph.research.wegner-list-greedy/1",
        "source_graph": star, "vertices": [1, 2, 3],
        "list_lower_bounds": [3, 3, 3], "deletion_order": [1, 2, 3],
    }
    extension = {
        "profile": "proofgraph.research.wegner-fixed-extension/1",
        "source_graph": star, "vertices": [0], "palette_size": 4,
        "boundary_colors": [None, 1, 2, 3], "vertex_colors": [0, 1, 2, 3],
    }
    rational = {
        "profile": "proofgraph.research.wegner-rational-system/1",
        "system": {"variable_count": 2, "constraints": [
            {"coefficients": [[1, 1], [1, 1]], "relation": "<=", "bound": [1, 1]},
            {"coefficients": [[1, 1], [0, 1]], "relation": ">=", "bound": [0, 1]},
            {"coefficients": [[0, 1], [1, 1]], "relation": ">=", "bound": [0, 1]},
        ]},
        "solution": [[1, 2], [1, 3]],
    }
    candidates = {
        "calibration-greedy.json": greedy,
        "calibration-extension.json": extension,
        "calibration-rational.json": rational,
        # G^2 is formed BEFORE restriction: the three leaves are a clique.
        "calibration-rejected-greedy.json": {**greedy, "list_lower_bounds": [2, 3, 3]},
        "calibration-rejected-extension.json": {**extension, "vertex_colors": [1, 1, 2, 3]},
        "calibration-rejected-rational.json": {**rational, "solution": [[1, 1], [1, 1]]},
    }
    return {name: canonical_json_bytes(candidate) + b"\n"
            for name, candidate in sorted(candidates.items())}


def public_files(*, hours=24, source_root=None):
    if type(hours) is not int or hours not in (6, 12, 24):
        raise ValueError("campaign hours must be 6, 12, or 24")
    package = Path(__file__).resolve().parent
    source = (Path(source_root).resolve(strict=True) if source_root is not None
              else package.parents[1] / "src")
    task = (package / "RESEARCH_TASK.md").read_text(encoding="utf-8")
    marker = "{{CAMPAIGN_HOURS}}"
    if task.count(marker) != 1:
        raise ValueError("research task must contain exactly one campaign duration marker")
    certificate_tools = (source / "proofgraph_research/wegner_problem.py").read_bytes()
    scope_bytes = canonical_json_bytes(obligations()) + b"\n"
    files = {
        "problem.txt": task.replace(marker, str(hours)).encode("utf-8"),
        "acceptance.md": (package / "ACCEPTANCE.md").read_bytes(),
        "sources.md": (package / "SOURCES.md").read_bytes(),
        "fixtures.md": (package / "FIXTURES.md").read_bytes(),
        "source-lock.json": (package / "source-lock.json").read_bytes(),
        "wegner-obligations.json": scope_bytes,
        "wegner_certificate_tools.py": certificate_tools,
        **calibration_files(),
    }
    provenance = {
        "schema_version": 1,
        "case_study": "prospective-open-problem-discovery",
        "target": "square coloring of every finite simple planar graph of maximum degree at most four",
        "maximum_degree": MAXIMUM_DEGREE,
        "reported_starting_upper_bound": STARTING_UPPER_BOUND,
        "target_upper_bound": TARGET_UPPER_BOUND,
        "conjectured_upper_bound": CONJECTURED_UPPER_BOUND,
        "literature_cutoff_date": BENCHMARK_DATE,
        "primary_sources": [
            "https://epubs.siam.org/doi/10.1137/22M1492623",
            "https://arxiv.org/abs/2604.01126",
        ],
        "source_lock_digest": sha256_digest(files["source-lock.json"]),
        "obligations_digest": sha256_digest(scope_bytes),
        "certificate_tools_digest": sha256_digest(certificate_tools),
        "previous_run_findings_supplied": False,
        "calibration_examples_are_known_not_discoveries": True,
        "finite_certificate_checks_establish_universal_planar_theorem": False,
        "novelty_requires_literature_and_expert_review": True,
        "upstream_software_is_vendored": False,
        "remote_literature_and_software_are_not_frozen": True,
    }
    files["provenance.json"] = canonical_json_bytes(provenance) + b"\n"
    return files
