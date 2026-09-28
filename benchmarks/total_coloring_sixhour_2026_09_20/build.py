"""Fresh public/held-out boundary inputs, without full-coloring answers.

The generated partial colorings are constructive *inputs*, not completions.
Do not put this generator, heldout_problems(), or their seeds into model inputs.
This is one paired research case study, not an unseen-problem generality claim.
"""

from __future__ import annotations

from pathlib import Path
import random

from proofgraph.canonical import canonical_json_bytes
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.experiment_total_coloring_checker import parse_problem


def _problem(identifier, family, seed):
    rng = random.Random(seed)
    vertices = [None] + [rng.randrange(8) for _ in range(6)]
    edges = {(0, neighbor): None for neighbor in range(1, 7)}
    if family == "tree":
        # Six independent saturated neighbor stars. Their two-color spoke
        # domains can coincide or differ; no completion is computed here.
        for neighbor in range(1, 7):
            colors = [color for color in range(8) if color != vertices[neighbor]]
            rng.shuffle(colors)
            for edge_color in colors[:5]:
                leaf = len(vertices)
                vertices.append(rng.choice([color for color in range(8)
                                            if color not in (vertices[neighbor], edge_color)]))
                edges[(neighbor, leaf)] = edge_color
    elif family == "dense":
        # K6,6 minus a matching, plus the uncolored center adjacent to one
        # part. Boundary edge color (i+j)%6 is proper before any completion.
        vertices = [None] + [6] * 6 + [7] * 6
        omitted = list(range(6))
        rng.shuffle(omitted)
        for left in range(6):
            for right in range(6):
                if right != omitted[left]:
                    edges[(left + 1, right + 7)] = (left + right) % 6
    elif family == "wheel":
        # The center plus neighbor six-cycle produces triangles. Three
        # pendant edges saturate each neighbor without prescribing spokes.
        vertices = [None] + [6 + index % 2 for index in range(6)]
        for index in range(6):
            edges[tuple(sorted((index + 1, (index + 1) % 6 + 1)))] = index % 2
        for neighbor in range(1, 7):
            options = [color for color in range(2, 8) if color != vertices[neighbor]]
            rng.shuffle(options)
            for edge_color in options[:3]:
                leaf = len(vertices)
                vertices.append(rng.choice([color for color in range(8)
                                            if color not in (vertices[neighbor], edge_color)]))
                edges[(neighbor, leaf)] = edge_color
    else:
        raise ValueError("unknown patch family")
    palette = list(range(8))
    rng.shuffle(palette)
    graph = SimpleGraph(vertex_count=len(vertices), edges=tuple(sorted(edges)))
    result = {
        "schema_version": 1,
        "id": identifier,
        "graph": graph.to_dict(),
        "center": 0,
        "vertex_colors": [None if color is None else palette[color] for color in vertices],
        "edge_colors": [None if edges[edge] is None else palette[edges[edge]] for edge in graph.edges],
        "repair_edge_budget": 12,
    }
    parse_problem(result)
    return result


def public_problems():
    return [_problem(f"public-{index + 1:02d}", ("tree", "dense", "wheel")[index % 3],
                     9206001 + index * 491)
            for index in range(18)]


def heldout_problems():
    return [_problem(f"heldout-{index + 1:02d}", ("tree", "dense", "wheel")[index % 3],
                     9327001 + index * 809)
            for index in range(6)]


def problem_scopes(problems):
    scopes = {}
    for problem in problems:
        for suffix, kind in (("classification", "classify-star-extension"),
                             ("repair", "bounded-edge-repair")):
            scopes[f"{problem['id']}-{suffix}"] = {"kind": kind, "problem": problem}
    return scopes


def public_files(*, hours=6):
    """Filename to bytes for the identical initial files supplied to each arm."""
    if type(hours) is not int or hours not in (6, 12, 24):
        raise ValueError("campaign hours must be 6, 12, or 24")
    scopes = problem_scopes(public_problems())
    scopes["reusable-lemma"] = {"kind": "manual-research-lemma"}
    scope_bytes = canonical_json_bytes(scopes)
    # Native adaptive launchers stage only the selected --problem file in the
    # root CAS. Embed the data there as well as in the checker's separate JSON.
    task = Path(__file__).with_name("RESEARCH_TASK.md").read_bytes()
    if hours != 6:
        original = b"You have six hours of campaign time"
        if task.count(original) != 1:
            raise ValueError("task duration sentence is missing or ambiguous")
        duration = {12: b"twelve", 24: b"twenty-four"}[hours]
        task = task.replace(original, b"You have " + duration + b" hours of campaign time")
    task += (
        b"\n\n## Exact public configuration data\n\n"
        b"The following JSON is the complete public obligation map. Save it as "
        b"`work/total-coloring-obligations.json` if useful. It is identical to "
        b"the separate frozen public checker input; held-out cases are not "
        b"included.\n\n```json\n" + scope_bytes + b"\n```\n"
    )
    return {
        "total-coloring-obligations.json": scope_bytes + b"\n",
        "RESEARCH_TASK.md": task,
    }


def heldout_scopes():
    return problem_scopes(heldout_problems())


def obligation_ids():
    return sorted([*problem_scopes(public_problems()), *heldout_scopes(), "reusable-lemma"])
