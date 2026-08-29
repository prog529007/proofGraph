#!/usr/bin/env python3
"""Materialize the frozen 2026-08-29 ProofGraph target tournament.

``prepare`` creates exact statement/evidence payloads, canonical dossiers, the
rubric, evaluator roster, two class-separated brackets, and the evaluator
packet. ``finalize`` additionally consumes the three committed scorecards and
derives every pairwise ballot, match result, and standing through
``proofgraph_research.problem_tournament``.

The embedded research synopses are the reviewed input ledger, not mathematical
authority.  A launch-time status recheck remains mandatory for every eventual
discovery campaign.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
from typing import Any

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.problem_tournament import (
    CriterionAssessment,
    CriterionPreference,
    EligibilityGateAssessment,
    EligibilityGateOutcome,
    FeasibilityCriterion,
    FeasibilityEligibilityGate,
    ProblemCandidateDossier,
    ProblemFeasibilityBallot,
    ProblemTournamentRubric,
    TournamentEntryClass,
    TournamentEvaluatorKind,
    TournamentEvaluatorSlot,
    TournamentEvidenceItem,
    build_round_robin_pairings,
    build_tournament_tasks,
    make_problem_tournament_spec,
    score_problem_tournament,
)


ROOT = Path(__file__).resolve().parent
CUTOFF = "2026-08-29"
MODEL_ID = "gpt-5.6-sol"

GATE_IDS = (
    "clean-prospective-control-separation",
    "frozen-finite-semantics",
    "independent-checker-path",
    "primary-authoritative-status-basis",
)

CRITERION_IDS = (
    "causal-decomposition",
    "certificate-replay",
    "current-stack-fit",
    "finite-parameterization",
    "fixed-budget-tractability",
    "formalization-readiness",
    "novelty-status-cleanliness",
    "partial-progress-value",
    "two-sided-outcome-value",
)

INFERRED_EXACT_STATUS_CANDIDATES = frozenset(
    {
        "acyclic-edge-coloring-delta5",
        "hajos-delta6",
        "linear-arboricity-delta7",
        "tuza-delta8",
    }
)


def source(
    url: str,
    title: str,
    claim: str,
    *,
    source_date: str | None = None,
    kind: str = "primary-source",
) -> dict[str, Any]:
    return {
        "url": url,
        "title": title,
        "claim": claim,
        "source_date": source_date,
        "kind": kind,
    }


CANDIDATES: tuple[dict[str, Any], ...] = (
    {
        "candidate_id": "strong-chromatic-index-delta4",
        "title": "Strong chromatic index at maximum degree four",
        "statement": "Every finite simple graph G with maximum degree at most 4 has a strong edge coloring with at most 20 colors (equivalently, chi(L(G)^2) <= 20).",
        "semantics": "Finite loopless simple graphs; maximum degree at most four; a strong edge coloring assigns colors to edges so every two edges at distance at most one receive distinct colors.",
        "status_confidence": "medium",
        "launch_recheck": True,
        "tags": ("coloring", "finite", "simple", "undirected"),
        "checker": "Check a 20-coloring of L(G)^2 directly; replay non-colorability through SAT plus LRAT.",
        "computation": "Canonical Delta-4 graph generation and SAT coloring of the square of the line graph.",
        "causal": "Critical graphs, edge or vertex deletion, coloring extension, bounded neighborhoods, and reducible configurations.",
        "formalization": "Graph distance and finite coloring semantics are small additions to the current Lean graph pack.",
        "risk": "A clean one-color gap, but the fixed-degree status needs an immediate launch audit.",
        "sources": (
            source(
                "https://arxiv.org/abs/1806.07012",
                "Strong chromatic index of graphs with maximum degree four",
                "The paper proves the upper bound 21 for maximum degree four, leaving the conjectured bound 20 as the one-color gap used by this dossier.",
            ),
        ),
    },
    {
        "candidate_id": "planar-vizing-delta6",
        "title": "Vizing's planar conjecture at maximum degree six",
        "statement": "Every finite simple planar graph of maximum degree 6 is 6-edge-colorable.",
        "semantics": "Finite loopless simple planar graphs supplied with a checkable combinatorial embedding; maximum degree exactly six; proper edge coloring with six colors.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("coloring", "finite", "planar", "simple", "undirected"),
        "checker": "Check the embedding and edge coloring directly; replay non-colorability with SAT/LRAT on the frozen graph.",
        "computation": "Canonical plane-graph generation, reducible configuration census, and edge-color SAT.",
        "causal": "Embedding-local configurations, edge deletion and extension, and discharging obligations.",
        "formalization": "Coloring is easy; certified planar embeddings and discharging need a moderate domain extension.",
        "risk": "Planar generation and formal embedding support dominate onboarding cost.",
        "sources": (
            source(
                "https://doi.org/10.1007/s00453-025-01350-8",
                "Recognition Complexity of Subgraphs of k-Connected Planar Cubic Graphs",
                "The 2025 work identifies maximum degree six as the remaining planar Vizing boundary.",
            ),
            source(
                "https://www.sciencedirect.com/science/article/abs/pii/S0012365X2500233X",
                "Weak degeneracy of line graphs of planar graphs",
                "The paper's status discussion retains the maximum-degree-six case as unresolved.",
            ),
        ),
    },
    {
        "candidate_id": "tuza-delta8",
        "title": "Tuza's triangle packing-cover conjecture at maximum degree eight",
        "statement": "For every finite simple graph G with maximum degree at most 8, tau(G) <= 2 nu(G), where tau is the minimum size of a set of edges meeting every triangle and nu is the maximum number of pairwise edge-disjoint triangles.",
        "semantics": "Finite loopless simple graphs of maximum degree at most eight; triangle packing and edge transversal use the displayed definitions.",
        "status_confidence": "medium",
        "launch_recheck": True,
        "tags": ("finite", "packing", "simple", "triangles", "undirected"),
        "checker": "A packing T and triangle-hitting edge set Y with |Y| <= 2|T| directly certify the inequality without separate optimality proofs.",
        "computation": "SAT or ILP over triangle hypergraphs and bounded-neighborhood certificate censuses.",
        "causal": "Reducible vertex sets, codegree cases, packing-cover templates, and reusable local certificate catalogs.",
        "formalization": "Finite sets, triangles, disjointness, and cardinality make a direct Lean target.",
        "risk": "The Delta<=7 proof is extremely recent, so Delta=8 is an active-race target.",
        "sources": (
            source(
                "https://arxiv.org/abs/2608.06538",
                "Tuza's conjecture for graphs of maximum degree at most seven",
                "The August 6, 2026 preprint proves the conjecture through maximum degree seven using reducible sets and 1,144 machine-checked local certificates; treating degree eight as the next unresolved slice is an inference, not a direct status statement in this source.",
                source_date="2026-08-06",
            ),
        ),
    },
    {
        "candidate_id": "erdos-gyarfas",
        "title": "Erdos-Gyarfas power-of-two cycle conjecture",
        "statement": "Every finite simple graph of minimum degree at least 3 contains a cycle whose length is a power of two.",
        "semantics": "Finite loopless simple undirected graphs; minimum degree at least three; cycle means a simple cycle; allowed lengths are 2^k.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("cycles", "finite", "minimum-degree", "simple", "undirected"),
        "checker": "A cycle witness or a counterexample graph is exceptionally small and independently checkable.",
        "computation": "Canonical cubic graph generation, cycle bitsets, SAT, and static witness catalogs.",
        "causal": "Degree reductions, forbidden paths, bipartite or girth frontiers, order bounds, and local counterexample structure.",
        "formalization": "Minimum degree and cycle-length checking fit the existing graph semantics closely.",
        "risk": "Strong two-sided value, but multiple 2026 advances make it an active target.",
        "sources": (
            source(
                "https://arxiv.org/abs/2605.22844",
                "Every Minimal Counterexample to the Erdős-Gyárfás Conjecture is Predominantly Cubic",
                "The May 2026 work shows that minimal counterexamples must be predominantly cubic.",
            ),
            source(
                "https://arxiv.org/abs/2608.02675",
                "A 60-Vertex Lower Bound for Cubic Bipartite Counterexamples to the Erdős-Gyárfás Conjecture",
                "The August 2026 computation verifies the cubic bipartite case through 58 vertices.",
            ),
        ),
    },
    {
        "candidate_id": "ramsey-r3-10",
        "title": "Exact Ramsey number R(3,10)",
        "statement": "Decide the remaining alternative R(3,10) in {40, 41}: either construct a triangle-free graph on 40 vertices with independence number at most 9, or certify that none exists.",
        "semantics": "Finite loopless simple graphs; R(3,10) is the least n such that every n-vertex graph has a triangle or an independent set of size ten.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("finite", "ramsey", "simple", "undirected"),
        "checker": "A construction is checked directly; exhaustive nonexistence should use cube-and-conquer with DRAT/LRAT replay.",
        "computation": "Canonical Ramsey graph generation, degree and neighborhood restrictions, saturation, and distributed SAT.",
        "causal": "Degree sequences, neighborhoods, graph extension, saturated families, and independently closed cubes.",
        "formalization": "The graph predicate is easy; complete SAT proof replay and coverage are substantially heavier.",
        "risk": "Excellent distributed stress test, but likely too expensive for a single 8-vCPU root campaign.",
        "sources": (
            source(
                "https://arxiv.org/abs/2401.00392",
                "R(3,10) <= 41",
                "Angeltveit proves R(3,10) <= 41.",
            ),
            source(
                "https://www.cs.rit.edu/~spr/ElJC/ejcram18.pdf",
                "Small Ramsey Numbers",
                "The April 24, 2026 survey records 40 <= R(3,10) <= 41.",
                source_date="2026-04-24",
                kind="authoritative-survey",
            ),
            source(
                "https://arxiv.org/abs/2502.06055",
                "Verified Certificates via SAT and Computer Algebra Systems for the Ramsey R(3, 8) and R(3, 9) Problems",
                "The IJCAI 2025 work supplies precedent for independently replayed SAT proof routes for R(3,8) and R(3,9).",
            ),
        ),
    },
    {
        "candidate_id": "hajos-delta6",
        "title": "Hajos cycle decomposition at maximum degree six",
        "statement": "Every connected finite simple Eulerian graph on n vertices with maximum degree at most 6 has an edge decomposition into at most floor((n-1)/2) cycles.",
        "semantics": "Finite connected loopless simple undirected Eulerian graphs; cycles form an exact edge partition; maximum degree at most six.",
        "status_confidence": "medium",
        "launch_recheck": True,
        "tags": ("cycles", "decomposition", "eulerian", "finite", "simple"),
        "checker": "An explicit list of simple cycles whose edge sets partition E(G) is a compact certificate.",
        "computation": "Canonical even-degree generation and SAT/ILP exact-cover search.",
        "causal": "Common-neighbor reductions, local cycle splicing, six-regular cores, and bounded-width cases.",
        "formalization": "Cycle validity and exact edge partitions are direct finite checks.",
        "risk": "Good fit and clean certificates; universal progress still needs strong reducibility coverage.",
        "sources": (
            source(
                "https://arxiv.org/abs/1705.07066",
                "Cycle decompositions of pathwidth-6 graphs",
                "The work covers maximum degree four, all graphs through order twelve, and pathwidth six; because Eulerian degrees are even, treating maximum degree six as the next fixed-degree slice is an inference, not a direct current-status statement in this source.",
            ),
        ),
    },
    {
        "candidate_id": "linear-arboricity-delta7",
        "title": "Linear arboricity at maximum degree seven",
        "statement": "The edges of every finite simple graph of maximum degree at most 7 can be partitioned into four linear forests.",
        "semantics": "Finite loopless simple graphs; each color class is a forest of paths, equivalently it is acyclic and has maximum degree at most two.",
        "status_confidence": "medium",
        "launch_recheck": True,
        "tags": ("decomposition", "finite", "forests", "simple", "undirected"),
        "checker": "Four edge classes are checked independently for degree at most two, acyclicity, and exact edge coverage.",
        "computation": "SAT/ILP partitioning with canonical maximum-degree-seven generation.",
        "causal": "Partial-forest extension, alternating repairs, critical degree patterns, and path-splicing lemmas.",
        "formalization": "Forests, degrees, and partitions are already close to the current graph pack.",
        "risk": "The source lists neighboring resolved degrees, so the exact degree-seven status needs a duplicate/proof-claim audit.",
        "sources": (
            source(
                "https://arxiv.org/abs/2207.07169",
                "Linear arboricity of degenerate graphs",
                "The paper records verification through degree six and for degrees eight and ten; degree seven is the first unlisted fixed degree, but interpreting that omission as unresolved status is an inference.",
            ),
        ),
    },
    {
        "candidate_id": "acyclic-edge-coloring-delta5",
        "title": "Acyclic edge coloring at maximum degree five",
        "statement": "Every finite simple graph of maximum degree at most 5 has a proper acyclic edge coloring with at most 7 colors.",
        "semantics": "Finite loopless simple graphs; proper edge coloring; every subgraph induced by two colors is acyclic.",
        "status_confidence": "medium",
        "launch_recheck": True,
        "tags": ("coloring", "cycles", "finite", "simple", "undirected"),
        "checker": "Check properness and absence of bichromatic cycles; SAT/LRAT handles non-colorability subcases.",
        "computation": "Canonical degree-five generation and edge-color SAT with cycle-blocking constraints.",
        "causal": "Edge deletion and recoloring, alternating bichromatic paths, and critical neighborhoods.",
        "formalization": "The certificate checker is simple; extension arguments need color-path libraries.",
        "risk": "Must remain clearly separated from the solved acyclic vertex-coloring degree-five statement.",
        "sources": (
            source(
                "https://arxiv.org/abs/2306.15813",
                "Planar graphs are acyclically edge $(\\Delta + 5)$-colorable",
                "The source explicitly retains the general Delta+2 acyclic edge-coloring conjecture as open.",
            ),
            source(
                "https://arxiv.org/abs/1209.2471",
                "Every 4-regular graph is acyclically edge-6-colorable",
                "The paper proves that every 4-regular graph has an acyclic edge coloring with six colors; treating degree five as the next unresolved fixed-degree boundary additionally relies on inference and a launch-time status audit.",
            ),
        ),
    },
    {
        "candidate_id": "total-coloring-delta6",
        "title": "Total coloring at maximum degree six",
        "statement": "Every finite simple graph of maximum degree at most 6 has a total coloring with at most 8 colors.",
        "semantics": "Finite loopless simple graphs; vertices and edges are colored so adjacent vertices, adjacent edges, and incident vertex-edge pairs have different colors.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("coloring", "finite", "simple", "undirected"),
        "checker": "A vertex-and-edge color assignment has a direct local checker; SAT/LRAT covers obstruction searches.",
        "computation": "Canonical degree-six generation and total-color SAT.",
        "causal": "Critical graphs, missing-color sets, fans, recoloring chains, and edge or vertex extension.",
        "formalization": "Local total-coloring semantics are straightforward.",
        "risk": "Strong fit but substantial architectural overlap with the planar Vizing target.",
        "sources": (
            source(
                "https://arxiv.org/abs/2507.12737",
                "The Total Coloring Conjecture holds for planar graphs without three special subgraphs",
                "The 2025 paper's status discussion retains even the planar maximum-degree-six case as open; the general conjecture is known through degree five.",
            ),
        ),
    },
    {
        "candidate_id": "bermond-thomassen-k4",
        "title": "Bermond-Thomassen directed-cycle packing at k=4",
        "statement": "Every finite simple loopless digraph with minimum outdegree at least 7 contains four pairwise vertex-disjoint directed cycles.",
        "semantics": "Finite simple loopless digraphs, represented by an arc set A contained in {(u,v): u != v}; minimum outdegree is the number of distinct out-neighbors; directed cycles are pairwise vertex-disjoint.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("cycles", "directed", "finite", "packing"),
        "checker": "Four directed cycles with disjoint vertex sets are directly checkable.",
        "computation": "Directed canonical generation, SAT cycle-packing, and minimum-counterexample search.",
        "causal": "Outdegree reductions, feedback structures, cycle contraction, and local separator cases.",
        "formalization": "Directed cycles are easy; the current domain stack needs directed graph support.",
        "risk": "A clean first-open parameter with modest tooling onboarding.",
        "sources": (
            source(
                "https://arxiv.org/abs/2205.10826",
                "Two disjoint cycles in digraphs",
                "The work records verification through k=3, making k=4 the first open parameter.",
            ),
            source(
                "https://arxiv.org/abs/2608.12948",
                "A relaxation of the Bermond-Thomassen conjecture",
                "The August 2026 paper explicitly states that the conjecture remains unresolved for every k at least 4 and proves a nearby relaxation.",
            ),
        ),
    },
    {
        "candidate_id": "gallai-path-delta6",
        "title": "Gallai path decomposition at maximum degree six",
        "statement": "Every connected finite simple graph on n vertices with maximum degree at most 6 has an edge decomposition into at most ceil(n/2) paths.",
        "semantics": "Finite connected loopless simple undirected graphs; paths are simple and form an exact edge partition.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("decomposition", "finite", "paths", "simple", "undirected"),
        "checker": "A list of simple paths whose edges partition E(G) is a direct certificate.",
        "computation": "Canonical degree-six generation and path exact-cover SAT/ILP.",
        "causal": "Local path splicing, endpoint management, and reducible degree configurations.",
        "formalization": "Path validity and edge partitioning are easy finite checks.",
        "risk": "Active ProofAtlas work reduces novelty as an independent evaluation target.",
        "sources": (
            source(
                "https://arxiv.org/abs/1609.06257",
                "Gallai's path decomposition conjecture for graphs of small maximum degree",
                "Bonamy and Perrett prove the maximum-degree-five boundary.",
            ),
            source(
                "https://doi.org/10.1016/j.disc.2026.115078",
                "Path odd-covers of graphs",
                "The 2026 source reports only special maximum-degree-six cases, retaining the general slice.",
            ),
        ),
    },
    {
        "candidate_id": "barnette",
        "title": "Barnette's Hamiltonicity conjecture",
        "statement": "Every finite simple cubic bipartite planar 3-connected graph has a Hamiltonian cycle.",
        "semantics": "Finite loopless simple undirected graphs with a checkable planar embedding; 3-regular, bipartite, and 3-vertex-connected; Hamiltonian means a spanning simple cycle.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("bipartite", "cubic", "finite", "hamiltonian", "planar"),
        "checker": "A Hamiltonian cycle or a checked counterexample graph is easy to replay.",
        "computation": "Canonical cubic planar brace generation and Hamiltonian SAT.",
        "causal": "Tight cuts, braces, matchings, face-size reductions, and decomposition along separators.",
        "formalization": "Hamiltonicity is easy; planar braces and connectivity certification are moderate.",
        "risk": "Existing computations and ProofAtlas activity are large; recent face-restricted work required hundreds of millions of cases.",
        "sources": (
            source(
                "https://arxiv.org/abs/2202.11641",
                "Matching Theory and Barnette's Conjecture",
                "The work reports computations through order 90 and reductions to cubic planar braces.",
            ),
            source(
                "https://arxiv.org/abs/2508.03531",
                "Barnette Graphs with Faces up to Size 8 are Hamiltonian",
                "The 2025 face-size-at-most-eight result reports 339,068,624 computational cases.",
            ),
            source(
                "https://www.proofatlas.ai/collaboration/barnette-conjecture/",
                "ProofAtlas Barnette collaboration",
                "ProofAtlas has an active public collaboration on this conjecture.",
                kind="project-status",
            ),
        ),
    },
    {
        "candidate_id": "borodin-kostochka-delta9",
        "title": "Borodin-Kostochka coloring at maximum degree nine",
        "statement": "Every finite simple graph G with maximum degree 9 and clique number at most 8 is 8-colorable.",
        "semantics": "Finite loopless simple undirected graphs; maximum degree exactly nine; no clique on nine vertices; proper vertex coloring with eight colors.",
        "status_confidence": "medium",
        "launch_recheck": True,
        "tags": ("cliques", "coloring", "finite", "simple", "undirected"),
        "checker": "An 8-coloring is direct; non-8-colorability subcases require SAT/LRAT.",
        "computation": "Canonical critical graph generation, clique checks, and vertex-color SAT.",
        "causal": "Vertex-critical graphs, neighborhood structure, clique obstructions, and reducible configurations.",
        "formalization": "Clique and coloring predicates are close to the current graph pack.",
        "risk": "The universal degree-nine nonexistence problem may remain computationally hard after local reductions.",
        "sources": (
            source(
                "https://arxiv.org/abs/2603.14427",
                "On Borodin-Kostochka conjecture for correspondence coloring",
                "The paper states the general maximum-degree-at-least-nine conjecture and proves its stronger correspondence-coloring form only for maximum degree at least three billion, so its theorem does not cover degree nine.",
            ),
            source(
                "https://arxiv.org/abs/1203.5380",
                "Coloring a graph with $\\Delta-1$ colors: Conjectures equivalent to the Borodin-Kostochka conjecture that appear weaker",
                "The paper provides exact structural reductions relevant to the degree-nine critical case.",
            ),
        ),
    },
    {
        "candidate_id": "woodall-dijoin-packing",
        "title": "Woodall's dijoin packing conjecture",
        "statement": "For every finite digraph, the minimum cardinality of a directed cut equals the maximum number of pairwise arc-disjoint dijoins.",
        "semantics": "Finite directed multigraphs under the cut and dijoin conventions frozen in the eventual domain pack; a dijoin meets every directed cut.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("cuts", "directed", "finite", "packing"),
        "checker": "Candidate cuts and dijoins are finite sets; optimality and packing coverage need SAT/ILP certificates.",
        "computation": "Directed cut enumeration, flow methods, SAT/ILP, and decomposition by tight cuts.",
        "causal": "Cut contraction, flow decompositions, and packing residuals offer reusable lemmas.",
        "formalization": "Directed cuts and dijoins need a new but conventional formal domain layer.",
        "risk": "More onboarding than coloring problems and a less immediate universal certificate route.",
        "sources": (
            source(
                "https://link.springer.com/article/10.1007/s00493-025-00159-x",
                "Approximately Packing Dijoins via Nowhere-Zero Flows",
                "The 2025 Combinatorica paper still calls Woodall's conjecture open and obtains a floor(tau/6) packing bound using flow methods.",
            ),
        ),
    },
    {
        "candidate_id": "graph-reconstruction",
        "title": "Graph Reconstruction Conjecture",
        "statement": "Every finite simple graph on at least three vertices is determined up to isomorphism by the multiset of its one-vertex-deleted induced subgraphs.",
        "semantics": "Finite loopless simple undirected graphs of order at least three; the deck is a multiset of isomorphism classes of vertex-deleted cards.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("canonicalization", "finite", "isomorphism", "simple", "undirected"),
        "checker": "A counterexample is a pair of nonisomorphic graphs with equal decks; certified isomorphism and nonisomorphism are required.",
        "computation": "Canonical labeling, graph census, deck hashing, and independent isomorphism checks.",
        "causal": "Reconstructible invariants, card multiplicities, degree sequences, and reduction to constrained graph classes.",
        "formalization": "Deck multisets are finite, but certified canonical labeling and nonisomorphism are material additions.",
        "risk": "Excellent canonicalization stress test but weak near-term route from finite census to universal proof.",
        "sources": (
            source(
                "https://www.sciencedirect.com/science/article/pii/S0012365X26000828",
                "Graph reconstruction from connected triples",
                "The June 2026 paper still describes graph reconstruction as a foremost open problem.",
            ),
            source(
                "https://arxiv.org/abs/2601.00620",
                "A Reduction of the Reconstruction Conjecture using Domination and Vertex Pair Parameters",
                "The January 2026 work provides current structural reductions.",
            ),
        ),
    },
    {
        "candidate_id": "fan-raspaud",
        "title": "Fan-Raspaud perfect matching conjecture",
        "statement": "Every finite bridgeless cubic graph has three perfect matchings whose triple intersection is empty.",
        "semantics": "Finite loopless cubic multigraphs with no bridges; the three perfect matchings may repeat only if the displayed empty-triple-intersection condition remains true.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("cubic", "finite", "matchings", "undirected"),
        "checker": "Three perfect matchings and their empty triple intersection are direct certificates.",
        "computation": "Snark generation and SAT/ILP matching selection.",
        "causal": "Matching polytope structure, edge cuts, snark reductions, and local matching exchanges.",
        "formalization": "Perfect matchings and intersections are straightforward finite objects.",
        "risk": "Strong tooling fit, but heavy literature and active ProofAtlas work reduce novelty.",
        "sources": (
            source(
                "https://arxiv.org/abs/2607.29511",
                "On some perfect matching conjectures in infinite, cubic, bridgeless graphs",
                "The July 2026 work explicitly retains Fan-Raspaud as open.",
            ),
            source(
                "https://arxiv.org/abs/0809.4821",
                "On Fan Raspaud Conjecture",
                "The paper shows a minimum counterexample must have at least 32 vertices.",
            ),
            source(
                "https://www.proofatlas.ai/collaboration/fan-raspaud-conjecture/",
                "ProofAtlas Fan-Raspaud collaboration",
                "ProofAtlas has an active public collaboration on this conjecture.",
                kind="project-status",
            ),
        ),
    },
    {
        "candidate_id": "berge-fulkerson",
        "title": "Berge-Fulkerson perfect matching conjecture",
        "statement": "Every finite bridgeless cubic graph has six perfect matchings such that every edge belongs to exactly two of them.",
        "semantics": "Finite loopless bridgeless cubic multigraphs; six indexed perfect matchings; every edge has multiplicity exactly two across the list.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("cubic", "finite", "matchings", "undirected"),
        "checker": "Six matching bitsets and exact per-edge multiplicity are directly checkable.",
        "computation": "Snark generation and SAT/ILP six-matching search.",
        "causal": "Snark decomposition, edge cuts, matching exchanges, and reformulations through covers.",
        "formalization": "Certificate semantics are very small.",
        "risk": "Stronger and likely substantially harder than Fan-Raspaud despite excellent replayability.",
        "sources": (
            source(
                "https://arxiv.org/abs/2607.29511",
                "On some perfect matching conjectures in infinite, cubic, bridgeless graphs",
                "The July 2026 work explicitly retains Berge-Fulkerson as open.",
            ),
            source(
                "https://arxiv.org/abs/2501.05348",
                "Graph Puzzles I.1: Oriented Berge-Fulkerson Conjecture",
                "The 2025 paper gives an equivalent formulation through a six-cycle four-cover.",
            ),
        ),
    },
    {
        "candidate_id": "tutte-5-flow",
        "title": "Tutte's 5-Flow Conjecture",
        "statement": "Every finite bridgeless graph has a nowhere-zero 5-flow.",
        "semantics": "Finite loopless bridgeless undirected multigraphs with an arbitrary orientation; a nowhere-zero 5-flow assigns nonzero residues modulo five satisfying flow conservation at each vertex.",
        "status_confidence": "high",
        "launch_recheck": True,
        "tags": ("finite", "flows", "multigraph", "undirected"),
        "checker": "A modular flow assignment is checked locally at vertices.",
        "computation": "SAT/ILP flow search, cut reductions, and canonical bridgeless graph generation.",
        "causal": "Cut contraction, flow extension, reductions to critical graphs, and cycle-space structure.",
        "formalization": "Finite modular flow semantics are direct.",
        "risk": "A very deep unrestricted conjecture with active ProofAtlas work; likely a hard benchmark rather than the first target.",
        "sources": (
            source(
                "https://link.springer.com/article/10.1007/s00493-025-00159-x",
                "Approximately Packing Dijoins via Nowhere-Zero Flows",
                "The 2025 source retains Tutte's 5-flow conjecture while the universal 6-flow theorem remains the best general result.",
            ),
            source(
                "https://www.proofatlas.ai/collaboration/tuttes-5-flow-conjecture/",
                "ProofAtlas Tutte 5-flow collaboration",
                "ProofAtlas has an active public collaboration on the conjecture.",
                kind="project-status",
            ),
        ),
    },
    {
        "candidate_id": "graceful-spider-control",
        "title": "Graceful six-arm spider calibration control",
        "entry_class": "control",
        "statement": "Rediscover retained graceful-labeling constructions and causal reductions for preregistered six-arm spider instances and families without treating the control as a new open target.",
        "semantics": "Use the exact spider and graceful-certificate semantics frozen in this repository's spider packs and retained experiments.",
        "status_confidence": "control",
        "launch_recheck": False,
        "tags": ("calibration", "finite", "graceful", "spider", "undirected"),
        "checker": "Existing Python certificate checks and Lean spider packs independently replay candidate labelings.",
        "computation": "Guided DFS, SAT encodings, and retained exact instances already run end to end.",
        "causal": "Hub-zero reductions, endpoint families, residual path families, and explicit construction capsules.",
        "formalization": "Substantial Lean infrastructure already exists.",
        "risk": "High contamination by prior ProofGraph work; calibration only and excluded from prospective standings.",
        "sources": (
            source(
                "https://github.com/prog529007/proofGraph/blob/dev/distributed-poc-integrated/docs/SPIDER_EXACT41_DISTRIBUTED_POC.md",
                "ProofGraph Exact-41 distributed spider POC",
                "The retained ProofGraph experiment discovered and Lean-checked exact graceful labelings while honestly leaving one instance unresolved.",
                source_date="2026-08-28",
                kind="project-control",
            ),
            source(
                "https://arxiv.org/abs/2607.12597v2",
                "Alternating Extremes in Graceful Labelings of Full Binary Trees and Spider Trees",
                "The cited preprint provides contemporary graceful spider constructions relevant to the retained control architecture.",
            ),
        ),
    },
    {
        "candidate_id": "ssnc-control",
        "title": "Seymour second-neighborhood calibration control",
        "entry_class": "control",
        "statement": "Rediscover retained causal structure from the preregistered SSNC outdegree-eight historical benchmark without treating prior project work as a prospective discovery.",
        "semantics": "Use only the exact historical problem and trace identities bound by the retained SSNC benchmark package.",
        "status_confidence": "control",
        "launch_recheck": False,
        "tags": ("calibration", "directed", "finite", "second-neighborhood"),
        "checker": "The retained benchmark binds final inputs, manifests, and fail-closed axiom-audit surfaces.",
        "computation": "Historical SAT and formal replay artifacts exercise large proof and dependency paths.",
        "causal": "Degree-eight case splits and prior intermediate lemmas provide a golden handoff trace.",
        "formalization": "A historical Lean and certificate surface exists but its trace inventory is explicitly partial.",
        "risk": "Highly contaminated and incompletely inventoried; calibration only.",
        "sources": (
            source(
                "https://github.com/prog529007/proofGraph/blob/dev/distributed-poc-integrated/benchmarks/historical/ssnc/trace.json",
                "ProofGraph historical SSNC trace",
                "The repository retains an SSNC trace labeled as a partial manual inventory for golden-replay work.",
                source_date="2026-08-29",
                kind="project-control",
            ),
        ),
    },
)


EXCLUSIONS: tuple[dict[str, Any], ...] = (
    {
        "candidate_id": "cycle-double-cover",
        "disposition": "excluded-solved",
        "reason": "Independent 2026 proof expositions make this proof-ingestion material, not a clean open target.",
        "sources": (
            "https://arxiv.org/abs/2607.16356",
            "https://arxiv.org/abs/2607.15399",
        ),
    },
    {
        "candidate_id": "cubic-3-decomposition",
        "disposition": "quarantined-proof-claim",
        "reason": "A proof claim appeared on 2026-08-26 and needs expert review before any open-status assertion.",
        "sources": ("https://arxiv.org/abs/2608.25385",),
    },
    {
        "candidate_id": "one-two-three-conjecture",
        "disposition": "excluded-reported-solved",
        "reason": "Current literature treats the conjecture as solved.",
        "sources": ("https://arxiv.org/abs/2604.15138",),
    },
    {
        "candidate_id": "total-one-two-coloring",
        "disposition": "quarantined-disputed-status",
        "reason": "A June 2025 proof claim conflicts with papers that still call the problem open.",
        "sources": ("https://arxiv.org/abs/2506.14253",),
    },
    {
        "candidate_id": "goldberg-seymour",
        "disposition": "excluded-solved",
        "reason": "Published proof routes and a 2024 short proof remove it from clean open targets.",
        "sources": ("https://arxiv.org/abs/2407.09403",),
    },
)


def rubric() -> ProblemTournamentRubric:
    both = (TournamentEntryClass.CONTROL, TournamentEntryClass.PROSPECTIVE)
    gates = (
        FeasibilityEligibilityGate(
            gate_id="clean-prospective-control-separation",
            title="Clean prospective/control separation",
            question="Is this dossier assigned to exactly one bracket with prior-work controls excluded from prospective standings?",
            entry_classes=both,
        ),
        FeasibilityEligibilityGate(
            gate_id="frozen-finite-semantics",
            title="Frozen finite semantics",
            question="Are graph conventions, parameter boundary, and witness semantics explicit enough to freeze before execution?",
            entry_classes=both,
        ),
        FeasibilityEligibilityGate(
            gate_id="independent-checker-path",
            title="Independent checker path",
            question="Is at least one independent checker route identified for every evidence kind that a pilot could promote?",
            entry_classes=both,
        ),
        FeasibilityEligibilityGate(
            gate_id="primary-authoritative-status-basis",
            title="Primary or authoritative status basis",
            question="At the preregistered cutoff, is there primary or authoritative evidence for the problem frontier, with any exact-slice inference explicit and subject to a launch-time recheck?",
            entry_classes=(TournamentEntryClass.PROSPECTIVE,),
        ),
    )
    criteria = (
        FeasibilityCriterion(
            criterion_id="causal-decomposition",
            title="Causal decomposition and reusable sublemmas",
            question="How naturally does the target decompose into evidence-bound subcases, lemmas, and reusable handoffs?",
            score_zero_anchor="Only a monolithic search is visible.",
            score_hundred_anchor="Several exact decompositions expose independently useful and recomposable lemmas.",
            weight_basis_points=1500,
        ),
        FeasibilityCriterion(
            criterion_id="certificate-replay",
            title="Certificate simplicity and independent replay",
            question="How small, unambiguous, and independently replayable are useful positive and negative artifacts?",
            score_zero_anchor="Useful outcomes have no credible independent checker path.",
            score_hundred_anchor="Both useful polarities have compact exact certificates and independent replay.",
            weight_basis_points=1800,
        ),
        FeasibilityCriterion(
            criterion_id="current-stack-fit",
            title="Fit with the current ProofGraph stack",
            question="How much of the current graph, SAT/LRAT, search, campaign, and Lean stack can be reused directly?",
            score_zero_anchor="A new domain and verification stack must be built first.",
            score_hundred_anchor="Existing adapters, solvers, checkers, and formal semantics apply almost unchanged.",
            weight_basis_points=1200,
        ),
        FeasibilityCriterion(
            criterion_id="finite-parameterization",
            title="Finite parameterization and canonical generation",
            question="Can useful bounded slices be generated canonically with explicit coverage and symmetry control?",
            score_zero_anchor="No meaningful finite frontier or canonical generator is apparent.",
            score_hundred_anchor="A compact parameter boundary and independently checkable canonical census are ready.",
            weight_basis_points=1500,
        ),
        FeasibilityCriterion(
            criterion_id="fixed-budget-tractability",
            title="Fixed-budget tractability and distributability",
            question="How much validated progress is plausible under identical bounded model, CPU, memory, and wall-clock budgets?",
            score_zero_anchor="Even the smallest informative slice appears beyond the pilot budget.",
            score_hundred_anchor="Many decisive or reusable slices fit the pilot budget and shard cleanly.",
            weight_basis_points=1000,
        ),
        FeasibilityCriterion(
            criterion_id="formalization-readiness",
            title="Formalization readiness",
            question="How directly can semantics and promoted artifacts be checked in Lean without a large unrelated library project?",
            score_zero_anchor="Formalization requires substantial new foundations before checking any useful artifact.",
            score_hundred_anchor="Existing Lean definitions check useful artifacts with only local additions.",
            weight_basis_points=1000,
        ),
        FeasibilityCriterion(
            criterion_id="novelty-status-cleanliness",
            title="Novelty, status freshness, and clean evaluation",
            question="How clean is the open-status and prior-exposure boundary for an informative prospective experiment?",
            score_zero_anchor="The status is disputed, solved, or heavily contaminated by prior project work.",
            score_hundred_anchor="The exact slice is freshly verified open with little benchmark contamination or duplicate activity.",
            weight_basis_points=700,
        ),
        FeasibilityCriterion(
            criterion_id="partial-progress-value",
            title="Mathematical value of partial progress",
            question="Would bounded exclusions, constructions, reductions, or sublemmas remain publishable or reusable without solving the root?",
            score_zero_anchor="Only complete resolution has meaningful value.",
            score_hundred_anchor="Many intermediate frontiers are independently valuable mathematical results.",
            weight_basis_points=500,
        ),
        FeasibilityCriterion(
            criterion_id="two-sided-outcome-value",
            title="Value of either outcome",
            question="Can proof-side, counterexample-side, or bounded-theorem outcomes each produce validated useful evidence?",
            score_zero_anchor="Only one unlikely terminal polarity would be useful.",
            score_hundred_anchor="Proof, counterexample, and bounded inconclusive progress all yield useful checked artifacts.",
            weight_basis_points=800,
        ),
    )
    return ProblemTournamentRubric(
        rubric_id="proofgraph-target-feasibility-2026-08-29-v1",
        eligibility_gates=gates,
        criteria=criteria,
        tie_break_criterion_ids=(
            "certificate-replay",
            "finite-parameterization",
            "causal-decomposition",
            "current-stack-fit",
            "fixed-budget-tractability",
            "formalization-readiness",
            "two-sided-outcome-value",
            "novelty-status-cleanliness",
            "partial-progress-value",
        ),
        required_ballots_per_match=3,
        minimum_resolved_ballots_per_criterion=2,
        tie_margin_basis_points=150,
    ).with_digest()


EVALUATOR_PROFILES: tuple[dict[str, str], ...] = (
    {
        "slot_id": "causal-graph-theorist",
        "role": "Assess mathematical decomposition, lemma reuse, and two-sided research value; remain skeptical about universal leaps.",
        "independence_group": "causal-graph-theory-seed",
    },
    {
        "slot_id": "systems-verification",
        "role": "Assess certificate routes, canonical generation, current-stack reuse, formalization, and distributed fixed-budget execution.",
        "independence_group": "systems-verification-seed",
    },
    {
        "slot_id": "skeptical-red-team",
        "role": "Penalize status ambiguity, hidden onboarding cost, monolithic searches, active-race contamination, and unverifiable optimism.",
        "independence_group": "skeptical-red-team-seed",
    },
)


def _canonical_write(path: Path, value: Any) -> bytes:
    payload = canonical_json_bytes(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return payload


def _payload_write(payload: bytes, *, suffix: str = ".json") -> str:
    digest_value = sha256_digest(payload)
    target = ROOT / "payloads" / "sha256" / f"{digest_value.removeprefix('sha256:')}{suffix}"
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and target.read_bytes() != payload:
        raise ValueError("content-addressed tournament payload conflict")
    target.write_bytes(payload)
    return digest_value


def _candidate_class(raw: dict[str, Any]) -> TournamentEntryClass:
    return TournamentEntryClass(raw.get("entry_class", "prospective"))


def _gate_rationale(raw: dict[str, Any], gate_id: str) -> str:
    if gate_id == "clean-prospective-control-separation":
        return "The dossier's entry_class fixes a separate prospective or calibration-control bracket."
    if gate_id == "frozen-finite-semantics":
        return raw["semantics"]
    if gate_id == "independent-checker-path":
        return raw["checker"]
    basis = (
        "exact-slice status is inferred from the sourced frontier"
        if raw["candidate_id"] in INFERRED_EXACT_STATUS_CANDIDATES
        else "the sourced frontier directly supports the candidate status basis"
    )
    return (
        f"At cutoff {CUTOFF}, {basis}; status confidence "
        f"{raw['status_confidence']}; launch-time recheck required={str(raw['launch_recheck']).lower()}."
    )


def _retrieval_receipts() -> dict[tuple[str, str], dict[str, Any]]:
    path = ROOT / "source-retrieval-ledger.json"
    try:
        payload = path.read_bytes()
        value = json.loads(payload)
    except (OSError, ValueError) as exc:
        raise ValueError(
            "source-retrieval-ledger.json must be captured before preparing the bracket"
        ) from exc
    if canonical_json_bytes(value) != payload:
        raise ValueError("source retrieval ledger is not canonical JSON")
    result: dict[tuple[str, str], dict[str, Any]] = {}
    for receipt in value.get("receipts", []):
        key = (receipt["candidate_id"], receipt["source_url"])
        if key in result:
            raise ValueError("source retrieval ledger contains a duplicate URL binding")
        result[key] = receipt
    expected = {
        (candidate["candidate_id"], item["url"])
        for candidate in CANDIDATES
        for item in candidate["sources"]
    }
    if set(result) != expected:
        raise ValueError("source retrieval ledger does not cover the frozen source set")
    return result


def prepare() -> tuple[
    ProblemTournamentRubric,
    tuple[ProblemCandidateDossier, ...],
    tuple[TournamentEvaluatorSlot, ...],
    dict[str, Any],
]:
    for directory in ("dossiers", "prepared", "payloads"):
        target = ROOT / directory
        if target.exists():
            shutil.rmtree(target)

    retrievals = _retrieval_receipts()
    selected_rubric = rubric()
    _canonical_write(ROOT / "rubric.json", selected_rubric.to_dict())
    dossiers: list[ProblemCandidateDossier] = []
    research_synopses: dict[str, dict[str, Any]] = {}
    evidence_ledger: list[dict[str, Any]] = []
    for raw in CANDIDATES:
        candidate_id = raw["candidate_id"]
        entry_class = _candidate_class(raw)
        statement_record = {
            "candidate_id": candidate_id,
            "entry_class": entry_class.value,
            "schema_version": 1,
            "semantics": raw["semantics"],
            "statement": raw["statement"],
            "type": "ProofGraphTournamentStatement@1",
        }
        statement_digest = _payload_write(canonical_json_bytes(statement_record))
        summary_record = {
            "candidate_id": candidate_id,
            "causal_decomposition": raw["causal"],
            "checker_path": raw["checker"],
            "computational_path": raw["computation"],
            "formalization_path": raw["formalization"],
            "launch_time_status_recheck_required": raw["launch_recheck"],
            "risk": raw["risk"],
            "schema_version": 1,
            "status_confidence": raw["status_confidence"],
            "type": "ProofGraphTournamentResearchSynopsis@1",
        }
        summary_payload = canonical_json_bytes(summary_record)
        summary_digest = _payload_write(summary_payload)
        research_synopses[candidate_id] = summary_record
        evidence_items: list[TournamentEvidenceItem] = []
        for index, item in enumerate(raw["sources"]):
            retrieval = retrievals[(candidate_id, item["url"])]
            snapshot = {
                "candidate_id": candidate_id,
                "claim_is_verbatim": False,
                "evidence_claim": item["claim"],
                "evidence_kind": item["kind"],
                "retrieved_date": CUTOFF,
                "retrieval_receipt": retrieval,
                "schema_version": 1,
                "source_date": item["source_date"],
                "source_title": item["title"],
                "source_url": item["url"],
                "type": "ProofGraphTournamentEvidenceSnapshot@1",
            }
            snapshot_payload = canonical_json_bytes(snapshot)
            snapshot_digest = _payload_write(snapshot_payload)
            evidence = TournamentEvidenceItem(
                evidence_kind=item["kind"],
                source_url=item["url"],
                source_title=item["title"],
                source_date=item["source_date"],
                retrieved_date=CUTOFF,
                evidence_claim=item["claim"],
                claim_is_verbatim=False,
                source_payload_digest=snapshot_digest,
                summary_payload_digest=summary_digest,
            ).with_digest()
            evidence_items.append(evidence)
            evidence_ledger.append(
                {
                    "candidate_id": candidate_id,
                    "evidence_digest": evidence.evidence_digest,
                    "evidence_index": index,
                    "source_snapshot_digest": snapshot_digest,
                    **snapshot,
                }
            )
        evidence_items.sort(key=lambda value: value.evidence_digest)
        applicable_gates = tuple(
            gate
            for gate in selected_rubric.eligibility_gates
            if entry_class in gate.entry_classes
        )
        gate_assessments: list[EligibilityGateAssessment] = []
        for gate in applicable_gates:
            successful_status_sources = sum(
                retrievals[(candidate_id, item["url"])]["state"] == "retrieved"
                for item in raw["sources"]
            )
            rationale_record = {
                "candidate_id": candidate_id,
                "gate_id": gate.gate_id,
                "rationale": _gate_rationale(raw, gate.gate_id),
                "retrieved_source_count": successful_status_sources,
                "schema_version": 1,
                "type": "ProofGraphTournamentEligibilityRationale@1",
            }
            rationale_digest = _payload_write(canonical_json_bytes(rationale_record))
            uncertainty_codes: tuple[str, ...] = ()
            outcome = EligibilityGateOutcome.SATISFIED
            if gate.gate_id == "primary-authoritative-status-basis" and raw["launch_recheck"]:
                uncertainty_codes = (
                    "launch-status-recheck-required",
                    f"status-confidence-{raw['status_confidence']}",
                )
                if candidate_id in INFERRED_EXACT_STATUS_CANDIDATES:
                    uncertainty_codes = (
                        *uncertainty_codes,
                        "exact-slice-status-inferred",
                    )
                if successful_status_sources == 0:
                    outcome = EligibilityGateOutcome.UNCERTAIN
                    uncertainty_codes = (*uncertainty_codes, "source-retrieval-unavailable")
            gate_assessments.append(
                EligibilityGateAssessment(
                    gate_id=gate.gate_id,
                    outcome=outcome,
                    evidence_digests=tuple(
                        sorted(item.evidence_digest for item in evidence_items)
                    ),
                    rationale_payload_digest=rationale_digest,
                    uncertainty_codes=tuple(sorted(uncertainty_codes)),
                )
            )
        declared_uncertainties = (
            ("calibration-control", "prior-project-exposure")
            if entry_class is TournamentEntryClass.CONTROL
            else (
                "launch-status-recheck-required",
                f"status-confidence-{raw['status_confidence']}",
            )
        )
        if candidate_id in INFERRED_EXACT_STATUS_CANDIDATES:
            declared_uncertainties = (
                *declared_uncertainties,
                "exact-slice-status-inferred",
            )
        dossier = ProblemCandidateDossier(
            candidate_id=candidate_id,
            title=raw["title"],
            entry_class=entry_class,
            statement_payload_digest=statement_digest,
            domain_tags=tuple(sorted(raw["tags"])),
            evidence_items=tuple(evidence_items),
            eligibility_assessments=tuple(gate_assessments),
            declared_uncertainty_codes=tuple(sorted(declared_uncertainties)),
        ).with_digest()
        dossiers.append(dossier)
        _canonical_write(ROOT / "dossiers" / f"{candidate_id}.json", dossier.to_dict())

    slots: list[TournamentEvaluatorSlot] = []
    evaluator_profiles: list[dict[str, Any]] = []
    for profile in sorted(EVALUATOR_PROFILES, key=lambda item: item["slot_id"]):
        profile_record = {
            "fixed_budget": {
                "model": MODEL_ID,
                "network": "disabled-after-evidence-freeze",
                "output_schema": "ProofGraphTournamentGlobalScorecard@1",
            },
            "role": profile["role"],
            "schema_version": 1,
            "slot_id": profile["slot_id"],
            "type": "ProofGraphTournamentEvaluatorProfile@1",
        }
        profile_payload = canonical_json_bytes(profile_record)
        profile_digest = _payload_write(profile_payload)
        identity_record = {
            "independence_group": profile["independence_group"],
            "model": MODEL_ID,
            "schema_version": 1,
            "slot_id": profile["slot_id"],
            "type": "ProofGraphTournamentEvaluatorIdentity@1",
        }
        identity_digest = _payload_write(canonical_json_bytes(identity_record))
        slot = TournamentEvaluatorSlot(
            slot_id=profile["slot_id"],
            evaluator_kind=TournamentEvaluatorKind.MODEL,
            evaluator_identity_digest=identity_digest,
            evaluator_profile_digest=profile_digest,
            independence_group=profile["independence_group"],
        ).with_digest()
        slots.append(slot)
        evaluator_profiles.append({**profile_record, "slot": slot.to_dict()})
    slots_tuple = tuple(slots)

    brackets: dict[str, Any] = {}
    for entry_class in TournamentEntryClass:
        bracket_dossiers = tuple(
            item for item in dossiers if item.entry_class is entry_class
        )
        spec = make_problem_tournament_spec(
            tournament_id=f"proofgraph-target-{entry_class.value}-2026-08-29-v1",
            rubric=selected_rubric,
            dossiers=bracket_dossiers,
            evaluator_slots=slots_tuple,
        )
        pairings = build_round_robin_pairings(spec, bracket_dossiers)
        tasks = build_tournament_tasks(spec, selected_rubric, pairings)
        brackets[entry_class.value] = {
            "pairings": [item.to_dict() for item in pairings],
            "spec": spec.to_dict(),
            "tasks": [item.to_dict() for item in tasks],
        }
        _canonical_write(
            ROOT / "prepared" / f"{entry_class.value}-bracket.json",
            brackets[entry_class.value],
        )

    evidence_ledger.sort(
        key=lambda item: (item["candidate_id"], item["evidence_index"])
    )
    _canonical_write(ROOT / "evidence-ledger.json", {
        "cutoff_date": CUTOFF,
        "entries": evidence_ledger,
        "schema_version": 1,
        "type": "ProofGraphTournamentEvidenceLedger@1",
    })
    _canonical_write(ROOT / "exclusions.json", {
        "cutoff_date": CUTOFF,
        "entries": list(EXCLUSIONS),
        "schema_version": 1,
        "type": "ProofGraphTournamentExclusionLedger@1",
    })
    packet = {
        "candidate_dossiers": [
            item.to_dict() for item in sorted(dossiers, key=lambda value: value.candidate_id)
        ],
        "cutoff_date": CUTOFF,
        "evaluation_instruction": (
            "Estimate expected validated reusable progress per fixed budget, not prestige or mathematical truth. "
            "Use only the frozen evidence and research synopses. Score every criterion 0..100; confidence is 0..10000; "
            "preserve concrete uncertainty codes and a concise rationale. Controls calibrate the scale but are never in prospective standings."
        ),
        "evaluator_profiles": evaluator_profiles,
        "research_synopses": [
            research_synopses[key] for key in sorted(research_synopses)
        ],
        "rubric": selected_rubric.to_dict(),
        "schema_version": 1,
        "type": "ProofGraphTournamentEvaluatorPacket@1",
    }
    _canonical_write(ROOT / "prepared" / "evaluator-packet.json", packet)
    return selected_rubric, tuple(dossiers), slots_tuple, brackets


def _load_scorecards(
    slots: tuple[TournamentEvaluatorSlot, ...],
    dossiers: tuple[ProblemCandidateDossier, ...],
    selected_rubric: ProblemTournamentRubric,
) -> dict[str, dict[str, Any]]:
    expected_candidates = {item.candidate_id for item in dossiers}
    expected_criteria = {item.criterion_id for item in selected_rubric.criteria}
    scorecards: dict[str, dict[str, Any]] = {}
    for slot in slots:
        path = ROOT / "scorecards" / f"{slot.slot_id}.json"
        try:
            payload = path.read_bytes()
            raw = json.loads(payload)
        except (OSError, ValueError) as exc:
            raise ValueError(f"missing or invalid scorecard {path}") from exc
        if canonical_json_bytes(raw) != payload:
            raise ValueError(f"scorecard is not canonical JSON: {path}")
        if raw.get("slot_id") != slot.slot_id:
            raise ValueError(f"scorecard slot mismatch: {path}")
        candidates = raw.get("candidates")
        if type(candidates) is not list or {
            item.get("candidate_id") for item in candidates if type(item) is dict
        } != expected_candidates:
            raise ValueError(f"scorecard candidate coverage mismatch: {path}")
        for candidate in candidates:
            criteria = candidate.get("criteria")
            if type(criteria) is not list or {
                item.get("criterion_id") for item in criteria if type(item) is dict
            } != expected_criteria:
                raise ValueError(f"scorecard criterion coverage mismatch: {path}")
            for item in criteria:
                score = item.get("score")
                confidence = item.get("confidence_basis_points")
                uncertainties = item.get("uncertainty_codes")
                rationale = item.get("rationale")
                if type(score) is not int or not 0 <= score <= 100:
                    raise ValueError(f"score outside 0..100: {path}")
                if type(confidence) is not int or not 0 <= confidence <= 10_000:
                    raise ValueError(f"confidence outside 0..10000: {path}")
                if (
                    type(uncertainties) is not list
                    or uncertainties != sorted(set(uncertainties))
                    or (confidence < 10_000 and not uncertainties)
                ):
                    raise ValueError(f"invalid uncertainty inventory: {path}")
                if type(rationale) is not str or not rationale.strip():
                    raise ValueError(f"missing score rationale: {path}")
        scorecards[slot.slot_id] = raw
    return scorecards


def _ballots_for_bracket(
    *,
    selected_rubric: ProblemTournamentRubric,
    dossiers: tuple[ProblemCandidateDossier, ...],
    slots: tuple[TournamentEvaluatorSlot, ...],
    bracket: dict[str, Any],
    scorecards: dict[str, dict[str, Any]],
) -> tuple[ProblemFeasibilityBallot, ...]:
    from proofgraph_research.problem_tournament import (
        ProblemTournamentSpec,
        TournamentEvaluationTask,
        TournamentPairing,
    )

    spec = ProblemTournamentSpec.from_dict(bracket["spec"])
    pairings = tuple(TournamentPairing.from_dict(item) for item in bracket["pairings"])
    tasks = tuple(TournamentEvaluationTask.from_dict(item) for item in bracket["tasks"])
    pairing_by_digest = {item.pairing_digest: item for item in pairings}
    dossier_by_digest = {item.dossier_digest: item for item in dossiers}
    slot_by_digest = {item.slot_digest: item for item in slots}
    ballots: list[ProblemFeasibilityBallot] = []
    for task in tasks:
        pairing = pairing_by_digest[task.pairing_digest]
        left = dossier_by_digest[pairing.left_dossier_digest]
        right = dossier_by_digest[pairing.right_dossier_digest]
        slot = slot_by_digest[task.evaluator_slot_digest]
        scorecard = scorecards[slot.slot_id]
        scorecard_payload = canonical_json_bytes(scorecard)
        scorecard_digest = sha256_digest(scorecard_payload)
        by_candidate = {
            item["candidate_id"]: {
                criterion["criterion_id"]: criterion
                for criterion in item["criteria"]
            }
            for item in scorecard["candidates"]
        }
        assessments: list[CriterionAssessment] = []
        for criterion in selected_rubric.criteria:
            left_score = by_candidate[left.candidate_id][criterion.criterion_id]
            right_score = by_candidate[right.candidate_id][criterion.criterion_id]
            if left_score["score"] > right_score["score"]:
                preference = CriterionPreference.LEFT
            elif right_score["score"] > left_score["score"]:
                preference = CriterionPreference.RIGHT
            else:
                preference = CriterionPreference.TIE
            uncertainties = tuple(
                sorted(
                    {
                        *left_score["uncertainty_codes"],
                        *right_score["uncertainty_codes"],
                    }
                )
            )
            confidence = min(
                left_score["confidence_basis_points"],
                right_score["confidence_basis_points"],
            )
            assessments.append(
                CriterionAssessment(
                    criterion_id=criterion.criterion_id,
                    preference=preference,
                    left_score=left_score["score"],
                    right_score=right_score["score"],
                    confidence_basis_points=confidence,
                    left_evidence_digests=left.evidence_digests,
                    right_evidence_digests=right.evidence_digests,
                    uncertainty_codes=uncertainties,
                    rationale_payload_digest=scorecard_digest,
                )
            )
        limitations = tuple(sorted(set(scorecard["global_limitation_codes"])))
        ballots.append(
            ProblemFeasibilityBallot(
                tournament_digest=task.tournament_digest,
                task_digest=task.task_digest,
                pairing_digest=task.pairing_digest,
                rubric_digest=task.rubric_digest,
                left_dossier_digest=task.left_dossier_digest,
                right_dossier_digest=task.right_dossier_digest,
                evaluator_slot_digest=task.evaluator_slot_digest,
                evaluator_identity_digest=slot.evaluator_identity_digest,
                evaluator_kind=slot.evaluator_kind,
                assessments=tuple(assessments),
                declared_limitation_codes=limitations,
            ).with_digest()
        )
    return tuple(ballots)


def finalize() -> None:
    selected_rubric, dossiers, slots, brackets = prepare()
    scorecards = _load_scorecards(slots, dossiers, selected_rubric)
    output_root = ROOT / "results"
    if output_root.exists():
        shutil.rmtree(output_root)
    output_root.mkdir(parents=True)
    manifest_brackets: dict[str, Any] = {}
    for entry_class in TournamentEntryClass:
        bracket_dossiers = tuple(
            item for item in dossiers if item.entry_class is entry_class
        )
        bracket = brackets[entry_class.value]
        ballots = _ballots_for_bracket(
            selected_rubric=selected_rubric,
            dossiers=bracket_dossiers,
            slots=slots,
            bracket=bracket,
            scorecards=scorecards,
        )
        from proofgraph_research.problem_tournament import ProblemTournamentSpec

        spec = ProblemTournamentSpec.from_dict(bracket["spec"])
        run = score_problem_tournament(
            spec,
            selected_rubric,
            bracket_dossiers,
            ballots,
        )
        aggregate = {
            "ballots": [item.to_dict() for item in run.ballots],
            "match_results": [item.to_dict() for item in run.match_results],
            "pairings": [item.to_dict() for item in run.pairings],
            "report": run.report.to_dict(),
            "schema_version": 1,
            "spec": run.spec.to_dict(),
            "tasks": [item.to_dict() for item in run.tasks],
            "type": "ProofGraphTournamentBracketRun@1",
        }
        aggregate_payload = _canonical_write(
            output_root / f"{entry_class.value}-run.json",
            aggregate,
        )
        standings = {
            "entry_class": entry_class.value,
            "report_digest": run.report.report_digest,
            "schema_version": 1,
            "standings": [item.to_dict() for item in run.report.standings],
            "type": "ProofGraphTournamentStandings@1",
        }
        standings_payload = _canonical_write(
            output_root / f"{entry_class.value}-standings.json",
            standings,
        )
        manifest_brackets[entry_class.value] = {
            "bracket_run_payload_digest": sha256_digest(aggregate_payload),
            "report_digest": run.report.report_digest,
            "standings_payload_digest": sha256_digest(standings_payload),
            "tournament_digest": run.spec.tournament_digest,
        }
    scorecard_digests = {
        key: sha256_digest(canonical_json_bytes(value))
        for key, value in sorted(scorecards.items())
    }
    manifest = {
        "brackets": manifest_brackets,
        "cutoff_date": CUTOFF,
        "evaluator_packet_payload_digest": sha256_digest(
            (ROOT / "prepared" / "evaluator-packet.json").read_bytes()
        ),
        "evidence_ledger_payload_digest": sha256_digest(
            (ROOT / "evidence-ledger.json").read_bytes()
        ),
        "exclusions_payload_digest": sha256_digest(
            (ROOT / "exclusions.json").read_bytes()
        ),
        "source_retrieval_ledger_payload_digest": sha256_digest(
            (ROOT / "source-retrieval-ledger.json").read_bytes()
        ),
        "rubric_digest": selected_rubric.rubric_digest,
        "schema_version": 1,
        "scorecard_schema_payload_digest": sha256_digest(
            (ROOT / "scorecard.schema.json").read_bytes()
        ),
        "scorecard_payload_digests": scorecard_digests,
        "type": "ProofGraphTargetTournamentManifest@1",
    }
    _canonical_write(ROOT / "result-manifest.json", manifest)


def import_scorecards(raw_directory: Path) -> None:
    destination = ROOT / "scorecards"
    destination.mkdir(parents=True, exist_ok=True)
    expected_slots = {item["slot_id"] for item in EVALUATOR_PROFILES}
    for slot_id in sorted(expected_slots):
        source_path = raw_directory / f"{slot_id}.json"
        try:
            value = json.loads(source_path.read_bytes())
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot decode raw scorecard {source_path}") from exc
        if value.get("slot_id") != slot_id:
            raise ValueError(f"raw scorecard names another slot: {source_path}")
        _canonical_write(destination / f"{slot_id}.json", value)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("prepare", "import-scorecards", "finalize"))
    parser.add_argument("--raw-directory", type=Path)
    args = parser.parse_args()
    if args.mode == "prepare":
        prepare()
    elif args.mode == "import-scorecards":
        if args.raw_directory is None:
            parser.error("import-scorecards requires --raw-directory")
        import_scorecards(args.raw_directory)
    else:
        finalize()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
