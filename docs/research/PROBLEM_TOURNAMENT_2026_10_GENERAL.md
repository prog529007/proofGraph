# proofGraph problem tournament 2: general problems, October 2026

## 2026-10-06 follow-up: the next discovery benchmarks

This recommendation supersedes the old shortlist **for the new objective**:
evaluate adaptive exploration of a broad mathematical statement, not completion of
an operator-chosen finite construction. The original tournament and scores remain
below. This is a literature-informed selection, not a newly executed tournament or
a probability of solving a conjecture in a day. No new campaign has been launched.

Run these in order: **Fan–Raspaud, linear arboricity, then general Tuza**. If resources
cover only one paired experiment, choose Fan–Raspaud; if two, add linear arboricity.
A 24-hour campaign seeks a meaningful advance. A full solution is an ambitious
possible outcome, not the expected deliverable.

### 1. Fan–Raspaud: three perfect matchings

**Root:** Every finite simple bridgeless cubic graph has three perfect matchings
whose triple intersection is empty. They need not be pairwise disjoint. There is
no graph-order bound or prescribed list of configurations to eliminate.

This is my strongest fit: a concise root, elementary finite witnesses, and room
for structural lemmas, matching constructions, counterexample searches and criticism
to inform one another. A useful outcome could be a new extension theorem with all
boundary hypotheses stated, or a new infinite graph class. These are evaluation
examples, **not a decomposition to supply in advance**. Small-graph experiments
alone do not prove the root or an unbounded family.

[Mazzuoccolo–Zerafa](https://arxiv.org/abs/1811.08363) state this exact conjecture
and an equivalent formulation. Their oddness-at-most-four result concerns a
*weaker* two-matching assertion, not Fan–Raspaud itself. A
[July 2026 paper](https://arxiv.org/abs/2607.29511) still studies Fan–Raspaud as a
conjecture, relating finite and infinite versions. No general resolution was found
in the October 6 search; repeat this status check at freeze.

Check finite witnesses by verifying the input class, each perfect matching, and
empty triple intersection. A claimed counterexample needs exact unsatisfiability
evidence for a checked encoding, not a search timeout. General lemmas need complete
proofs and independent mathematical review or formal verification.

### 2. Linear arboricity: partition edges into path forests

**Root:** Every finite simple graph G of maximum degree Delta has an edge partition
into at most ceil((Delta + 1)/2) linear forests. A linear forest is acyclic with
maximum degree at most two. Isolated vertices are allowed; neither graph order
nor Delta is fixed in the root.

This tests reusable decomposition, extension and cycle-breaking arguments rather
than a single finite construction. Distinguish producing a decomposition for one
graph from proving a method works on an unbounded family. The major risk is
rediscovering known degree or degeneracy cases.

An [October 1, 2026 paper](https://arxiv.org/abs/2610.02065) states the conjecture
and proves finite/infinite equivalence, not a general solution.
[Low-degeneracy results](https://arxiv.org/abs/2007.06066) already cover 3-degenerate
graphs; [July 2026 work](https://arxiv.org/abs/2607.14881) addresses random graphs.
Typical-case conclusions must not become claims about all graphs. Supply this
status information equally to both arms without prescribing their next lemma.
Check finite witnesses by edge coverage, disjointness, degree bounds and acyclicity.

### 3. Tuza: triangle edge packing versus covering

**Root:** Every finite simple graph G satisfies tau(G) <= 2 nu(G), where nu is the
maximum number of pairwise edge-disjoint triangles and tau is the minimum number
of **edges** meeting every triangle. Do not substitute vertex covers or fix a
maximum degree in the root.

This adds packing/covering and extremal reasoning, with opportunities for new
universal bounds, infinite classes or structural reductions. It has the largest
prior-exposure risk: ProofGraph has already explored this family. Treat it as a
fresh campaign on a previously encountered family, not an unseen held-out task;
do not silently give one arm earlier ProofGraph findings.

A [September preprint](https://arxiv.org/abs/2609.13831) reports a universal 165/59
bound, below 2.8, and a Lean repository. An [August preprint](https://arxiv.org/abs/2608.06538)
claims the conjecture for maximum degree at most seven using a machine-checked
certificate catalogue. These are reported results, not independently reverified
here. Reproducing degree seven or beating only an obsolete bound is not novelty.
A packing P and triangle-edge cover C with |C| <= 2|P| certify the inequality for
one graph even without proving P optimal. Refutation needs certified bounds on
the actual optima, not just a bad cover.

### Comparison and selection discipline

- Give both arms the same root, definitions, initial literature, tools, internet
  policy, model/reasoning profile and 24-hour clock. Let them choose subproblems;
  do not hand the adaptive arm a proof DAG.
- Compare four adaptive researchers with one persistent single-stream researcher.
  The control is a checkpointed ProofGraph harness, **not raw Codex**. Freeze equal
  aggregate local CPU/RAM/storage ceilings after measuring the execution host.
  Accumulation and synthesis consume the same clock and count toward model use.
- This measures wall-clock systems performance with **measured, not equalized,
  model inference**. It cannot isolate coordination from extra model parallelism
  or establish equal-token efficiency. Later four-independent-stream and
  shared-notebook arms are needed for those claims.
- Review de-duplicated claims blind to arm where practical. Separate independently
  verified full solutions, new general lemmas/infinite classes, finite evidence,
  incomplete arguments and known-result reproduction. Record correctness and
  novelty separately. Count distinct advances, not nodes or restatements. Packet
  validity is not mathematical validity. Explain why a negative lemma matters
  rather than assigning arbitrary points.
- Preregister this order and retain unsuccessful trials. If a target is resolved
  externally before launch, document the replacement reason. Do not switch because
  adaptive lost a pilot on that scored target.

Before paid discovery, complete the
[reliability qualification](../PROOF_EXPERIMENTS.md#2026-10-06-long-run-reliability-changes),
freeze the new source and common literature, and arrange independent review of
general claims. The [general-discovery package](../../benchmarks/general_discovery_2026_10_06/README.md)
now includes tested finite-witness checkers and executable paired plans pinned
to Astra/xhigh; each future execution host still needs live qualification.
Stahl's narrow automatic grader is not an appropriate grader for these conjectures.

## Historical tournament (2026-10-03)

Status cutoff: 2026-10-03. Repository: `/Users/akaashrp/Documents/proofGraph`, read only. The inventory was taken at `6f97ddd`; the three commits after the first report's snapshot `14a3719` touch only `Makefile`, `docs/DEVELOPMENT_CHECKS.md` and `tools/provision_linux_worker.sh`. During this session `main` moved to `f44fd64` (merges of usage-limit, model-profile and local-CI work: runtime code, tests, two benchmark builders and `docs/RUNNING_PROOFGRAPH.md`). It adds no problem directories or campaigns, so the exclusion list is unchanged. Companion files: the first tournament (`proofgraph-problem-tournament-2026-10.md`, `.json`) and this report's machine-readable record (`proofgraph-problem-tournament-2026-10-general.json`).

## Outcome

The pool holds 97 records: 78 general problems (full conjectures, infinite classes, general bounds) and the first tournament's 19 leading specific subcases. 45 general records were disqualified; 33 general problems and the 19 specific subcases were scored on one nine-criterion metric frozen before any general candidate was gathered. Four scorecards (builder plus three role-isolated reviewers) agree closely (Spearman 0.90-0.94).

**Answer: one general problem is wise to attempt now, and three more are credible substitutes.**

- **Stahl's conjecture for k=4** ranked 5th of 52 (consensus 82.9) and 5th in the round robin. It was in the top 12 in all 2,000 weight perturbations and in the top 8 under every profile tested, including three post-hoc ones. It is general in the same sense as Keller's conjecture in dimension 7: van den Heuvel and Xu ([arXiv:2407.05730](https://arxiv.org/abs/2407.05730), 2025) reduce "all n, all multiplicities" to 29 single computations, chi_45(K(n,4)) = 12n-6 for 11 <= n <= 39. The realistic outcome is the first few n, not the whole theorem.
- **Wegner's square-colouring problem for planar Delta=4** (rank 11), **the Feder-Subi colour-change constant** (rank 13) and **Earth-Moon for biplanar graphs with alpha <= 3** (rank 14) sit just below the cut. Each lost to the best specific cells on route maturity, Lean cost, or a race with the group that named the next step, and each is blocked by the two-per-subarea cap.
- No famous conjecture in full is a wise target. Where one had a concrete checkable intermediate (Hadwiger t=7 and alpha=2, Erdős-Hajnal for six-vertex graphs, the union-closed constant), the intermediate was scored or disqualified on its own merits.

Final shortlist (frozen rule: round-robin standing, at most two per subarea):

| Rank | Problem | Kind | Subarea | Consensus | RR points | Top-12 freq |
|---:|---|---|---|---:|---:|---:|
| 1 | Small Erdős-Rado sunflower numbers f(4,3), f(3,4) (`sunflower-small-f43`) | specific | Extremal set theory | 85.6 | 43 | 1.000 |
| 2 | Oberwolfach problem for order 61 (`oberwolfach-61`) | specific | Designs, codes and finite geometry | 85.4 | 43 | 1.000 |
| 3 | Small bipartite Ramsey cells R(K_{s,t},K_{u,v}) (`ramsey-codegree-bipartite-cells`) | specific | Ramsey and related | 83.9 | 39 | 1.000 |
| 4 | Gap-one covering numbers C(v,k,t), v<=16 (`covering-designs-gap1`) | specific | Designs, codes and finite geometry | 83.8 | 36 | 1.000 |
| 5 | Stahl's conjecture for k=4 (all n), first instance chi_45(K(11,4)) (`stahl-k4`) | general | Graph coloring | 82.9 | 31 | 1.000 |
| 6 | Hypergraph Ramsey number R(K4^-, K5; 3) (`ramsey-3unif-k4minus-k5`) | specific | Ramsey and related | 80.7 | 31 | 1.000 |
| 7 | Smallest k-chromatic graphs of girth g: n_6(4), n_5(5), n_7(4) (`kchrom-girth-table`) | specific | Graph coloring | 82.1 | 25 | 1.000 |
| 8 | Small Turán numbers ex(n;C4), ex(n;{C3,C4}) and siblings (`turan-small-cycle-families`) | specific | Extremal graph theory and cages | 79.4 | 19 | 0.993 |
| 9 | Maximum C4-free subgraph of Q_7 (Erdős #86) (`hypercube-c4free-q7`) | specific | Extremal graph theory and cages | 76.5 | 3 | 0.028 |

Ranks 1-2 tied on points and drew their match. Ranks 5-6 also tied on points; the cumulative score difference separates them. Rank 9 enters only because the cap blocks seven stronger candidates; it is the first to cut. The strongest blocked candidates are R(B_4,B_7)-type book cells (specific) and Wegner Delta=4 (general); details are in Section 9.

## 1. Metric (frozen 2026-10-03T08:20Z, before any general candidate was gathered or scored)

### 1.1 Why a new metric

The first tournament's metric rewarded exact-computation amenability (C2) and a gradient of exact cells (C4, C5). Those reward finite cells by construction. A general problem can be a good target only if there is a credible route to progress whose intermediate products are checkable, so this metric scores the route itself (G1), the granularity of checkable intermediate results (G2) and the risk that the work ends as prose (G6) separately, and it scores value (G7) on the first substantive milestone rather than on the full conjecture. Each criterion is defined on the campaign target as stated (a full conjecture, an infinite class, a general bound, or a specific cell), with anchors written so that a finite cell typically scores high on G1, G3 and G5 and lower on G7, and a general target the reverse.

### 1.2 Criteria and weights

Each card scores each criterion 0-5; weighted score = sum(score/5 * weight), out of 100.

| ID | Criterion | Weight | 5 | 3 | 0 |
|---|---|---:|---|---|---|
| G1 | Credible route to verifiable progress on the stated target | 20 | A named mechanism (finite reduction with known bound; discharging plus computer-checked reducibility; per-parameter finite reduction; certificate-producing bound; witness search with exact checker) has worked on this problem or an immediate neighbour, and the next step is plausibly within 10^3-10^4 core-hours plus agent effort | Mechanism exists but its next step is untested at this size or needs one unproven idea | Only unbounded search or expert prose |
| G2 | Granularity of checkable partial results | 14 | Ten or more intermediate artifacts, each checkable and worth recording | A few meaningful checkable milestones | All-or-nothing |
| G3 | Independent checkability of outputs | 10 | Positive outputs have polynomial-time checkers; negative outputs have DRAT/LRAT, exact rational certificates, or Lean proofs | Positive side checkable, negative side needs trusted enumeration | Expert reading only |
| G4 | Lean formalizability of the target and key lemmas | 8 | Definitions in Mathlib or one page away; certificate-to-theorem bridge plausible | Statement formalizable, lemmas need new infrastructure (planar embeddings, eigenvalues, measure) | Needs major new theory |
| G5 | Computational leverage | 10 | SAT/ILP/exhaustive search/certificates are the main engine of progress | Computation finds witnesses or checks cases; the core step is reasoning | Computation irrelevant |
| G6 | Prose risk (inverted) | 10 | Almost every useful agent output is a certificate or formal lemma | Mixed: class proofs are human-style but short enough to formalize | Progress would be long informal arguments |
| G7 | Value and novelty of the first substantive milestone | 10 | A new infinite class for a named conjecture, a new general bound, or a counterexample to a named conjecture | A survey-table cell or a cited range extension | No standalone value |
| G8 | Openness verified with dates | 6 | Primary source dated 2025-2026 states open and a 2026 sweep finds no resolution or claim | Open per older primary source, no contrary evidence | Unverified |
| G9 | Paper-protocol fit | 12 | Ten or more graded exact obligations with executable acceptance; first milestone in hours to days; comparable arms; low race and contamination risk | Some of these hold | One obligation, multi-week horizon, or an active race |

### 1.3 Disqualifiers (before scoring)

| ID | Disqualifier |
|---|---|
| D1 | Resolved as of 2026-10-03 (target or exact first target). |
| D2 | Pending, unassessed proof or disproof claim (quarantine). |
| D3 | proofGraph exclusion: resolved, completed or in use per the first report's Section 2, including other slices of the same parent conjecture (graceful/harmonious trees and Ringel; Tuza; Hajós; total colouring; SSNC; cubic 3-decomposition; doubly saturated Ramsey graphs, R(3,t), R(4,k)). |
| D4 | Grand challenge with no concrete checkable intermediate target. If a target can be named, the target becomes the candidate. |
| D5 | No route: only unbounded search, or the statement is proved for large parameters with an inexplicit threshold so that only finite ranges (specific subcases) remain workable. |
| D6 | Computational wall with no intermediate milestone. |
| D7 | Unverifiable status (may be scored, cannot be a finalist). |
| D8 | Uncheckable outputs: progress would be asymptotic analysis or prose with no certificate format. |

Application rule for D8, fixed before scoring: D8 applies when the realistic next result is a long structural argument in a domain with no certificate format and no Lean infrastructure (flows, minors, snarks, reconstruction, colouring of general degree-bounded graphs). Candidates whose next class result is short and elementary (Ryser, Černý, burning, antimagic, Graham-Häggkvist) or has any computational route were scored, so the metric, not a gate, decides them.

### 1.4 Route classes used to describe general candidates

| Class | Meaning |
|---|---|
| R1 | Per-parameter finite reduction: a published theorem reduces the general statement (for one parameter value, or a general bound) to finitely many computable cases |
| R2 | Discharging plus checkable reducibility (Four Colour Theorem template), or an unavoidable set of reducible configurations |
| R3 | Exhaustive search that proves the statement for an infinite class (search terminates on every branch) |
| R4 | Certificate-producing general bound (exact flag-algebra SDP, rational LP dual on a finite configuration) |
| R5 | Witness or counterexample search with an exact checker (no bound on the search) |
| R6 | Short human class proofs that are realistic to formalize in Lean; computation only tests lemmas |

### 1.5 Procedure

1. Apply D1-D8 to the general pool. The 19 carried specifics already passed the first tournament's equivalent gates and were re-checked there on 2026-10-03.
2. Score all survivors on G1-G9 with four cards: the builder's (written first) and three reviewers who saw only a frozen packet of dossiers, with no web access and no builder scores: structure and value; systems, checkers and tractability; skeptic on status, race and prose risk. Consensus is the per-criterion mean. The carried specifics were rescored because the criteria changed; their dossiers were reused unchanged.
3. Top 16 by consensus: full round robin (120 pairings) under three profiles: `base`; `discovery` (G1, G7, G8 doubled); `verification` (G3, G4, G6, G9 doubled), each renormalized to 100. A profile is a draw when the margin is at most 1.5; the match goes to the side winning more profiles; win 3, draw 1; ties broken by cumulative base difference.
4. Seeded single-elimination bracket on the same 16.
5. Weight perturbation: independent uniform factors in [0.7, 1.3], 2,000 trials, seed 20261004.
6. Re-verify finalists. Select 8-12 by round-robin standing with at most two per subarea, and no quota for general or specific problems.

## 2. Repository inventory and exclusions

The first report's inventory (its Section 2) still holds: the commits since `14a3719` (through `f44fd64`) change tooling, runtime code, tests and benchmark builders, not problems or campaigns. Excluded as resolved, completed or historical: the C5, R(3,3), PHP(5,4) and GF(2) calibrations, the exact graceful-spider and Hoffmann-Ostenhof batches, the doubly saturated Ramsey work ([arXiv:2608.06440](https://arxiv.org/abs/2608.06440)) and the SSNC project. In use, and therefore excluded together with other slices of the same conjecture: total colouring, Tuza, Hajós, the graceful tree conjecture (and Ringel), Hoffmann-Ostenhof, SSNC. Graham-Häggkvist was checked against this rule. Its link to Ringel is the special case G = K_{2m+1}, and labeling search transfers only to complete graphs and circulants, so it was kept in the pool.

## 3. Sources and method

- Problem lists: [erdosproblems.com](https://www.erdosproblems.com) problem pages and forum (status read 2026-10-03), [FrontierMath Open Problems](https://epoch.ai/frontiermath/open-problems) (Earth-Moon, thrackles, sensitivity versus degree, Hadamard), the [Open Problem Garden](http://www.openproblemgarden.org/category/graph_theory), [West's pages](https://dwest.web.illinois.edu/openp/), [ProofAtlas collaborations](https://www.proofatlas.ai/collaboration/) (for race risk), and the teorth optimization-constants list.
- Surveys and tables: Radziszowski's [DS1 revision 18](https://www.cs.rit.edu/~spr/ElJC/ejcram18.pdf) (2026-04-24); Volkov's Černý list ([arXiv:2508.15655](https://arxiv.org/abs/2508.15655)); Costa-Luu-Wood-Yip on Hadwiger for alpha=2 ([arXiv:2512.17114](https://arxiv.org/abs/2512.17114)); Zhu's Hedetniemi survey ([arXiv:2502.16078](https://arxiv.org/abs/2502.16078)); Hebdige-Král' on cyclic colouring ([arXiv:1501.06624](https://arxiv.org/abs/1501.06624)); Balogh-Clemen-Lidický on flag algebras ([arXiv:2108.10406](https://arxiv.org/abs/2108.10406)); the MOLS table of Miller-Abel-Valkov-Fraser ([Symmetry 16 (2024) 1678](https://doi.org/10.3390/sym16121678)); Jooken's computer-assisted graph theory survey ([arXiv:2508.20825](https://arxiv.org/abs/2508.20825)).
- Computer-assisted-proof templates: Keller 7, Schur 5, Boolean Pythagorean triples ([arXiv:1605.00723](https://arxiv.org/abs/1605.00723)), empty hexagon, and the 2025-2026 SAT/SMS/Lean pipelines (Szeider's Earth-Moon paper [arXiv:2609.28102](https://arxiv.org/abs/2609.28102); Kirchweger-Peitl-Subercaseaux-Szeider [arXiv:2511.08386](https://arxiv.org/abs/2511.08386); the Lean flag-algebra library [arXiv:2607.23500](https://arxiv.org/abs/2607.23500) and tetrahedron bound [arXiv:2609.27495](https://arxiv.org/abs/2609.27495); automatic discharging [arXiv:2204.05791](https://arxiv.org/abs/2204.05791); two unreviewed Lean 4 ports of the Four Colour Theorem from September 2026, [corun1024/4ct](https://github.com/corun1024/4ct) and [RBarish-UTokyo/FourColorTheorem-Lean4](https://github.com/RBarish-UTokyo/FourColorTheorem-Lean4)).
- Primary papers: each dossier cites what it relies on; arXiv identifiers link to abstract pages.

Method. Seven research sub-agents ran in parallel: planar and Four-Colour-style colouring; per-parameter finite reductions and design spectra; certificate-backed general bounds; structural class targets; assorted conjectures; a source sweep for missed candidates; and an independent re-verification of the first report's resolutions. The builder then spot-checked primary sources for the likeliest finalists (Wegner 12 in [arXiv:2604.01126](https://arxiv.org/abs/2604.01126); P_{4,5,6} open in [arXiv:2511.12914](https://arxiv.org/abs/2511.12914); alpha=2 Hadwiger in [arXiv:2512.17114](https://arxiv.org/abs/2512.17114); the Barnette paper and its 2026-06-17 bug-fix commit; the MMS per-k finite reduction stated in the abstract of [arXiv:1302.3636](https://arxiv.org/abs/1302.3636); P13-free Erdős-Gyárfás; the k=4 instance list in the Stahl paper's text; no Stahl follow-up on arXiv). The arXiv API rate-limited every agent for part of the session (HTTP 429); they fell back to abstract and listing pages. A dossier marked `verified` rests on a 2025-2026 primary source read directly; `partially` means a secondary source, an older primary source, or an absence finding.

## 4. Re-verification of the first report's mid-2026 resolutions

Each claim was re-checked against primary sources. Eight needed corrections and one did not hold up. Nothing was refuted.

| # | First report's claim | Verdict | What the sources say |
|---:|---|---|---|
| 1 | Cycle double cover proved (OpenAI model, July 2026) | confirmed | GPT-5.6 Sol Ultra proof PDF (2026-07-10); expositions Geelen [arXiv:2607.15399](https://arxiv.org/abs/2607.15399) and Oum [arXiv:2607.16356](https://arxiv.org/abs/2607.16356); a Lean repository github.com/openai/cdc-lean exists. Upgraded from D2 to D1 here. [src](https://cdn.openai.com/pdf/04d1d1e4-bc75-476a-97cf-49055cd98d31/cdc_proof.pdf), [src](https://arxiv.org/abs/2607.15399) |
| 2 | Petersen colouring conjecture disproved | confirmed with corrections | 68-vertex example announced on X (July 2026); two 112-vertex examples by Putman ([arXiv:2608.10012](https://arxiv.org/abs/2608.10012), DRAT certificates); the 52-vertex examples are Goedgebeur et al.'s ([arXiv:2608.10028](https://arxiv.org/abs/2608.10028) v4, 2026-09-30), who also show any counterexample has order >= 40. [src](https://arxiv.org/abs/2608.10028), [src](https://arxiv.org/abs/2608.10012) |
| 3 | List total colouring conjecture disproved 2026-09-29 | confirmed | Noel, [arXiv:2609.38417](https://arxiv.org/abs/2609.38417): cubic graph with total chromatic number 4 and list total chromatic number 5, found by ChatGPT 6 Astra Ultra. Four days old; no independent check yet. [src](https://arxiv.org/abs/2609.38417) |
| 4 | Hadamard order 668 solved about 2026-08-12 | confirmed with corrections | Epoch page: 'Solved (human + AI)'; the puzzle-form release covers all 12 previously unknown admissible orders below 2000. The primary sources name only Alpoge; the other two names come from a secondary source. No arXiv paper. [src](https://epoch.ai/frontiermath/open-problems/hadamard) |
| 5 | Erdős-Sós proved (erdosproblems #548, PROVED (LEAN)) | confirmed | Status change 2026-09-03; human expositions Riordan-Scott [arXiv:2609.15893](https://arxiv.org/abs/2609.15893), Wood [arXiv:2609.17877](https://arxiv.org/abs/2609.17877) and others. [src](https://www.erdosproblems.com/548), [src](https://arxiv.org/abs/2609.15893) |
| 6 | Erdős unit-distance conjecture disproved (May 2026) | confirmed | erdosproblems #90 DISPROVED (LEAN), edited 2026-05-20; human-verified version [arXiv:2605.20695](https://arxiv.org/abs/2605.20695); Sawin [arXiv:2605.20579](https://arxiv.org/abs/2605.20579) (exponent 1.014). [src](https://www.erdosproblems.com/90), [src](https://arxiv.org/abs/2605.20695) |
| 7 | Chvatal's conjecture proved | confirmed | Chang-Liu-Liu [arXiv:2609.19123](https://arxiv.org/abs/2609.19123) (2026-09-16); Ellis-Filmus-Friedgut [arXiv:2609.28404](https://arxiv.org/abs/2609.28404); Keevash [arXiv:2609.23595](https://arxiv.org/abs/2609.23595) proves a stronger form. [src](https://arxiv.org/abs/2609.19123), [src](https://arxiv.org/abs/2609.28404) |
| 8 | Albertson-Berman disproved; minimum counterexample order 29 | confirmed with corrections | First disproof: Jung's AI-assisted 31-vertex triangulation (Zenodo 2026-08-11; [arXiv:2608.17350](https://arxiv.org/abs/2608.17350)) and Makarov's 39-vertex example ([arXiv:2608.13964](https://arxiv.org/abs/2608.13964)). [arXiv:2608.23260](https://arxiv.org/abs/2608.23260) is the follow-up that finds minimum order 29. [src](https://arxiv.org/abs/2608.17350), [src](https://arxiv.org/abs/2608.13964) |
| 9 | Norine's conjecture: Wu-Yang proof claim (path form) | confirmed | [arXiv:2607.19276](https://arxiv.org/abs/2607.19276) (2026-07-21), single version, unrefereed; geodesic form stated open. [src](https://arxiv.org/abs/2607.19276) |
| 10 | Albertson's crossing-number conjecture: proof claims | confirmed with corrections | Sadhu [arXiv:2609.01682](https://arxiv.org/abs/2609.01682) v1 proved r<=26; the all-r claim is v2 (2026-09-13), single author, unrefereed. Cao-Mehat [arXiv:2609.04771](https://arxiv.org/abs/2609.04771) settle r<=29. [src](https://arxiv.org/abs/2609.01682), [src](https://arxiv.org/abs/2609.04771) |
| 11 | Cubic 3-decomposition: Ma proof claim | confirmed | [arXiv:2608.25385](https://arxiv.org/abs/2608.25385) v2 (2026-09-03); no follow-up or refutation found. [src](https://arxiv.org/abs/2608.25385) |
| 12 | Total 1-2 conjecture: Deng-Qiu proof claim | confirmed with corrections | The paper calls it the 1-2 conjecture (Przybylo-Wozniak); eight versions to 2025-10-27; a refereed 2026 paper (Opuscula Math. 46(2)) cites it as a proposed full solution. [src](https://arxiv.org/abs/2506.14253) |
| 13 | Sunflower conjecture: June 2026 proof claim ([arXiv:2606.02667](https://arxiv.org/abs/2606.02667)) | not confirmed | The paper proves the conjecture only for shifted families; there is no full proof claim. The first report's wording was wrong. The conjecture is open. [src](https://arxiv.org/abs/2606.02667) |
| 14 | 1-2-3 conjecture solved (Keusch, JCTB 2024) | confirmed | [arXiv:2303.02611](https://arxiv.org/abs/2303.02611); JCTB 166 (2024). [src](https://arxiv.org/abs/2303.02611) |
| 15 | R(K5,K5-e)=30 and R(K4-e,K7)=28 | confirmed | Angeltveit [arXiv:2602.11459](https://arxiv.org/abs/2602.11459) (2026-02-12); Wesley [arXiv:2606.17021](https://arxiv.org/abs/2606.17021) (2026-06-15); computer-assisted, unrefereed. [src](https://arxiv.org/abs/2602.11459), [src](https://arxiv.org/abs/2606.17021) |

Other corrections to the first report, found while building this pool:

- Wegner's planar Delta=4 problem was disqualified there as unverified ("12 from memory"). [arXiv:2604.01126](https://arxiv.org/abs/2604.01126) (2026-04-01) states that 12 is the current best bound. The bound itself is arXiv-only ([arXiv:2204.05791](https://arxiv.org/abs/2204.05791), v1, 2022), and an August 2026 paper cites 13 instead.
- Conway's thrackle conjecture was disqualified there as unverified. [arXiv:2506.11808](https://arxiv.org/abs/2506.11808) (2025-06-13) states it is open with best bound 1.393n.
- Hedetniemi's conjecture fails for every n >= 4 (Tardif, Combinatorica 2023) and holds for n <= 3. There is no small open case. (This report's own research brief had assumed c=5 open.)
- Brouwer's Laplacian-sum conjecture was proved in June 2026 (Kothari-Tudose, [arXiv:2606.12197](https://arxiv.org/abs/2606.12197)) and has been built on by two groups.
- Odd Hadwiger was disproved in December 2025 ([arXiv:2512.20392](https://arxiv.org/abs/2512.20392)). A 2024 claim proving the graceful tree conjecture via Graham-Häggkvist for K_{n,n} ([arXiv:2409.01981](https://arxiv.org/abs/2409.01981)) was withdrawn on 2026-09-01.

The re-verification sweep also found these resolutions and claims from May to October 2026. They are recorded so that later problem lists exclude them:

| Problem | Claim | Date | Verdict |
|---|---|---|---|
| Erdős–Simonovits r-degenerate conjecture ex(n;H)=O(n^{2-1/r}) (Erdős #146, $500) | Disproved by an internal OpenAI model: a 2-degenerate bipartite H with ex(n;H) >> n^{3/2+c} [src](https://www.erdosproblems.com/146) | 2026-08-06 (OpenAI 'Ten advances', ch.10); erdosproblems 2026-08-31 | confirmed (DISPROVED (LEAN) on erdosproblems) |
| Erdős–Simonovits compactness conjecture (Erdős #180/#575) | Disproved by an internal OpenAI model [src](https://www.erdosproblems.com/575) | 2026-08-06; erdosproblems 2026-08-31 | confirmed (#180 DISPROVED (LEAN)) |
| Multicolour triangle Ramsey R(3;k)^{1/k} (Erdős #183) | Limit is infinite: R(3;k) >= k^{(1/3-o(1))k}, by an internal OpenAI model; exposition by Rob Morris [src](https://www.erdosproblems.com/183) | 2026-08-06; erdosproblems 2026-09-01 | confirmed (SOLVED (LEAN)) |
| Rational exponents conjecture for single bipartite graphs (Erdős–Simonovits, #571) | Proved by GPT-6 Astra [src](https://www.erdosproblems.com/571) | 2026-09-03 | confirmed (PROVED (LEAN)) |
| Erdős distinct subset sums N >> 2^n (#1, $500) | Disproved by GPT-6 Astra (N <= eps*2^n for infinitely many n) [src](https://www.erdosproblems.com/1) | 2026-09-03 | confirmed (DISPROVED (LEAN)) |
| Erdős–Hajnal–Szemerédi: infinite chromatic number, made bipartite by deleting f(n) edges (#74, $500) | Negative answer for f(n) ~ log n/log log n by GPT-6 Astra [src](https://www.erdosproblems.com/74) | 2026-09-03 | confirmed (DISPROVED (LEAN)) |
| Erdős–Gimbel cochromatic vs chromatic number of G(n,1/2) (#625, $1000) | chi - zeta >> n/(log n)^3 a.s., by Petkov + GPT-5.6 [src](https://www.erdosproblems.com/625) | 2026-09-05 | confirmed (SOLVED) |
| Erdős–Hajnal problem: huge chromatic number forces a subgraph of large girth and large chromatic number | Negative (Kohlmeyer–Kruer); the exposition improves the bound to 3 [src](https://arxiv.org/abs/2609.40192) | 2026-09-30 (exposition) | confirmed via Nguyen–Walczak exposition; primary Kohlmeyer–Kruer source not located |
| Dominating Hadwiger conjecture (Illingworth–Wood) | Disproved; construction found by ChatGPT 6 Astra Ultra [src](https://arxiv.org/abs/2609.35361) | 2026-09-28 | confirmed (expert exposition) |
| Partial List Colouring Conjecture (Albertson–Grossman–Haas) | False: 14-vertex graph, found by ChatGPT 6 Astra Ultra [src](https://arxiv.org/abs/2609.23291) | 2026-09-20 | confirmed (preprint) |
| Weak Hedetniemi conjecture (Poljak–Rödl function unbounded) | Counterexamples: chi(G),chi(H) > n with chi(G x H) = 4 [src](https://arxiv.org/abs/2608.07818) | 2026-08-07 | claim (single-author 8 KB preprint, unrefereed) |
| Brouwer's Laplacian conjecture | Proved; equivalent to Grone–Merris–Bai for split graphs [src](https://arxiv.org/abs/2606.12197) | 2026-06-10 | claim, treated as a theorem by follow-up papers on equality cases |
| Polycirculant conjecture (Marušič–Jordan semiregular automorphism question) | Disproved: elusive 2-closed group 7^6.PSU_3(3) of degree 16,464; infinitely many counterexamples [src](https://arxiv.org/abs/2607.23423) | 2026-07-26 | confirmed (preprint) |
| Nash-Williams triangle-decomposition conjecture (min degree 3n/4) | Proved in full (Delcourt–Postle) [src](https://arxiv.org/abs/2606.11178) | 2026-06-09 | claim (preprint, strong authors) |
| Stanley–Gasharov claw-free Schur-positivity conjecture | False; 12-vertex line-graph counterexamples (found with ChatGPT-5.6 Sol Pro by Matherne–Morales; independently by Prajapati); infinite families [src](https://arxiv.org/abs/2607.21508) | 2026-07-23 to 2026-07-29 | confirmed (multiple independent) |
| Bilu–Linial signing conjecture (general regular graphs) | 3-regular counterexample; Ramanujan-base case still open [src](https://arxiv.org/abs/2609.15591) | 2026-09-14 (v4 2026-09-29) | claim (single-author, revised 4 times) |
| Komlós conjecture (implies the Beck–Fiala sqrt(t) bound) | Proved with constant 3*sqrt(2*pi), proof discovered by 'Odin Automatic AI Research Agent' (Guo–Fang–Lu) [src](https://arxiv.org/abs/2609.11189) | 2026-09-10 | confirmed (independent simplifications by Karingula–Lovett, Akbas–Sra, Bansal) |
| Erdős–Szemerédi sum-product conjecture over R | False: max(/A+A/,/AA/) <= /A/^{2-c} [src](https://arxiv.org/abs/2605.28781) | 2026-05-27 | confirmed (preprint, strong authors) |
| Kahn–Saks conjecture (balancing in posets of large width) | Proved [src](https://arxiv.org/abs/2609.30895) | 2026-09-25 | claim (single author) |
| Pach–Tardos conjecture (acyclic matrix patterns) | Proved: Ex(n,P) <= n^{1+O(1/log log n)} [src](https://arxiv.org/abs/2609.20726) | 2026-09-17 | claim (preprint) |
| Lichiardopol's conjecture (disjoint directed cycles of distinct lengths) | Proved in full [src](https://arxiv.org/abs/2608.20012) | 2026-08-20 | claim (preprint) |
| Daykin–Frankl conjecture | Proved (LLM-generated proof, verified by author) [src](https://arxiv.org/abs/2609.03087) | 2026-09-02 | claim (3 KB preprint) |
| Thomassen 1983 conjecture g(k,k+1) <= 3k+1 (highly connected subgraphs, large chromatic number) | Proved [src](https://arxiv.org/abs/2605.02543) | 2026-05-04 | claim (single author) |
| Haemers' toughness conjecture | Proved [src](https://arxiv.org/abs/2605.15738) | 2026-05-15 | claim (preprint) |
| Almost Moore digraphs / Gimbert cyclotomic conjecture | Proved; no almost Moore digraphs for d>1, k>2 [src](https://arxiv.org/abs/2608.08997) | 2026-08-10 | claim (preprint) |
| Uniform Turán density of K_4^(3) (Erdős–Sós) | Equals 1/2 (two independent proofs). The classical tetrahedron problem is still open. [src](https://arxiv.org/abs/2609.08336) | 2026-09-08; 2026-09-10 | confirmed (independent) |
| Tree product conjecture (Campbell et al. 2022) | Disproved for d=4 [src](https://arxiv.org/abs/2607.03041) | 2026-07-03 | confirmed (preprint) |
| Wegner's rectangle piercing conjecture tau <= 2nu-1 (not the planar square-colouring conjecture) | Disproved; 64-rectangle counterexample [src](https://arxiv.org/abs/2606.17854) | June-July 2026 | confirmed (independent) |
| Erdős–Chvátal simplex conjecture | Proved across the full parameter range [src](https://arxiv.org/abs/2609.14470) | 2026-09-13 | claim (single author) |
| Odd Hadwiger conjecture (Gerards–Seymour), outside the window | Disproved [src](https://arxiv.org/abs/2512.20392) | 2025-12-23 | confirmed (preprint, strong authors) |
| Critical percolation theta(p_c)=0 in all dimensions (via Kozma–Nitzan conjecture) | Claude-generated proof with Lean verification; Kalai: 'If verified, this is a remarkable breakthrough' [src](https://gilkalai.wordpress.com/2026/09/03/amazing-there-is-no-percolation-at-the-critical-probability-in-all-dimensions-solved-by-ai-via-a-conjecture-of-gady-kozma-and-shahaf-nitzan/) | 2026-09-03 | claim (probability, adjacent to combinatorics) |
| Ehrhart volume conjecture | Proved by an internal OpenAI model [src](https://cdn.openai.com/pdf/ten-proofs-oai.pdf) | 2026-08-06 | claim (OpenAI report) |

## 5. General candidate pool

78 general records. The table gives route class, dated status and outcome. Dossiers for the 33 scored general candidates follow, and Section 6 gives every disqualification with its reason. The 19 carried specifics are listed in Section 7 with their first-tournament ranks; their dossiers are in the first report and are reused unchanged.

| ID | Problem | Route | Status (dated) | Verif. | Outcome |
|---|---|---|---|---|---|
| `stahl-k4` | Stahl's conjecture for k=4 (all n), first instance chi_45(K(11,4)) | R1 | Open; k=4 reduces to 29 instances, the first being chi_45(K(11,4)) in [124,126] (van den Heuvel-Xu, [arXiv:2407.05730](https://arxiv.org/abs/2407.05730) v2, 2025-01-09); no later work found on 2026-10-03. | verified | 82.9 (#5) |
| `wegner-planar-delta4` | Wegner's square-colouring conjecture, planar Delta=4: lower chi(G^2)<=12 toward 9 | R2 | Open; 12 is the best bound (Bousquet-de Meyer-Deschamps-Pierron, [arXiv:2204.05791](https://arxiv.org/abs/2204.05791), arXiv-only), called the current best in [arXiv:2604.01126](https://arxiv.org/abs/2604.01126) (2026-04-01). | verified | 77.6 (#11) |
| `feder-subi-constant` | Feder-Subi colour-change constant: certify f-hat(7) to beat 0.3125n | R1 | Open; verified for n<=7 and constant 0.3125 via a SAT-computed f-hat(6) (Kirchweger-Peitl-Subercaseaux-Szeider, [arXiv:2511.08386](https://arxiv.org/abs/2511.08386), 2025-11-11). | verified | 77.1 (#13) |
| `earth-moon-alpha3` | Earth-Moon: biplanar graphs with alpha<=3 are 9-colourable (finite, n<=37); first the order-18 alpha=2 case | R1 | Bounds 9 and 12 untouched; biplanar graphs with alpha<=2 are 9-colourable (Szeider, [arXiv:2609.28102](https://arxiv.org/abs/2609.28102), 2026-09-23). | verified | 76.8 (#14) |
| `erdos-gyarfas-pk-free` | Erdős-Gyárfás conjecture for P_k-free graphs, k=14 next | R3 | Open; P13-free proved by computer search (Hegde-Sandeep-Shashank, [arXiv:2410.22842](https://arxiv.org/abs/2410.22842) v2, 2025-02-11), which poses k>=14. | verified | 76.4 (#17) |
| `steiner-s26v-spectrum` | Existence spectrum of S(2,6,v) / (v,6,1)-BIBDs | R5 | 27 open values after Banakh-Hetman-Ravsky, [arXiv:2511.05191](https://arxiv.org/abs/2511.05191) v3 (2026-05-18). | verified | 75.3 (#22) |
| `mms-k8` | Manickam-Miklos-Singhi conjecture, case k = 8 | R1 | Open for k>=8 (stronger form verified for k<=7, Hartke-Stolee, [arXiv:1302.3636](https://arxiv.org/abs/1302.3636)); still called a conjecture in [arXiv:2606.30486](https://arxiv.org/abs/2606.30486) (2026-06-29); Blinovsky's claimed proof not accepted (unverified). | partially | 75.0 (#23) |
| `barnette-faces-10` | Barnette's conjecture: certified re-check of faces<=8, then faces<=10 (3-connected) | R2 | Open; faces <= 8 proved by computer (Schnieders, [arXiv:2508.03531](https://arxiv.org/abs/2508.03531), 2025-08-05; a checker bug was fixed 2026-06-17 without a published re-run); verified to 90 vertices. | verified | 74.2 (#24) |
| `turan-density-k4-minus` | Turán density of K_4^- (Frankl-Füredi 2/7 conjecture) | R4 | 2/7 <= pi(K_4^-) <= 0.286889 (Falgas-Ravry-Vaughan, CPC 2013), still the best per the 2022 survey; no later improvement found. | partially | 74.1 (#25) |
| `rado-3colour-families` | Exact 3-colour Rado numbers for ax+by=bz and ax+ay=bz | R6 | Conjectures posed by Ahmed-Zaman-Bright, [arXiv:2505.12085](https://arxiv.org/abs/2505.12085) (v3 2025-10-26), with matching lower bounds proved. | verified | 71.4 (#27) |
| `cyclic-colouring-delta5` | Borodin's Cyclic Colouring Conjecture, smallest open case Δ* = 5 (7 colours) | R2 | Open; Delta*=5 has bound 8 against conjectured 7 (Hebdige-Kral', [arXiv:1501.06624](https://arxiv.org/abs/1501.06624), Table 1, 2016); no 2025-26 restatement found. | partially | 70.7 (#28) |
| `steiner-s27v-s28v-spectra` | Existence spectra of S(2,7,v) and S(2,8,v) | R5 | 19 (k=7) and 36 (k=8) open values after Hetman, [arXiv:2604.04975](https://arxiv.org/abs/2604.04975) v3 (2026-04-13); counts not checked exhaustively. | partially | 70.6 (#29) |
| `caccetta-haggkvist-constant` | Caccetta-Häggkvist triangle case: certified constant below 0.3465 (and below the unpublished 0.3388) | R4 | Published record 0.3465 (Hladky-Kral'-Norin, Combinatorica 2017); 0.3388 cited only as personal communication (Grzesik-Volec, [arXiv:2102.12830](https://arxiv.org/abs/2102.12830) v2, 2024-01). | partially | 70.3 (#30) |
| `thrackle-dumbbell-bound` | Conway's thrackle conjecture: better linear bound via finite dumbbell checks | R1 | Open; best m <= 1.393n (Hernandez-Velez-Kyncl-Salazar, [arXiv:2506.11808](https://arxiv.org/abs/2506.11808), 2025-06-13). | verified | 70.1 (#31) |
| `sensitivity-vs-degree` | Sensitivity versus degree for Boolean functions (Epoch FrontierMath Open Problem) | R5 | Unsolved on Epoch's FrontierMath Open Problems (read 2026-10-03); record exponent log_3 6 from a 6-variable function. | verified | 68.7 (#33) |
| `hadwiger-alpha2` | Hadwiger's conjecture for graphs with independence number 2 (Plummer–Stiebitz–Toft; Seymour's matching strengthening) | R3 | Open; 'a key open case' (Costa-Luu-Wood-Yip, [arXiv:2512.17114](https://arxiv.org/abs/2512.17114) v2, 2025-12-22); unknown whether every 6-vertex graph is HC-unavoidable. | verified | 68.5 (#34) |
| `antimagic-trees` | Antimagic labeling conjecture (Hartsfield-Ringel) for trees | R6 | Open for trees; odd-order trees with <=2 degree-2 vertices claimed (Meng, [arXiv:2608.23881](https://arxiv.org/abs/2608.23881), 2026-08-24, unrefereed); even-order case inferred open. | verified | 66.4 (#35) |
| `mols-spectrum` | MOLS lower-bound spectra: N(n) >= 4 and N(n) >= 5 for n >= 11 | R5 | N(n)>=4 open only at n=10, 22; N(n)>=5 open at nine orders >=11 (derived from the Miller-Abel-Valkov-Fraser table, December 2024). | partially | 65.7 (#37) |
| `lonely-runner-16` | Lonely Runner Conjecture, next open case (16 runners) | R1 | Open; 14 and 15 runners claimed (Allikvere, [arXiv:2609.02604](https://arxiv.org/abs/2609.02604) v2, 2026-09-24; computation not independently reimplemented). | verified | 65.3 (#38) |
| `fractional-chromatic-plane` | Fractional chromatic number of the plane | R4 | chi_f(R^2) > 4.0007 via a 29-point configuration (Ducz-Varga, [arXiv:2606.28157](https://arxiv.org/abs/2606.28157), 2026-06-26); upper bound about 4.36. | verified | 64.2 (#39) |
| `planar-list-edge-colouring` | List Edge Colouring Conjecture for planar graphs (Δ-thresholds) | R2 | Open; ch'=Delta known for planar Delta>=12 (1997), ch'<=Delta+1 for Delta>=8 (Bonamy, [arXiv:1303.4025](https://arxiv.org/abs/1303.4025)); no 2020-26 improvement found (absence finding). | partially | 62.9 (#40) |
| `strong-chromatic-index-delta4` | Erdős–Nešetřil strong edge-colouring conjecture for maximum degree 4 | R2 | Open; best 21 for Delta=4 (Huang-Santana-Yu 2018), per erdosproblems #149 (edited 2026-04-10). | partially | 61.6 (#41) |
| `planar-3choosable-no-4-to-7-cycles` | 3-choosability of planar graphs without cycles of length 4–7 (list version of Erdős's problem) | R5/R2 | Open; 6 <= l <= 8 (Xu-Zhu, [arXiv:2511.12914](https://arxiv.org/abs/2511.12914), 2025-11-17). | verified | 61.3 (#42) |
| `planar-3col-no-4-5-6-cycles` | 3-colourability of planar graphs without cycles of length 4, 5, 6 (Erdős's k=6 question after Steinberg) | R5/R2 | Open per Xu-Zhu, [arXiv:2511.12914](https://arxiv.org/abs/2511.12914) (2025-11-17) and Jin-Kang-Zhu, [arXiv:2412.19059](https://arxiv.org/abs/2412.19059) (2024-12); cycles 4..7 suffice (Borodin et al.). | verified | 58.1 (#43) |
| `ryser-small-cases` | Ryser's conjecture: next small (r,nu) cases, e.g. (5,2) tau<=8, r=6 intersecting | R6 | Known for r<=3 and intersecting r<=5; (4,2) claimed by White, [arXiv:2609.14281](https://arxiv.org/abs/2609.14281) (2026-09-13, unrefereed). | verified | 55.1 (#44) |
| `tree-independence-unimodality` | Unimodality of independence sequences of trees (Erdős #993) | R6/R5 | Open ('falsifiable', erdosproblems #993, edited 2026-02-01); exhaustive to n=32 (forum, 2026-08-09). | partially | 55.1 (#45) |
| `burning-trees` | Burning number conjecture | R6 | Open; trees with at most floor(sqrt(n-1)) degree-2 vertices proved (Ning-Jin-Zhang, [arXiv:2509.03144](https://arxiv.org/abs/2509.03144); Graphs Combin. 2026). | verified | 54.7 (#46) |
| `matheson-tarjan` | Matheson–Tarjan conjecture: dominating sets of size n/4 in plane triangulations | R2 | Open per Enami-Matsumoto-Yashima, [arXiv:2506.10471](https://arxiv.org/abs/2506.10471) (rev. 2025-10-27); best 2n/7 (Christiansen-Rotenberg-Rutschmann, [arXiv:2310.11254](https://arxiv.org/abs/2310.11254)). | verified | 54.6 (#47) |
| `gallai-path-new-class` | Gallai's path decomposition conjecture for a new infinite class | R2 | Open; classes Delta<=5, planar, 2-degenerate known (erdosproblems #583, edited 2026-04-01); small n crowd-verified to 11. | partially | 52.3 (#48) |
| `cerny-classes` | Černý conjecture | R6 | Open per Volkov's list ([arXiv:2508.15655](https://arxiv.org/abs/2508.15655), state 2026-08-24); best general bound about 0.1654 n^3 (Shitov 2019). | verified | 46.7 (#49) |
| `graham-haggkvist` | Graham-Häggkvist conjecture | R6 | Open per Botler-Talon ([arXiv:1607.01456](https://arxiv.org/abs/1607.01456)); a 2024 claim for K_{n,n} was withdrawn 2026-09-01; no 2025-26 restatement found. | partially | 45.7 (#50) |
| `vizing-planar-delta6` | Vizing's planar graph conjecture, Δ = 6 | R2 | Open; Delta=6 is the only remaining case (Jin-Kang-Steffen, [arXiv:1501.00869](https://arxiv.org/abs/1501.00869)); the Zenodo series of 2026-09/10 states it is not a proof. | verified | 43.7 (#51) |
| `erdos-hajnal-six-vertex` | Erdős-Hajnal for an uncovered six-vertex prime graph (e.g. C6), Lean-checked modulo cited theorems | R6 | EH holds for all graphs on <=5 vertices (P5: Nguyen-Scott-Seymour, [arXiv:2312.15333](https://arxiv.org/abs/2312.15333)); two six-vertex graphs added ([arXiv:2606.06258](https://arxiv.org/abs/2606.06258) v3, 2026-08-31); P6 claim pending (GitHub, 2026-09-27). | verified | 41.8 (#52) |
| `acyclic-edge-coloring-delta5` | Acyclic edge colouring a'(G)<=7 at max degree 5 | - | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 43.6. | partially | D8 |
| `alspach-6-valent` | Alspach's Hamilton-decomposition conjecture for 6-valent abelian Cayley graphs | - | No finite reduction known; individual decompositions are checkable but no finite set implies the theorem. | partially | D5 |
| `berge-fulkerson-general` | Berge-Fulkerson conjecture | - | Same as Fan-Raspaud: computable classes are low-value gadget families; meaningful progress is structural prose. | verified | D8 |
| `bermond-thomassen-k4` | Bermond-Thomassen at k=4 | - | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 46.15. | verified | D8 |
| `borodin-kostochka-delta9` | Borodin-Kostochka at Delta=9 | - | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 47.95. | verified | D8 |
| `brouwer-laplacian` | Brouwer's conjecture on Laplacian eigenvalue sums | - | Proved by Kothari-Tudose ([arXiv:2606.12197](https://arxiv.org/abs/2606.12197), 2026-06-10); built on by two independent groups in July-August 2026. Unrefereed, but treated as a theorem. | verified | D1 |
| `chromatic-number-plane` | Hadwiger-Nelson problem (chi of the plane) | - | Ruling out 5 or reaching 6 has no finite target of feasible size; the fractional version is scored. | - | D4 |
| `chvatal-toughness` | Chvátal's toughness conjecture (lower bound on t_0) | - | No finite target known; Bauer-Broersma-Veldman families reach 9/4 only in the limit; certifying toughness of large graphs is hard. | verified | D5 |
| `cubic-3-decomposition` | Hoffmann-Ostenhof cubic 3-decomposition | - | Exact batches run by proofGraph; also D2 (Ma, [arXiv:2608.25385](https://arxiv.org/abs/2608.25385), unrefereed). | - | D3 |
| `cycle-double-cover` | Cycle double cover conjecture | - | Proof with two expert expositions and a Lean repository; the first report's D2 is upgraded to D1. | - | D1 |
| `efl-general` | Erdős-Faber-Lovász conjecture below the large-n threshold | - | Proved for large n with an inexplicit n0; only finite ranges (specific subcases) remain workable. The n=13 slice was a first-tournament candidate. | partially | D5 |
| `efrs-cycle-complete-k8` | Erdos-Faudree-Rousseau-Schelp cycle-complete Ramsey conjecture, case K_8 | - | 18 remaining K_8 cases concern graphs on 106-225 vertices with no computational reduction; the Keevash-Long-Skokan constant is inexplicit; the R(C_5,K_9) and R(C_4,K_11) cells lie outside the conjecture's range. | verified | D5 |
| `erdos-hajnal-full` | Erdős-Hajnal conjecture (all H) | - | Grand challenge; asymptotic with ineffective constants. The concrete target (one uncovered six-vertex H) is scored separately. | - | D4 |
| `erdos-szekeres-general` | Erdős-Szekeres happy-ending conjecture ES(k)=2^(k-2)+1 | - | No finite reduction for general k; ES(7) is a first-tournament specific. | - | D4 |
| `evasiveness-n10` | Aanderaa-Karp-Rosenberg evasiveness conjecture | - | n=10 is finite in principle but the property space (S_10-invariant down-sets over about 1.2e7 graph classes) and the per-property decision-tree check are infeasible; status source is from 2016. | partially | D6 |
| `fan-raspaud-general` | Fan-Raspaud conjecture | - | Computation reaches only gadget-generated snark families (low value) or finite snark ranges; meaningful classes come from structural theory with no certificate format. | verified | D8 |
| `graceful-family` | Graceful tree conjecture, Ringel's conjecture, harmonious and lobster sub-cases | - | Already in use (spider packs, six-arm universal campaign). | - | D3 |
| `graham-pebbling-general` | Graham's pebbling conjecture via the Lemke square | - | Graham's product conjecture has no reduction; the only finite target is the L x L instance (a specific subcase, scored 69.2 in the first tournament), whose gap 96 vs 64 has resisted three computational papers (D6 for the instance). | partially | D5 |
| `hadamard-conjecture` | Hadamard conjecture (all orders 4m) | - | Infinite; all admissible orders below 2000 reported constructed in August 2026 (Epoch, provisional); no general route. | - | D4 |
| `hadwiger-full` | Hadwiger's conjecture (all t) | - | Grand challenge. Concrete targets were extracted: t=7 / K7^- (D8 above) and alpha(G)=2 (scored). | - | D4 |
| `hadwiger-k7-minus` | Hadwiger's conjecture for t = 7 and its intermediates (K7−-minor-free implies 6-colourable; K7-minor-free implies 7-colourable) | - | The named intermediate (K7^- -minor-free graphs are 6-colourable, via the Dvorak-Norin-Rahman density conjecture) needs a long structural proof; computation gives only small-n minor certificates; Mathlib has no minors. | verified | D8 |
| `hajos-general` | Hajós cycle-decomposition conjecture (any class) | - | Already in use (Hajós V1-V9). | - | D3 |
| `hedetniemi-small-c` | Hedetniemi's conjecture for small numbers of colours | - | Fails for every n>=4 (Tardif, Combinatorica 2023) and holds for n<=3 (El-Zahar-Sauer 1985), per Zhu's 2025 survey. The brief's premise that c=5 is open was wrong. | verified | D1 |
| `jorgensen-general` | Jorgensen's conjecture below the large-n threshold | - | Large-graph threshold inexplicit and huge (structure theory). | partially | D5 |
| `kelly-general` | Kelly's conjecture below the large-n threshold | - | Large-n threshold inexplicit (robust expanders). | partially | D5 |
| `kotzig-p1f-general` | Kotzig's perfect 1-factorization conjecture | - | Only per-order search, which never yields general progress; K_64 is probably a compute wall (K_56 took about 1e6 CPU-hours). | verified | D5 |
| `linear-arboricity-delta7` | Linear arboricity conjecture at max degree 7 | - | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 43.85. | partially | D8 |
| `oberwolfach-general` | Oberwolfach problem below the large-n threshold | - | Large-n threshold inexplicit; extending the verified range (order 61) is the first tournament's specific candidate. | partially | D5 |
| `odd-covering` | Erdős-Selfridge odd covering problem (Erdős #7) | - | Per-lcm exclusions are LRAT-checkable but never add up to a proof (the lcm is unbounded); a resolution needs an unbounded positive search or new theory. | verified | D5 |
| `one-factorization-general` | 1-factorization conjecture below the large-n threshold | - | Large-n threshold inexplicit. | partially | D5 |
| `out-of-scope-grand` | P vs NP, Riemann hypothesis, Collatz (general) | - | Out of scope and no checkable intermediate target in graph theory or combinatorics. | - | D4 |
| `pythagorean-3colour` | Pythagorean triples, three colours (3-regularity of x^2+y^2=z^2) | - | Compactness gives only an inexplicit N_3; two colours already needed N=7825 and a 200 TB proof; the 2026 SDP method does not extend directly. | verified | D5 |
| `reconstruction-general` | Graph reconstruction conjecture | - | No computer-assisted class route; the next finite step (all graphs on 14 vertices, about 2.9e16) is a wall; the 2024 O'Shea-Wilkins claim is unassessed. | verified | D5 |
| `rota-basis-general` | Rota's basis conjecture | - | Rank 5 over all matroids is finite but likely infeasible; only small-field special cases look tractable and their novelty is unverified. | verified | D6 |
| `sidorenko-mobius-ladder` | Sidorenko's conjecture, smallest open case K_{5,5} minus C_10 | - | No sum-of-squares (flag-algebra) certificate exists for the smallest open case (Blekherman-Raymond-Singh-Thomas); the only finite checkable output is a counterexample from unbounded search. | partially | D5 |
| `ssnc-general` | Seymour's second neighbourhood conjecture | - | Historical proofGraph project. | - | D3 |
| `sumner-general` | Sumner's universal tournament conjecture below the large-n threshold | - | Large-n threshold inexplicit; small-n verification is infeasible beyond tiny n. | verified | D5 |
| `sunflower-full` | Erdős-Rado sunflower conjecture | - | Open ([arXiv:2606.02667](https://arxiv.org/abs/2606.02667) proves only shifted families, so the first report's 'proof claim' was wrong). No finite route; small f(w,k) values are the first tournament's #2 specific. | - | D4 |
| `total-colouring-general` | Total colouring conjecture (any class) | - | Already in use (6/12/24-hour comparisons). | - | D3 |
| `turan-density-tetrahedron` | Turán density of the tetrahedron K_4^(3) (Turán's 5/9 conjecture) | - | The 7-vertex flag level has converged near 0.55779 (authors' repo, 2026-10-02); the 8-vertex level is about 1e4 times larger (agent estimate); the incumbent group iterates weekly. | verified | D6 |
| `tutte-3-flow` | Tutte's 3-flow conjecture | - | Recent class results (cut-interval 6..40, Cayley graphs) come from flow-extension theory; computation reaches only finite ranges with no implication for the conjecture; no certificate format for the class step. | verified | D8 |
| `tuza-general` | Tuza's conjecture (any class) | - | Already in use (adaptive_tuza_delta8_v1). | - | D3 |
| `union-closed-constant` | Frankl's union-closed sets conjecture (best constant) | - | The pointwise entropy method is saturated at about 0.3828853 (two independent September 2026 preprints reached the ceiling); further progress needs new theory, not a certificate. | verified | D5 |
| `union-closed-full` | Frankl's union-closed sets conjecture (1/2) | - | Grand challenge. The constant-improvement target is D5 (method saturated); n=13 and FC(k,n) are first-tournament specifics. | - | D4 |
| `woodall-dijoin` | Woodall's dijoin conjecture | - | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 41.5. | partially | D8 |

### 5.1 Dossiers of the scored general candidates (in consensus order)

Dossier text is condensed from the research agents' reports. First-person phrases ("I read", "my own derivation") refer to the research agent that read the sources, and anything marked as a derivation is not a published statement. "Card notes" are the four scorecards' one-line rationales.

#### `stahl-k4`: Stahl's conjecture for k=4 (all n), first instance chi_45(K(11,4))

Consensus 82.9, rank 5 of 52; route R1; subarea Graph coloring; status `verified`.

- **Statement.** For n >= 2k and k' = qk - r (q >= 1, 0 <= r <= k-1), chi_{k'}(K(n,k)) = qn - 2r, which equals ceil(k'/k)(n-2k) + 2k'. Target: the full k = 4 case, for all n >= 8 and all k'.
- **Status.** van den Heuvel & Xu, [arXiv:2407.05730](https://arxiv.org/abs/2407.05730) v2 (9 Jan 2025). Theorem 1.8: for fixed k it suffices to verify chi_{qk-(k-1)}(K(n,k)) = qn - 2(k-1) for one q >= q0(n,k), for each 2k <= n <= n0(k). They show n0(k) <= k^3-k^2+2k-2 and q0(n,k) < 4k(n-2k), so at most k^3-k^2-3 values are needed per k. Theorem 2.3(d): k = 2 and k = 3 were fully proved by Stahl (Discrete Math 1998). For k = 4 the paper says only chi_{4q-3}(K(n,4)) is needed, for 8<=n<=10 with q=13 and for 11<=n<=39 with q=12 (direct computation gives q0(n,4) = 12 for n >= 11). n = 8, 9 are covered by Stahl's bipartite and odd-graph cases, and n = 10 by Kincses-Makay-Maroti-Osztenyi-Zadori (EJC 2013). The first open case is chi_45(K(11,4)) = 126; currently 124 <= chi_45(K(11,4)) <= 126. arXiv searches (3 Oct 2026) found no later paper on Stahl's conjecture. For k = 5 no explicit list is published; the generic bound gives at most 97 values (n = 12..108). That k = 5 count is unverified beyond the generic bound.
- **Route.** For k = 4 there are 28 or 29 instances (n = 11..39; the paper also says Lemma 3.4 already holds for n >= 39, so n <= 38 may suffice). Each instance asks whether K(n,4) has a (12n-7, 45)-colouring. Equivalently: does some multiset of 12n-7 intersecting families of 4-subsets of [n] cover every 4-set 45 times? My own derivation from EKR and Hilton-Milner (not in the paper): the total deficiency against all-star colour classes is C(n-1,3)(3n/4-7), which is 150 at n = 11. Each non-star class costs at least C(n-5,3)-1, which is 19 at n = 11, so at most 7 classes are non-star. That gives an ILP/SAT model over star multiplicities plus at most 7 non-star families, with S_11 symmetry breaking. Solve with CaDiCaL + LRAT, or ILP with exact Farkas certificates. Theorem 1.8 specialised to k = 4 is elementary counting and can be formalised in Lean.
- **Partial result.** chi_45(K(11,4)) = 126, then n = 12, 13, ...; each n is a standalone theorem. A (12n-7, 45)-colouring would disprove the conjecture and is trivially checkable.
- **First milestone.** Prove K(11,4) (330 vertices) has no (125,45)-colouring. That also rules out 124.
- **Verification.** LRAT-checked UNSAT with symmetry breaking justified separately (Lean or a verified preprocessor), or exact rational ILP certificates checked in Python/Lean. Colourings can be checked directly.
- **Compute precedent.** The K(10,4) case (Kincses et al. 2013); I did not read it, so whether it was computer-assisted is unverified. I found no SAT precedent for Kneser multicolouring.
- **Race.** Low: only van den Heuvel-Xu (LSE). No 2025-26 follow-up found.
- **Main risk.** Slack grows with n. The ratio of deficiency budget to Hilton-Milner cost rises from about 7.9 at n = 11 to about 31 at n = 39, and K(39,4) has 82,251 vertices and 462 colours. So n = 11 looks tractable, but the full k = 4 theorem may not be.
- **Card notes.** Builder: Full k=4 case is 28-29 single instances (van den Heuvel-Xu); n=11 looks tractable with a Hilton-Milner reduction (agent derivation, unverified); n near 30-39 may be a wall; low race. Structure: proven finite reduction with explicit instances; the n=11 ILP looks tractable, but slack grows with n. Systems: 28 frozen ILP/SAT instances; n=11 looks tractable; symmetry soundness needs a proof. Skeptic: low race with per-n theorems; the ILP model is the dossier's own derivation and slack grows with n.
- **Sources.** <https://arxiv.org/abs/2407.05730>

#### `wegner-planar-delta4`: Wegner's square-colouring conjecture, planar Delta=4: lower chi(G^2)<=12 toward 9

Consensus 77.6, rank 11 of 52; route R2; subarea Graph coloring; status `verified`.

- **Statement.** Wegner (1977): for planar G with maximum degree Δ, χ(G²) ≤ 7 if Δ=3, ≤ Δ+5 if 4 ≤ Δ ≤ 7, and ≤ ⌊3Δ/2⌋+1 if Δ ≥ 8. Main target: χ(G²) ≤ 9 for planar Δ=4.
- **Status.** Liu–Xu–Zhang, [arXiv:2604.01126](https://arxiv.org/abs/2604.01126) (2026-04-01): Wegner's Δ≤4 bound of 9 is conjectured, and 'Bousquet, Deschamps, de Meyer, and Pierron proved an upper bound of 12, which is the current best result'. Bousquet–de Meyer–Deschamps–Pierron, [arXiv:2204.05791](https://arxiv.org/abs/2204.05791) (2022-04, v1 only, no journal ref on arXiv): 12 colours for Δ=4 by LP-driven automatic discharging, with code at gitlab.com/lucas.de_meyer/square-coloring-stage. Cho–Choi–Lidický, [arXiv:2212.10643](https://arxiv.org/abs/2212.10643) (2022): only Δ=3 is resolved (Thomassen; Hartke–Jahanbekam–Thomas), and they call the 12 'claimed'. Al Hajjar, [arXiv:2608.23590](https://arxiv.org/abs/2608.23590) (2026-08): cites Zhu's published bound of 13 for Δ ≤ 4 and does not cite the 12. She proves 10 for 4-irregular planar graphs (degree-4 vertices pairwise non-adjacent). Δ=5: 16 (Deniz, Discrete Math 348 (2025) 114379; [arXiv:2310.15899](https://arxiv.org/abs/2310.15899)). Δ=6: 20 (Aoki, [arXiv:2406.17191](https://arxiv.org/abs/2406.17191), 2024). All Δ: 2Δ+7 (Bousquet et al. 2021, then Deniz [arXiv:2403.12302](https://arxiv.org/abs/2403.12302) v3 2025-12). Δ ≥ 8: proved only asymptotically, as stated in Bousquet et al. 2112.12512. I found no exact result for any Δ ≥ 4.
- **Route.** This is the 4CT template with the discharging search automated. Bousquet et al. alternate between an LP solver that searches for discharging rules and a step that reduces the configurations the LP needs. Reducibility here is local: remove or contract a configuration, colour the smaller graph by minimality, then extend. Extension is a list-colouring problem on the square of the configuration with explicit list sizes. It can be checked by greedy-order certificates, by SAT over worst-case lists, or by Alon–Tarsi or Nullstellensatz coefficients. All three are finite and machine-checkable. The plan is to grow the reducible library with SAT-certified checks and rerun the LP at 11 colours, then 10.
- **Partial result.** χ(G²) ≤ 11 for all planar Δ=4 graphs. Or ≤ 10 for planar Δ=4 with girth ≥ 4 (La–Štorgel 2022 give list-11 there). Or an exact-LP certificate that local reducible configurations up to radius r cannot give 11. Also possible: lowering the Δ=5 bound of 16 or the Δ=6 bound of 20 with the same tooling.
- **First milestone.** Independently re-verify the 12-colour Δ=4 proof: re-derive the LP solution in exact rationals and recheck reducibility of every configuration with our own SAT or greedy checker. This also resolves its unrefereed status. Then run the loop at 11.
- **Verification.** Exact-rational LP certificate for discharging, plus per-configuration reducibility certificates (greedy order, SAT UNSAT proof with LRAT for the absence of a bad list pattern, or an Alon–Tarsi orientation). Each configuration's finite check could plausibly be formalized in Lean with decide on small instances.
- **Compute precedent.** Bousquet–de Meyer–Deschamps–Pierron 2022 (LP automatic discharging, public code), Hebdige–Král' 2016 (computer-checked charge analysis), and RSST/Gonthier.
- **Race.** Bousquet, Pierron, Deschamps and de Meyer (Lille/Lyon), the authors of the 12. Deniz, Aoki, Al Hajjar (LaBRI/Lebanese University), Chinese groups (Liu–Xu–Zhang 2026), and Cho–Choi–Lidický.
- **Main risk.** The 12-colour result is arXiv-only after 4 years, and one 2026 paper ignores it, so it may contain a flaw. Local reducibility may not reach 11 at Δ=4. Planarity must be preserved under contraction, which complicates reductions.
- **Card notes.** Builder: Automatic discharging plus SAT-checkable list-extension reducibility has produced the record (12) on this exact problem; 11 is untested. Re-verifying the arXiv-only 12 is a cheap, valuable first step. Planarity needs hypermap infrastructure (unreviewed Lean 4CT ports). Structure: local list-extension reducibility plus public LP-discharging code; re-certifying the unrefereed 12 is a real result, while reaching 11 is untested. Systems: BDDP code and exact LP plus per-config LRAT; planarity is only in the discharging wrapper. Skeptic: LP-discharging code exists, but the 12 is unrefereed after 4 years and 11 is untested.
- **Sources.** <https://arxiv.org/abs/2604.01126>, <https://arxiv.org/abs/2204.05791>, <https://gitlab.com/lucas.de_meyer/square-coloring-stage>, <https://arxiv.org/abs/2212.10643>, <https://arxiv.org/abs/2608.23590>, <https://arxiv.org/abs/2310.15899>, <https://arxiv.org/abs/2406.17191>, <https://arxiv.org/abs/2403.12302>, <https://arxiv.org/abs/2112.12512>, <https://arxiv.org/abs/2105.11235>, <https://arxiv.org/abs/2205.07968>

#### `feder-subi-constant`: Feder-Subi colour-change constant: certify f-hat(7) to beat 0.3125n

Consensus 77.1, rank 13 of 52; route R1; subarea Ramsey and related; status `verified`.

- **Statement.** Feder–Subi (2013): every 2-edge-colouring of Q_n has an antipodal path with at most one colour change. Quantitative form: bound the minimum number of colour changes on an antipodal geodesic by cn. Best is c = 0.3125. Whether o(n) is achievable is open (Soltész).
- **Status.** Kirchweger, Peitl, Subercaseaux, Szeider, [arXiv:2511.08386](https://arxiv.org/abs/2511.08386) (2025-11-11): Feder–Subi (their Conjecture 3) verified for n ≤ 7; Norine verified for n = 8; asymptotic bound 0.3125n + 6 via a SAT-computed f̂(6) = 0.875. Norine's weaker conjecture (Feder–Subi implies Norine) has a pending proof claim: Wu–Yang, [arXiv:2607.19276](https://arxiv.org/abs/2607.19276) (2026-07-21, v1, unrefereed). That claim does not cover Feder–Subi.
- **Route.** KPSS Lemma 8: for every k, the number of colour changes is at most ⌊n/k⌋(f̂(k)+1) + (n mod k), where f̂(k) is a finite maximum over 2-colourings of Q_k. Each SAT-certified bound on f̂(k) is therefore a theorem for all n.
- **Partial result.** Certified f̂(7) < 1.1875, which gives a constant below 0.3125. Also Feder–Subi for n = 8, and geodesic Norine for n = 9 (which implies Leader–Long Conjecture 4 for n = 8).
- **First milestone.** Compute and certify f̂(7). KPSS report the formula has fewer than 1M clauses and call it 'a more immediate candidate'.
- **Verification.** A witness colouring gives the lower bound and is checked directly. A DRAT/LRAT UNSAT proof with a verified cardinality encoding gives the upper bound. Lean checks the Lemma 8 arithmetic.
- **Compute precedent.** KPSS: Norine n = 8 in under 4 hours (previously estimated at 57 CPU-years) and f̂(6) by SAT. Frankston–Scheinerman n = 7. Zulkoski et al. n = 6.
- **Race.** High. The Szeider group names f̂(7) and n = 9 as next. If the Norine claim holds, attention may shift to Feder–Subi.
- **Main risk.** f̂(7) may not fall below 1.1875, and k = 8 may be infeasible. Computing f̂ is an optimisation (MaxSAT-like), harder than a decision instance. Improvements are incremental.
- **Card notes.** Builder: KPSS Lemma 8 turns each certified f-hat(k) into a bound for all n; f-hat(6) was done by SAT and f-hat(7) is named as immediate; optimization rather than decision; Szeider group active. Structure: each certified f-hat(k) is a theorem for all n; f-hat(7) is named as next by the Szeider group. Systems: <1M-clause instance with Lemma 8 arithmetic; it is an optimisation and Szeider's group names it next. Skeptic: f-hat(7) may not drop below the threshold, and KPSS named it as their next target.
- **Sources.** <https://arxiv.org/abs/2511.08386>, <https://arxiv.org/abs/2607.19276>, <https://arxiv.org/abs/2408.02474>

#### `earth-moon-alpha3`: Earth-Moon: biplanar graphs with alpha<=3 are 9-colourable (finite, n<=37); first the order-18 alpha=2 case

Consensus 76.8, rank 14 of 52; route R1; subarea Graph coloring; status `verified`.

- **Statement.** Determine M = max χ(G) over biplanar graphs G (thickness at most 2). Known: 9 ≤ M ≤ 12. Is there a biplanar graph with χ ≥ 10? The proposed route is a family of general statements: for fixed a, every biplanar graph with α(G) ≤ a is 9-colourable.
- **Status.** Szeider, [arXiv:2609.28102](https://arxiv.org/abs/2609.28102) (2026-09-23): 'The bounds 9 and 12 on the largest chromatic number of a biplanar graph are untouched.' The same paper proves that every biplanar graph with α ≤ 2 is 9-colourable, so a 10-chromatic biplanar graph needs α ≥ 3. The FrontierMath 'Earth–Moon Problem' page (read 2026-10-03) lists it as Unsolved; its verifier checks a 10-chromatic biplanar construction.
- **Route.** Each class statement reduces to finitely many orders. Szeider's α ≤ 2 proof bounds n ≤ 19, extends both planar layers to sphere triangulations, enumerates candidate complements with SAT modulo symmetries (3271 graphs), and refutes each with SAT. The LRAT proofs and the completeness of the enumeration are checked in Lean. For α ≤ 3, my own elementary bound (not from a source) is n ≤ 37: the complement is K4-free, so by Turán it has at most n²/3 edges, while it must have at least C(n,2) − (6n − 12). The general 'α ≤ 3 implies 9-colourable' statement is therefore finite. (c) The FrontierMath construction side is complementary.
- **Partial result.** (i) Show that no 18-vertex biplanar graph has α = 2. Szeider: 18 is the only order left for an α = 2 example to Gethner–Sulanke Open Problem 2, independence ratio below 2/17. (ii) Gethner–Sulanke Open Problem 1(b): no biplanar graph on 28 vertices has a K4-free complement. (iii) Every biplanar graph with α ≤ 3 is 9-colourable, which would force α ≥ 4 for any 10-chromatic example.
- **First milestone.** Order 18 with α = 2, adapting Szeider's Lemma 6 filter (his concluding remarks say these conditions adapt to order 18). Candidates are triangle-free complements H on 18 vertices with max degree ≤ 8 (K9 is not biplanar) and 57 ≤ e(H) ≤ 72. Enumerate them with SMS and refute the two-triangulation face condition for each with LRAT proofs.
- **Verification.** SMS enumeration with a completeness certificate (LeanSMS-style). Every refutation is an LRAT proof checked in Lean or by cake_lpr. The trusted base is the same three planar facts Szeider uses: heredity, extension to a sphere triangulation, and K9 not biplanar.
- **Compute precedent.** Szeider 2026: 3271 candidates and 3275 LRAT refutations streamed into Lean. Also the Keller and empty-hexagon formalizations.
- **Race.** High and direct. Szeider (TU Wien) published 10 days ago and released Zenodo artifacts, and names these follow-ups himself. FrontierMath exposes the construction side to AI labs.
- **Main risk.** Szeider says the α = 3 / 28-vertex enumeration is 'far larger' and he does not know if it is feasible. The order-18 case may be done quickly by Szeider himself. None of this moves the 9..12 bounds unless a construction appears.
- **Card notes.** Builder: Szeider's alpha<=2 theorem (SMS + LRAT + Lean modulo three planar facts) is a direct template; order-18 alpha=2 is feasible; alpha<=3 (n<=37, agent bound) may be far larger; Szeider names these follow-ups. Structure: order 18 is a direct adaptation of Szeider's Lean-checked pipeline; direct race with Szeider; does not move 9..12. Systems: Szeider SMS+LRAT+Lean pipeline reusable; he names order 18 himself. Skeptic: proven pipeline, but Szeider named order 18 himself ten days ago.
- **Sources.** <https://arxiv.org/abs/2609.28102>, <https://epoch.ai/frontiermath/open-problems/earth-moon>

#### `erdos-gyarfas-pk-free`: Erdős-Gyárfás conjecture for P_k-free graphs, k=14 next

Consensus 76.4, rank 17 of 52; route R3; subarea Structural and decomposition; status `verified`.

- **Statement.** Every graph with minimum degree at least 3 contains a cycle whose length is a power of 2.
- **Status.** Hegde-Sandeep-Shashank, [arXiv:2410.22842v2](https://arxiv.org/abs/2410.22842) (11 Feb 2025). I read the full paper. It proves, by computer search, that every P13-free graph with minimum degree >= 3 has a power-of-two cycle, and that every P12-free such graph has a C4 or C8. Method: a backtracking 'explore' algorithm that grows a minimal counterexample outward from an induced P_{k-1} (Lemma 1, Corollary 1). Runtime for k = 13: 11h56m serial C++, 17 min with Cilk on 72 cores. The parallel run for k = 14 ran out of memory. The authors ask whether the method resolves P_k-free graphs for k >= 14, i.e. whether an infinite P_k-free counterexample exists. Code: github.com/rbsandeep/Erdos-Gyarfas. The paper lists earlier classes: 3-connected cubic planar graphs (Heckman-Krakovski 2013), claw-free planar graphs (Daniel-Shauger 2001), K_{1,m}-free graphs with degree constraints (Shauger 1998), some Cayley graph families, and sufficiently large average degree (Liu-Montgomery, JAMS 2023). Prior P_k-free results: P8-free (Gao-Shan 2022), P10-free (Hu-Shen 2024).
- **Route.** The concrete computer route to a new infinite class is P14-free graphs. Re-implement the explore search depth-first with bounded memory, add symmetry breaking and the new minimal-counterexample constraints (biconnectivity, degree-3 fraction > 2/3, every vertex adjacent to a degree-3 vertex), and make it emit a checkable search-tree certificate. Each leaf is closed by an induced P_k or a power-of-two cycle, which a small independent checker can verify. Alternatively, encode subtrees as SAT instances with DRAT/LRAT proofs. The correctness of Lemma 1, i.e. that the search is exhaustive, is a short argument that fits in Lean. A second, less clear route: diameter-3 graphs by a mixed hand and computer argument.
- **Partial result.** The Erdős-Gyárfás conjecture for P14-free graphs, and P_k-free for larger k, or a proof that the search cannot terminate (an infinite P_k-free graph with minimum degree 3 and no power-of-two cycle). Also: P13-free or P14-free graphs contain C4 or C8, which would extend the P12 result.
- **First milestone.** Independently reproduce k <= 13, plus the k <= 12 result for C4/C8, with certificate output and an independent checker. Then run k = 14 depth-first. Serial runtime grew about 23x from k = 12 to 13, so expect roughly 10-20 CPU-days before the new pruning.
- **Verification.** Search-tree certificate verified by an independent checker; optional DRAT/LRAT for SAT-encoded subtrees; Lean proof of the exhaustiveness lemma.
- **Compute precedent.** k = 13: 12h serial, 17 min on 72 cores (2025). Garcia 2026: DRAT-certified SAT search for n <= 23. Tranquilli 2026: certified exhaustive search over cubic bipartite graphs up to 58 vertices.
- **Race.** High. Five or more certificate-bearing Erdős-Gyárfás preprints appeared in May-Sep 2026 (Carr, Tranquilli, Garcia, Ducoffe-Dumitru). The IIT Dharwad group posed k >= 14 publicly. The ProofAtlas workspace is active, though on a different approach (Kotzig-transition arguments).
- **Main risk.** The search for k = 14 may not terminate, since an infinite P14-free counterexample cannot be ruled out a priori. Memory and time blow-up. Being scooped.
- **Card notes.** Builder: P13-free was proved by exhaustive search in 12 serial hours; P14 is the published next step with an estimated 10-20 CPU-days before new pruning; termination is not guaranteed; crowded area. Structure: exact finite search gives P14-free as a new infinite class if it terminates; termination is not guaranteed. Systems: public code; k=14 about 10-20 CPU-days but termination not guaranteed; high race. Skeptic: k=14 may not terminate, the last run hit memory limits, and the race is high.
- **Sources.** <https://arxiv.org/abs/2410.22842>, <https://github.com/rbsandeep/Erdos-Gyarfas>, <https://arxiv.org/abs/2508.19302>, <https://arxiv.org/abs/2605.22844>, <https://arxiv.org/abs/2609.28594>, <https://arxiv.org/abs/2609.04686>, <https://arxiv.org/abs/2608.02675>, <https://www.proofatlas.ai/collaboration/erdos-gyarfas-conjecture/>

#### `steiner-s26v-spectrum`: Existence spectrum of S(2,6,v) / (v,6,1)-BIBDs

Consensus 75.3, rank 22 of 52; route R5; subarea Designs, codes and finite geometry; status `verified`.

- **Statement.** S(2,6,v) exists for every admissible v (v = 1 or 6 mod 15, v >= 31) except v = 36 and 46, which are known not to exist.
- **Status.** Banakh-Hetman-Ravsky [arXiv:2511.05191](https://arxiv.org/abs/2511.05191) v3 (18 May 2026) list the Handbook's 29 undecided v and construct S(2,6,226) and S(2,6,441). That leaves 27: 51, 61, 81, 166, 231, 256, 261, 286, 316, 321, 346, 351, 376, 406, 411, 436, 471, 501, 561, 591, 616, 646, 651, 676, 771, 796, 801. [arXiv:2507.16009](https://arxiv.org/abs/2507.16009) v5 (Dec 2025) gives new systems only for orders already known to exist (96, 106, 111). No other 2025-26 resolution found.
- **Route.** Wilson's theorem plus explicit constructions leave a finite list. Constructions: 1-rotational or point-transitive difference families on chosen groups, or exact cover/SAT with a prescribed automorphism group. Nonexistence would need exhaustive search.
- **Partial result.** Each constructed value; or nonexistence under an assumed automorphism group (UNSAT plus LRAT).
- **First milestone.** Construct one open v from 231, 256, 261 (non-cyclic groups of order v or v-1), or prove that no S(2,6,51) has a given automorphism group.
- **Verification.** Direct pair-coverage check in Python; LRAT for UNSAT under an automorphism.
- **Compute precedent.** The 2025-26 computer searches above. Nonexistence of S(2,6,46) was shown by computer search [ref 6 in 2511.05191]; details not read.
- **Race.** High on the construction side: Banakh, Hetman and Ravsky have about 8 papers in 2024-26.
- **Main risk.** 51, 61 and 81 have resisted for decades. If some v does not exist, proving it is far beyond the S(2,6,46) precedent, so the full statement may be unreachable or false.
- **Card notes.** Builder: 27 open values; constructive-only in practice; 51, 61, 81 resisted for decades; an active group has eight papers in 2024-26. Structure: constructions of individual Handbook cells; the hard small orders 51/61/81 and nonexistence are out of reach. Systems: 27 frozen values, constructions trivially checkable; competing group active. Skeptic: constructive cells only; the Banakh group is publishing fast.
- **Sources.** <https://arxiv.org/abs/2511.05191>, <https://arxiv.org/abs/2507.16009>

#### `mms-k8`: Manickam-Miklos-Singhi conjecture, case k = 8

Consensus 75.0, rank 23 of 52; route R1; subarea Extremal set theory; status `partially`.

- **Statement.** For n >= 4k, every n reals with nonnegative sum have at least C(n-1,k-1) nonnegative k-subset sums. Target: k = 8, all n >= 32.
- **Status.** Hartke-Stolee [arXiv:1302.3636](https://arxiv.org/abs/1302.3636) (Feb 2013; EJC 2014) verified a stronger form for all k <= 7, with f(4..7) = 14, 17, 20, 23. They report they were 'not successful in extending our results to larger values of k due to ... computation time and memory'. Chowdhury-Sarkis-Shahriari [arXiv:1403.1844](https://arxiv.org/abs/1403.1844) prove n >= 8k^2; Pokrovskiy [arXiv:1308.2176](https://arxiv.org/abs/1308.2176) proves n >= 10^46 k. Blinovsky ([arXiv:1310.0989](https://arxiv.org/abs/1310.0989), 1510.01144) claims a full proof; I found no evidence the community accepts it (unverified). arXiv search (3 Oct 2026) found only variants (2605.22708, 2606.30486, 2606.30287); nothing addresses k = 8.
- **Route.** Two lemmas give the finite reduction. Chowdhury: if the deficiency is 0 at n, it is 0 at n+k. Bier-Manickam (via Baranyai): the deficiency is 0 whenever k divides n. So MMS for k = 8 is exactly 7 instances, n = 33..39. Method: Hartke-Stolee branch-and-cut over up-sets of 8-sets in the shifting poset, with LP-feasibility pruning. Their Lemma 6 uses g(n-k,k), so compute g(n,8) upward from n = 9. Alternative: prove the stronger f(8) = 26 (their Conjecture 2 predicts N_8 = 26) via n = 26..33. That has fewer 8-sets (C(33,8) = 13.9M versus C(39,8) = 61.5M) but only works if the stronger statement is true.
- **Partial result.** (i) Exact-arithmetic re-certification of k = 6 and 7, since Hartke-Stolee used floating-point CPLEX for k >= 6. (ii) g(n,8) for small n. (iii) Each of n = 33..39 separately.
- **First milestone.** Re-verify f(6) = 20 with exact rational LP and an exportable branch tree, then compute g(n,8) for n <= 24.
- **Verification.** Branch tree plus rational Farkas certificates at the leaves, checked by an independent checker (VIPR-like format). Lean for Chowdhury's lemma; the Baranyai step can be cited.
- **Compute precedent.** Hartke-Stolee k=7, n=22: over 100 days deterministic, a few hours with randomized propagation (2013 hardware plus the Open Science Grid).
- **Race.** Low: no follow-up computation found since 2014.
- **Main risk.** Search and memory blow-up from k = 7 to k = 8 (the 2013 attempt failed). Exact LP is slower than CPLEX. If f(8) > 26 the cheap route fails.
- **Card notes.** Builder: k=8 is exactly seven instances (n=33..39) by Chowdhury's lemma and divisibility; 2013 branch-and-cut failed at k=8 on 2013 hardware; exact re-certification of k=6,7 is new; low race. Structure: exact reduction to 7 instances; exact re-certification of k=6,7 is useful, but the 2013 k=8 attempt failed. Systems: VIPR-style branch tree with Farkas leaves; the 2013 attempt at k=8 blew up. Skeptic: the 2013 attempt failed, exact LP is slower, and Blinovsky's claim clouds the status.
- **Sources.** <https://arxiv.org/abs/1302.3636>, <https://arxiv.org/abs/1403.1844>, <https://arxiv.org/abs/1308.2176>, <https://arxiv.org/abs/1310.0989>

#### `barnette-faces-10`: Barnette's conjecture: certified re-check of faces<=8, then faces<=10 (3-connected)

Consensus 74.2, rank 24 of 52; route R2; subarea Structural and decomposition; status `verified`.

- **Statement.** Every 3-connected cubic planar bipartite graph is Hamiltonian.
- **Status.** Schnieders, [arXiv:2508.03531v1](https://arxiv.org/abs/2508.03531) (5 Aug 2025; still only v1). I read the full paper. Theorem 5.2: every connected cubic bipartite plane graph whose faces all have size at most 8 is Hamiltonian; it needs only 2-connectivity, which is automatic (Lemma 5.1). The corollary is that Barnette graphs with faces of size at most 8 are Hamiltonian. The paper calls the conjecture 'still open today'. Proof structure: take a minimal counterexample. Euler's formula gives n4 = n8 + 6. Lemmas 4.2-4.4 are hand-drawn flowcharts showing that a 4-face next to at most one 8-face, or an 8-face next to three or more 4-faces, contains one of 25 local configurations (Figs 6, 8-31). Each configuration is replaced by a smaller one. The computational Lemma 3.3 (SageMath, 339,068,624 cases in total; Fig 14 alone is 272.8M and Fig 26 is 65.4M) checks that every Hamiltonian cycle of the smaller graph lifts back. It does this by enumerating every way a cycle can use the boundary edges of the configuration.
- **Route.** Known infinite classes: faces of size at most 6 (Goodey 1975); faces of size at most 8 (Schnieders 2025); every face adjacent to at most 4 faces of size greater than 4 (Florek 2023, as cited in 2508.03531); duals whose 3-colouring has every red-green cycle containing a degree-4 vertex (Florek 2016; Alt-Payne-Schmidt-Wood 2016); Hertel's x-y-z-Hamiltonian equivalence. Route: reuse Schnieders' framework of an unavoidable set plus reducible configurations, with Hamiltonian-cycle lifting. For faces of size at most 10, Euler's formula gives n4 = n8 + 2*n10 + 6. That requires: (a) a new unavoidable set covering 4-faces next to 8- and 10-faces, closed by a discharging or Hall argument; (b) substitutions that keep 3-connectivity, or a separate reduction for 2- and 3-edge-cuts, because the 2-connected version is false at 10. Every case can be encoded as a SAT instance.
- **Partial result.** Hamiltonicity of 3-connected (or cyclically 4-edge-connected) Barnette graphs with faces of size at most 10, or an intermediate face-size class closed under the substitutions. Independently of that, a certificate-backed re-verification of the faces-<=8 theorem, which would close the gap left by the June 2026 bug fix.
- **First milestone.** Re-implement the Lemma 3.3 check independently for the 25 substitutions. For every boundary pattern, output either a Hamiltonian-cycle witness for the original neighbourhood or an LRAT-certified UNSAT for the smaller part. Machine-check that the substitutions in Lemmas 4.2-4.4 cover every possible configuration.
- **Verification.** Independent checker for Hamiltonian-cycle witnesses; cake_lpr/LRAT checks for UNSAT cases; Lean for the Euler/Hall counting and the case-split logic; cross-check case counts against the fixed Sage code.
- **Compute precedent.** Schnieders: 339M cases in SageMath on a single machine, no symmetry reduction, code admitted to be unoptimized. Kardoš 2020 (SIAM J. Discrete Math.): computer-assisted proof of the Barnette-Goodey conjecture. BGM 2022: exhaustive verification to 90 vertices.
- **Race.** Moderate. Schnieders (Tübingen, DFG SPP 2458) explicitly proposes extending to 10 or 12. Shao-Wu (2025) work nearby on the face-size-6 relatives. The ProofAtlas Barnette workspace is active (Aug 2026) but on a different track. The Goedgebeur group could extend the 90-vertex enumeration.
- **Main risk.** The case count may explode or fail to terminate at faces of size 10, as the author warns. Handling 3-connectivity inside a minimal-counterexample induction is a real mathematical obstacle, not only an engineering one. The neighbourhood-extension heuristic has no termination guarantee.
- **Card notes.** Builder: Schnieders' faces<=8 method is a direct precedent and its code had a bug fixed 2026-06-17 without a re-run, so a certified re-check is valuable; faces<=10 needs 3-connectivity-preserving reductions and may blow up. Structure: certified recheck of faces<=8 is solid; handling 3-connectivity at faces<=10 is a real mathematical obstacle. Systems: 25 substitutions with Hamiltonian-cycle witnesses or LRAT; faces<=10 has a 3-connectivity obstacle. Skeptic: re-verifying faces<=8 is solid; faces<=10 hits a 3-connectivity obstacle and the author is racing.
- **Sources.** <https://arxiv.org/abs/2508.03531>, <https://github.com/Tobias271828/barnette-graphs-with-faces-up-to-size-8-are-hamiltonian>, <https://arxiv.org/abs/2101.00943>, <https://arxiv.org/abs/2504.20706>, <https://arxiv.org/abs/2309.09578>, <https://www.proofatlas.ai/collaboration/barnette-conjecture/>

#### `turan-density-k4-minus`: Turán density of K_4^- (Frankl-Füredi 2/7 conjecture)

Consensus 74.1, rank 25 of 52; route R4; subarea Extremal graph theory and cages; status `partially`.

- **Statement.** Let K_4^- = {123,124,134}, the 3-graph on 4 vertices with 3 edges. Determine pi(K_4^-) = lim ex(n,K_4^-)/C(n,3). Frankl and Füredi conjectured pi(K_4^-) = 2/7, attained by the iterated blow-up of H_6.
- **Status.** 2/7 ~ 0.285714 <= pi(K_4^-) <= 0.286889: Falgas-Ravry & Vaughan, CPC 22 (2013) 21-54, Proposition 16 (Flagmatic). I read this in [arXiv:1110.1623](https://arxiv.org/abs/1110.1623). The Balogh-Clemen-Lidický survey (Surveys in Combinatorics 2022, [arXiv:2108.10406](https://arxiv.org/abs/2108.10406)) lists 0.28689 by Vaughan as best known. Earlier bounds: Baber-Talbot 0.2871 (CPC 2011, [arXiv:1004.3733](https://arxiv.org/abs/1004.3733)) and Razborov 0.2978. I found no 2023-2026 improvement (arXiv title search plus web search), but I read no 2025-2026 source that states the record.
- **Route.** Port the 2026 tetrahedron pipeline (exact flag certificate plus Razborov degree-stationarity, LP cutting planes and column generation, Lean check) to K_4^-, moving from 7 to 8 vertices. Feasibility check I computed: labeled K_4^- -free 3-graphs number 253 (n=5), 33,652 (n=6) and 35,333,735 (n=7). That gives at least ~7.0e3 unlabeled at n=7 and an extrapolated ~1e6-1e7 at n=8. This is the same scale as the 1,295,600 tetrahedron-free 7-vertex graphs KAIST handled.
- **Partial result.** Any exact certificate below 0.286889 is a new record. Small improvements have standalone value: the 2026 tetrahedron paper is the precedent.
- **First milestone.** Reproduce <= 0.2869 at 7 vertices with an exact rational certificate and an independent integer checker. Then run 8 vertices with stationarity constraints.
- **Verification.** Exact rational PSD check plus a coefficient sweep over all K_4^- -free 8-vertex 3-graphs. A Lean proof can reuse the Apache-2.0 3-graph flag-algebra library from github.com/taeyool/tetrahedron-turan.
- **Compute precedent.** Flagmatic 7-vertex certificates (FRV 2013). Baber-Talbot l=7. KAIST 2026 7-vertex tetrahedron SDP (1.3M constraints, Lean-verified).
- **Race.** High. The KAIST group's pipeline is generic for 3-graphs and was pushed as recently as 2026-10-02. FlagAlgebraToolbox (Bodnár, [arXiv:2601.06590](https://arxiv.org/abs/2601.06590)) uses K_4^- as an example object.
- **Main risk.** FRV state that they do not believe flag algebras alone can reach 2/7, because the extremal construction is an iterated blow-up. Gains may be only in the 4th decimal. The KAIST group may publish first.
- **Card notes.** Builder: 8-vertex level is about the size of the tetrahedron 7-vertex level already handled; Apache-2.0 Lean 3-graph library exists; gains likely tiny; the KAIST group is iterating. Structure: proven exact flag pipeline plus Lean library; gains are likely 4th-decimal and the KAIST group could publish first. Systems: KAIST pipeline and Lean 3-graph library port directly; 8-vertex SDP heavy; KAIST race. Skeptic: pipeline exists, but n=8 exceeds KAIST's scale and the KAIST group may publish first.
- **Sources.** <https://arxiv.org/abs/1110.1623>, <https://arxiv.org/abs/2108.10406>, <https://arxiv.org/abs/1004.3733>, <https://arxiv.org/abs/2609.27495>, <https://arxiv.org/abs/2601.06590>

#### `rado-3colour-families`: Exact 3-colour Rado numbers for ax+by=bz and ax+ay=bz

Consensus 71.4, rank 27 of 52; route R6; subarea Ramsey and related; status `verified`.

- **Statement.** Ahmed–Zaman–Bright Conjecture 1.1: for coprime a > b ≥ 3 with a²+a+b > b²+ab, R_3(ax+by=bz) = a³+a²+(2b+1)a+1. Conjecture 1.2: for coprime a, b with a odd and 3 ≤ a < b ≤ 2a−1, R_3(ax+ay=bz) = a³b.
- **Status.** Ahmed, Zaman, Bright, [arXiv:2505.12085](https://arxiv.org/abs/2505.12085) (v3 2025-10-26, SC² 2025) pose both conjectures. They prove the matching lower bound for Conjecture 1.1 and R_3(ax+ay=(a+1)z) ≥ a³(a+1) for odd a ≥ 7, with automated symbolic verification (AutoCase).
- **Route.** Prove the upper bounds symbolically for infinite subfamilies. SAT proofs for small a expose forced-colour chains; generalize them to symbolic a and check with SMT/AutoCase or Lean.
- **Partial result.** Conjecture 1.1 for b = 3 and all valid a, or Conjecture 1.2 for b = a+1 (where the lower bound already exists).
- **First milestone.** Extract DRAT and unit-propagation chains for R_3(ax+3y=3z) ≤ a³+a²+7a+1 over the computed range of a, find a uniform forcing argument, and verify it symbolically.
- **Verification.** DRAT for instances; symbolic case analysis checked by Z3 (linear integer arithmetic) or Lean.
- **Compute precedent.** Chang–De Loera–Wesley 2022 exact families (for example R_3(a(x−y)=bz) = a³); AZB 2025 AutoCase.
- **Race.** Low to moderate (Bright group).
- **Main risk.** Upper-bound casework may not be uniform in a. Notability is lower than the other candidates.
- **Card notes.** Builder: Symbolic generalization of SAT proofs has precedent (AutoCase); low notability; low race. Structure: SAT-to-symbolic generalization is credible if the forcing chains are uniform in a; minor conjecture. Systems: per-a DRAT plus symbolic generalisation; uniformity in a unproven. Skeptic: checkable but low notability; uniformity in a is unproven.
- **Sources.** <https://arxiv.org/abs/2505.12085>

#### `cyclic-colouring-delta5`: Borodin's Cyclic Colouring Conjecture, smallest open case Δ* = 5 (7 colours)

Consensus 70.7, rank 28 of 52; route R2; subarea Graph coloring; status `partially`.

- **Statement.** Every plane graph with maximum face size Δ* has a cyclic colouring (vertices sharing a face get distinct colours) with at most ⌊3Δ*/2⌋ colours. Smallest open case: Δ*=5 with 7 colours. Δ*=3 is the 4CT, Δ*=4 is Borodin's 6-colour theorem, Δ*=6 is Hebdige–Král'.
- **Status.** Hebdige–Král', [arXiv:1501.06624](https://arxiv.org/abs/1501.06624) v4 (2016), Table 1 of known upper bounds versus conjecture: Δ*=5 has 8 [Borodin–Sanders–Zhao, DM 1999] vs 7; Δ*=6 has 9 (their result, now matching); Δ*=7 has 11 vs 10; Δ*=8 has 13 vs 12; Δ*=9 has 15 vs 13; Δ*=10 has 17 vs 15. Best general bound ⌈5Δ*/3⌉ (Sanders–Zhao); asymptotic (3/2+ε)Δ* (Amini–Esperet–van den Heuvel). Dvořák–Hebdige–Hlásek–Král'–Noel (EJC 2020, [arXiv:1603.06722](https://arxiv.org/abs/1603.06722)): the Plummer–Toft Δ*+2 conjecture for 3-connected graphs is proved for Δ*=3, 4, 16, 17 and ≥18. At Δ*=5 it also gives 7, so the 3-connected Δ*=5 case is open as well. Jendrol'–Soták (DM 2020, [arXiv:2009.10436](https://arxiv.org/abs/2009.10436)): it suffices to prove Borodin's conjecture for subdivisions of simple 3-connected plane graphs. I found no 2024-2026 paper changing the Δ*=5 entry, but I did not find a 2025-2026 source restating it either.
- **Route.** This is the purest 4CT-template target in the set. Hebdige–Král' proved Δ*=6 with 103 discharging rules and 193 reducible configurations. Reducibility was by hand. The final-charge analysis for 5- and 6-faces was computer-checked, with three independent programs (one public, plus an arXiv ancillary). For Δ*=5, cyclic-colouring reducibility is colour extension over the face-adjacency constraint graph of the configuration. That is finite and SAT-checkable, possibly with Kempe-type recolouring because 7 is tight. Run BDDP-style LP discharging over a growing library of SAT-certified reducible configurations, first restricted to 3-connected graphs (the Plummer–Toft Δ*=5 case). By the Jendrol'–Soták reduction, the 3-connected work feeds the general case.
- **Partial result.** Cyclic 7-colouring for 3-connected plane graphs with Δ*=5, which is Plummer–Toft at Δ*=5. Or 7 colours for Δ*=5 graphs without adjacent 5-faces. Or improving Δ*=7 from 11 to 10, or Δ*=8 from 13 to 12.
- **First milestone.** Independently reproduce Hebdige–Král' Δ*=6: re-encode the 193 configurations, SAT-certify their reducibility (it was by hand), and re-run the charge analysis exactly. Then set up the Δ*=5, 7-colour LP and record which configurations it requests.
- **Verification.** LRAT certificates for each configuration's extension property, an exact LP or charge verifier, and an independent re-implementation. A Lean formalization could reuse hypermap infrastructure from the Lean 4CT ports.
- **Compute precedent.** Hebdige–Král' 2016 (computer-verified charge analysis; http://www.ucw.cz/~kral/cyclic-six/ and arXiv ancillary). Dvořák et al. 2020 for Plummer–Toft 16 and 17.
- **Race.** Low. Král' and Hebdige moved on. Jendrol', Soták and Horňák (Košice) are active in facial colouring.
- **Main risk.** 7 colours is tight at Δ*=5, so like the 4CT, local extension reducibility may fail without Kempe arguments, which are weak for cyclic colouring. The unavoidable set could be very large.
- **Card notes.** Builder: Closest 4CT analogue (Hebdige-Kral' did Delta*=6 with 193 configurations); 7 colours is tight so local reducibility may fail; status source is 2016-2020. Structure: follows the 4CT template, but 7 colours is tight, so C-reducibility may fail without Kempe arguments; SAT-certifying Hebdige-Kral' is modest. Systems: 193 Hebdige-Kral' configs give frozen obligations; 7 is tight, so local reducibility may fail. Skeptic: clean 4CT template; 7 is tight, the only status source is from 2016 and Kempe arguments may be needed.
- **Sources.** <https://arxiv.org/abs/1501.06624>, <https://arxiv.org/abs/1603.06722>, <https://arxiv.org/abs/2009.10436>

#### `steiner-s27v-s28v-spectra`: Existence spectra of S(2,7,v) and S(2,8,v)

Consensus 70.6, rank 29 of 52; route R5; subarea Designs, codes and finite geometry; status `partially`.

- **Statement.** S(2,7,v) and S(2,8,v) exist for all admissible v outside known exceptions; the Handbook leaves finite undecided lists.
- **Status.** Hetman [arXiv:2604.04975](https://arxiv.org/abs/2604.04975) v3 (13 Apr 2026): the Handbook lists 21 undecided v for k = 7 and 38 for k = 8. He resolves 505 and 589 (k = 7) and 624 (k = 8); S(2,8,225) was resolved in [arXiv:2509.10673](https://arxiv.org/abs/2509.10673). That leaves 19 open for k = 7 and 36 for k = 8, assuming no other resolutions (not checked exhaustively). Rosin's CPro1 ([arXiv:2501.17725](https://arxiv.org/abs/2501.17725), Jan 2025; [arXiv:2505.23881](https://arxiv.org/abs/2505.23881), May 2025) solved open Handbook instances in 7 of 16 design types: weighing matrices, equidistant permutation arrays, packing arrays, balanced ternary designs, Florentine rectangles, Bhaskar Rao designs. A 2026 follow-up ([arXiv:2603.00174](https://arxiv.org/abs/2603.00174)) improves constant-weight codes. I did not check which CPro1 families have a finite open list.
- **Route.** Constructive search (difference families, LLM-generated heuristics).
- **Partial result.** Individual constructions.
- **First milestone.** One open S(2,7,v) via a difference family on a non-cyclic group.
- **Verification.** Direct design check.
- **Compute precedent.** Hetman 2025-26 searches; CPro1.
- **Race.** High: Hetman (Banakh, Ravsky) and Rosin, both active in 2026.
- **Main risk.** Constructive-only; possible nonexistence cases are unprovable; heavy competition.
- **Card notes.** Builder: 19 and 36 open values; constructive-only; active groups (Hetman, CPro1); remaining counts not exhaustively checked. Structure: positive-only table cells; heavy competition from Hetman and CPro1. Systems: construction-only; Hetman and CPro1 racing. Skeptic: positive-only, small value per cell, Hetman and CPro1 competing.
- **Sources.** <https://arxiv.org/abs/2604.04975>, <https://arxiv.org/abs/2509.10673>, <https://arxiv.org/abs/2511.20708>, <https://arxiv.org/abs/2501.17725>, <https://arxiv.org/abs/2505.23881>, <https://arxiv.org/abs/2603.00174>

#### `caccetta-haggkvist-constant`: Caccetta-Häggkvist triangle case: certified constant below 0.3465 (and below the unpublished 0.3388)

Consensus 70.3, rank 30 of 52; route R4; subarea Structural and decomposition; status `partially`.

- **Statement.** Every n-vertex digraph with no loops or parallel arcs and minimum out-degree >= n/3 has a directed cycle of length <= 3. Equivalently, every oriented graph with min out-degree >= n/3 has a directed triangle. Let c* be the infimum of c such that min out-degree >= cn forces a directed triangle. The conjecture says c* = 1/3.
- **Status.** Published record c* <= 0.3465: Hladký-Král'-Norin, Combinatorica 37 (2017) 49-76 ([arXiv:0908.2791v4](https://arxiv.org/abs/0908.2791), 2016-02-22). It improved 0.3532 (Hamburger-Haxell-Kostochka) and 3-sqrt7 ~ 0.3542 (Shen). Section 5.2 of HKN says de Joannis de Verclos, Sereni and Volec reached 0.3388 in March 2014 using 6-vertex flags. Grzesik-Volec ([arXiv:2102.12830v2](https://arxiv.org/abs/2102.12830), updated 2024-01-18) repeat 0.3388 but cite it as 'personal communication' (ref [18]), so it is unpublished. I found no published improvement between 2017 and 2026 in an arXiv API listing of every paper mentioning 'Caccetta' up to Aug 2026. ProofAtlas (status checked 2026-08-02) lists the general conjecture as open. Related: Lichiardopol's min-semidegree version reaches 0.343545. Razborov proved the n/3 case for digraphs avoiding three specific 4-vertex digraphs (cited in HKN).
- **Route.** HKN's proof is not pure flag algebra. It uses 4-vertex flags, a minimal-counterexample induction and the Chudnovsky-Seymour-Sullivan acyclicity lemma, with coefficients found by an iterative LP in QSopt. Route: rebuild it as an infeasibility certificate over oriented graphs with no directed triangle. Impose min out-degree >= c as pointwise positivity on 1-vertex-type flags, or reuse HKN's polytope R(c). Go to 6-7 vertex flags (my rough estimate: ~1e5 such oriented graphs on 7 vertices, so cheap). Add HKN-style auxiliary inequalities, round to an exact rational certificate, and binary-search c.
- **Partial result.** Any certified c < 0.3465 beats the published record, but its value depends on beating the unpublished 0.3388. A certified c < 0.3388 stands alone and is paper-grade.
- **First milestone.** An exact rational certificate reproducing c <= 0.3465 (5-6 vertex flags), checked by an independent exact-arithmetic checker. Then push to 7 vertices and test whether 0.3388 is beaten.
- **Verification.** Exact rational SDP certificate: PSD via LDL^T over Q plus an exhaustive coefficient sweep over all m-vertex oriented graphs with no directed triangle. Optional Lean proof by extending the Jeong et al. flag-algebra library (currently graphs and 3-graphs) to oriented graphs.
- **Compute precedent.** HKN: 4-vertex flags, QSopt LP, Maple check of 'several hundred' exact operations. dJdV-S-V: 6-vertex flags, unpublished. KAIST 2026: cutting planes plus column generation solved a 1.3M-constraint 7-vertex flag SDP.
- **Race.** Moderate. Volec and de Joannis de Verclos are active in flag algebras (Local flag algebras, [arXiv:2607.12461](https://arxiv.org/abs/2607.12461), Jul 2026) and could publish 0.3388. The KAIST group has a reusable pipeline. ProofAtlas's AI collaboration targets the general conjecture, not the constant.
- **Main risk.** Saturation of the 6-8 vertex flag hierarchy is unknown (unverified). HKN report that extra induction hypotheses gave no gain. The existence of many extremal configurations at n/3 means flag algebras alone are unlikely to reach 1/3 (my inference, not confirmed from a source). The unpublished 0.3388 creates a priority hazard.
- **Card notes.** Builder: Exact flag-algebra certificates on oriented graphs; must beat an unpublished 0.3388 to matter; 7-vertex flags cheap; Lean flag library would need an oriented-graph instance. Structure: HKN also relies on human induction and the CSS lemma; flag-hierarchy gains are unknown; priority hazard from the unpublished 0.3388. Systems: exact SDP certs; HKN's induction and CSS lemma are not pure flag algebra; 0.3388 priority hazard. Skeptic: the unpublished 0.3388 is a priority hazard and flag saturation is unknown.
- **Sources.** <https://arxiv.org/abs/0908.2791>, <https://arxiv.org/abs/2102.12830>, <https://arxiv.org/abs/1112.3477>, <https://arxiv.org/abs/2008.09171>, <https://www.proofatlas.ai/collaboration/caccetta-haggkvist-conjecture/>

#### `thrackle-dumbbell-bound`: Conway's thrackle conjecture: better linear bound via finite dumbbell checks

Consensus 70.1, rank 31 of 52; route R1; subarea Additive and geometric combinatorics; status `verified`.

- **Statement.** Every thrackle (a drawing in which every pair of edges meets exactly once) on n vertices has at most n edges. Equivalently C := sup t(n)/n = 1. Best known: 1 ≤ C ≤ 1.393.
- **Status.** Hernández-Vélez, Kynčl, Salazar, [arXiv:2506.11808](https://arxiv.org/abs/2506.11808) (2025-06-13): 'Conway's conjecture remains open; the best bound known is m ≤ 1.393n.' FrontierMath 'Conway's Thrackle Conjecture' page (read 2026-10-03): Unsolved, seeking a counterexample. teorth optimizationproblems constant 78a gives 1 ≤ C ≤ 1.393 (Xu).
- **Route.** Fulek–Pach ([arXiv:1002.3904](https://arxiv.org/abs/1002.3904)), Theorem 1: if no dumbbell DB(c',c'',l') with even 6 ≤ c' ≤ c'' ≤ c and −c'/2 ≤ l' ≤ l is thrackleable, then t(n) ≤ τ(c,l)n, and τ(c,l) → 1. Thrackleability of a fixed graph is decidable: choose a crossing order along each edge and test planarity of the planarization. They did c = 6, l = 0 and got 167/117. From their formula I compute τ(8,0) = 71/51 ≈ 1.3922 (below 1.393), τ(8,2) ≈ 1.358 and τ(10,2) ≈ 1.331. Separately, Fulek–Pach ([arXiv:1708.08037](https://arxiv.org/abs/1708.08037), Remark 2) state that the conjecture for n ≤ 11 would give 1.3847(n−1).
- **Partial result.** A certified finite list of non-thrackleable dumbbells that yields a new record linear bound. A counterexample would be checked exactly by the FrontierMath verifier.
- **First milestone.** Certify Conway's conjecture for all graphs on ≤ 11 vertices. This is the finite input Remark 2 assumes, and is equivalent to: no thrackleable theta or dumbbell on ≤ 11 vertices (for example DB(6,8,−2) and DB(6,8,−3), with ≤ 12 edges, the same size as DB(6,6,0) handled in 2010). Then write out Remark 2's discharging in full to get t(n) ≤ 1.3847(n−1). Next step: DB(6,8,−3..0) and DB(8,8,−4..0) for τ(8,0).
- **Verification.** SAT encoding of a thrackle drawing: a crossing permutation per edge plus planarity of the planarization, either with lazily added Kuratowski clauses whose witnesses are checked independently, or a face-tracing Euler encoding. UNSAT certified by DRAT/LRAT; Lean for the τ arithmetic.
- **Compute precedent.** Fulek–Pach 2011: backtracking plus PIGALE planarity tests for DB(6,6,l'), −3 ≤ l' ≤ 0. Bergold–Scheucher SAT framework for simple drawings ([arXiv:2504.02650](https://arxiv.org/abs/2504.02650)).
- **Race.** Moderate. FrontierMath exposes the counterexample side to AI labs, and the constant is listed on teorth's optimization list. I found no 2025–26 paper on the dumbbell route.
- **Main risk.** Planarity is awkward to encode in SAT. DB(8,8,0) has 16 edges and roughly 100 crossings, so the search may blow up. The gains are marginal (1.393 to 1.385 or 1.392). Remark 2 is only a sketch.
- **Card notes.** Builder: Fulek-Pach reduce the linear bound to finitely many dumbbell non-thrackleability checks; SAT encoding of planarity is awkward; gains marginal (1.393 to 1.385). Structure: finite dumbbell checks convert to a linear bound; planarity in SAT is awkward and gains are marginal. Systems: dumbbell list gives frozen UNSATs; the planarity encoding is a trusted reduction; Remark 2 is a sketch. Skeptic: marginal constant gain; Remark 2 is only a sketch; planarity encoding is awkward.
- **Sources.** <https://arxiv.org/abs/2506.11808>, <https://epoch.ai/frontiermath/open-problems/thrackles>, <https://teorth.github.io/optimizationproblems/constants/78a.html>, <https://arxiv.org/abs/1002.3904>, <https://arxiv.org/abs/1708.08037>

#### `sensitivity-vs-degree`: Sensitivity versus degree for Boolean functions (Epoch FrontierMath Open Problem)

Consensus 68.7, rank 33 of 52; route R5; subarea Other; status `verified`.

- **Statement.** Epoch prompt, quoted: 'Construct a multilinear, integer-coefficient function P, on n variables, with 1 < n <= 100, with degree deg(P) > 1, that is Boolean on the cube, i.e., P(x) = 0 or 1 for all x in {0,1}^n, and that has |P(0,...,0) - P(1,0,...,0)| + ... + |P(0,...,0) - P(0,...,0,1)| = deg(P)^a for some a > log(6)/log(3).' Equivalently: a Boolean f with s(f) = deg(f)^a, a > log_3 6 ~ 1.6309.
- **Status.** The Epoch page (accessed 2026-10-03) shows 'Unsolved', tagged Construction - Finite, Improved Bound, Solid result. The record exponent is log_3 6 from Kushilevitz's h on 6 variables (deg 3, s = 6, iterated; Hatami-Kulkarni-Pankratov Ex. 5.4). I checked h exactly: Boolean, s = 6 at 0, its 10 cubic monomials form a 2-(6,3,2) design with automorphism group of order 60. Upper side: s <= bs <= deg^2 (Tal), improved by Proskurin ([arXiv:2101.08600](https://arxiv.org/abs/2101.08600)) to bs <= deg^2/(sqrt10-2) ~ 0.86 deg^2. Epoch's web text says '~0.83' but its PDF writeup says 0.86. The writeup cites Amano (BEATCS 101, 2010): no fully sensitive (n=10, deg=4) function exists, so the next candidate base is (n=14, deg=5). Block sensitivity vs sensitivity: best separation bs = (2/3)s^2 - (1/3)s (Ambainis-Sun, [arXiv:1108.3494](https://arxiv.org/abs/1108.3494)); upper bs <= s^4/(sqrt10-2) (Huang plus Proskurin). That gap is still open; no 2025-2026 source checked.
- **Route.** Find an f with f(0)=0, f(e_i)=1 for all i (fully sensitive at the origin) and deg <= d, with n > d^1.6309. Targets: (14,5), (19,6), (24,7), (30,8), (37,9). WLOG n = s, by setting insensitive variables to 0. For (14,5), f is determined by its 3473 values on sets of size <= 5, so it can be encoded for SAT/pseudo-Boolean/ILP with S_14 symmetry breaking. I ran a floating-point LP: the symmetrization relaxation (p(0)=0, p(1)=1, 0<=p(k)<=1, deg p <= d) is feasible for (14,5) and (15,5), so there is no cheap univariate obstruction. My own suggestion: a symmetric ansatz. Kushilevitz's design is invariant under A5 ~ PSL(2,5) on 6 points; try PSL(2,13) on the 14 points of PG(1,13).
- **Partial result.** A DRAT/LRAT-certified proof that no (14,5) base exists, possibly under stated symmetry, extends Amano's (10,4) result and has modest standalone value. Finding one solves the Epoch problem outright: (14,5) gives exponent log14/log5 ~ 1.6397. Composition then gives an infinite family, since degree and full sensitivity at 0 multiply.
- **First milestone.** Re-derive Amano's (10,4) non-existence with a proof-producing SAT encoding checked by cake_lpr or drat-trim. Then run (14,5) restricted to functions invariant under a transitive group on 14 points.
- **Verification.** For an explicit solution: exact Möbius transform on 2^14 points (degree and Booleanity) and a sensitivity count. Trivial and exact. For non-existence: LRAT-checked UNSAT.
- **Compute precedent.** Amano 2010 exhaustive search; Stepanovs 2012 constrained search for (10,4); Proskurin 2021 interpolation plus LP on (10,4); Maitra et al. 2021 (up to 10 variables).
- **Race.** High. The problem has been on Epoch's AI benchmark of open problems since early 2026.
- **Main risk.** (14,5) may not exist, and exhaustive search over ~2^3473 assignments with S_14 symmetry may hit a wall. Restricted-symmetry UNSAT results are only partial.
- **Card notes.** Builder: A (14,5) base would solve the Epoch problem via composition and is trivially checkable; it may not exist and exhaustive search is far beyond reach; symmetric-ansatz UNSATs are partial. Structure: perfect checkability, but full (14,5) search is infeasible; restricted-symmetry UNSAT has modest value. Systems: perfect checker both ways, but (14,5) search is huge and partials are symmetry-restricted. Skeptic: near all-or-nothing; restricted UNSAT is minor and the problem is an AI-benchmark target.
- **Sources.** <https://epoch.ai/frontiermath/open-problems/degree-sensitivity-boolean>, <https://epoch.ai/files/open-problems/degree-sensitivity-boolean.pdf>, <https://arxiv.org/abs/2101.08600>, <https://arxiv.org/abs/1108.3494>, <https://theoryofcomputing.org/articles/gs004/gs004.pdf>

#### `hadwiger-alpha2`: Hadwiger's conjecture for graphs with independence number 2 (Plummer–Stiebitz–Toft; Seymour's matching strengthening)

Consensus 68.5, rank 34 of 52; route R3; subarea Graph coloring; status `verified`.

- **Statement.** HC_{α=2}: every graph G with α(G)=2 has a K_{χ(G)} minor. This is equivalent, for minimum counterexamples, to had(G) ≥ |V(G)|/2. Seymour's strengthening SHC: there is a K_{χ(G)} model with all branch sets of size at most 2. Related: Linear-CM (a connected matching of linear size, equivalent to had ≥ (1/3+ε)n) and 4-CM (Füredi et al.: at least 4t−1 vertices force a connected matching of size t).
- **Status.** Costa–Luu–Wood–Yip, [arXiv:2512.17114](https://arxiv.org/abs/2512.17114) v2 (2025-12-22), a survey plus new results: HC_{α=2} is 'a key open case'. HC_{n/2} 'remains open'. 'We have computationally verified Conjecture 10 (CDM: every connected α=2 graph has a non-empty connected dominating matching) for all graphs up to 11 vertices', and CDM implies SHC implies HC. Plummer–Stiebitz–Toft proved SHC_{n/2} for inflations of graphs on at most 11 vertices. 'It is not known if every graph on six vertices is SHC- (or even HC-) unavoidable'. All graphs on at most 5 vertices are CDM-unavoidable (Kriesell). W5 is HC-unavoidable (Bosse). Carter (Experimental Math 2024, [arXiv:2211.00259](https://arxiv.org/abs/2211.00259)) 'computationally proved' a list of 33 unavoidable graphs on 7–9 vertices, plus K8. Carter–Yip, [arXiv:2605.28050](https://arxiv.org/abs/2605.28050) (2026-05): HC holds for {co-claw, co-gem}-free and {fork, antifork}-free graphs. Scully–Song, [arXiv:2510.12564](https://arxiv.org/abs/2510.12564) (2025): a dominating-HC variant for several H-free classes. Norin–Seymour, JCTB 176 (2026): dense minors when α=2. Yip, [arXiv:2512.01401](https://arxiv.org/abs/2512.01401): dense matchings, related to Seymour's (1/3+ε) problem.
- **Route.** Use H-unavoidability as an infinite-class target. Prove HC (or SHC or CDM) for all α=2 graphs that are H-free, for each 6-vertex graph H with α(H) ≤ 2 not yet covered. A 6-vertex H is already covered if it is an induced subgraph of W5, B7, one of Carter's 33 graphs, K8, or the complement of K1,6. Carter's proofs combine minimum-counterexample structure (Plummer–Stiebitz–Toft properties: complement has diameter 2, connectivity bounds) with computer case analysis over finite neighbourhoods. Those computations can emit certificates: minor models, connected dominating matchings, or SAT proofs that a local configuration cannot occur. Separately, extend exhaustive CDM verification beyond 11 vertices; graphs with α ≤ 2 are complements of triangle-free graphs, generated with nauty's triangle-free option. Each graph gets a polynomial-time-checkable matching certificate.
- **Partial result.** Unavoidability of one or more uncovered 6-vertex graphs, with the goal that every 6-vertex graph is HC-unavoidable, which the survey says is unknown. Also: CDM verified for n ≤ 13 or 14 with per-graph certificates, or a counterexample to CDM, which would be notable.
- **First milestone.** Compute the explicit list of 6-vertex graphs with α ≤ 2 that are not induced subgraphs of any known unavoidable graph. This is a quick nauty and Python job and defines the frontier exactly. Then attempt Carter's method on the smallest uncovered case.
- **Verification.** Re-runnable enumeration with per-graph certificates (matching or minor model), SAT/LRAT proofs for the finite local case analyses, and a human-checkable structural wrapper. Small statements are Lean-formalizable since only finite graphs and independence number are involved.
- **Compute precedent.** Carter 2022/2024 (mostly computer-assisted). Costa–Luu–Wood–Yip 2025 (CDM up to 11 vertices; computer checks on the M22 graph). Plummer–Stiebitz–Toft inflations up to 11 vertices.
- **Race.** Moderate to high: Wood, Yip, Carter (Monash), Song and Scully (UCF), Norin–Seymour.
- **Main risk.** The full conjecture is considered as hard as general Hadwiger (Seymour). Unavoidability results are infinite-class but may be seen as incremental. Small-n enumeration is only evidence, because no minimum-counterexample size bound exists.
- **Card notes.** Builder: Carter's computer-assisted unavoidability proofs are a direct precedent; each uncovered 6-vertex H is a new infinite class; structural wrapper stays human. Structure: H-unavoidability is a true infinite class for a key HC case, and Carter's computer method precedent applies. Systems: frontier list is exact; CDM matchings check in poly time; unavoidability wrapper is human. Skeptic: well-defined frontier, but the structural wrapper is prose and Monash/UCF are active.
- **Sources.** <https://arxiv.org/abs/2512.17114>, <https://arxiv.org/abs/2211.00259>, <https://arxiv.org/abs/2605.28050>, <https://arxiv.org/abs/2510.12564>, <https://arxiv.org/abs/2512.01401>

#### `antimagic-trees`: Antimagic labeling conjecture (Hartsfield-Ringel) for trees

Consensus 66.4, rank 35 of 52; route R6; subarea Structural and decomposition; status `verified`.

- **Statement.** Every tree other than K2 has a bijection f: E -> {1,...,|E|} under which the vertex sums (sum of labels on incident edges) are pairwise distinct.
- **Status.** Meng, [arXiv:2608.23881](https://arxiv.org/abs/2608.23881) (24 Aug 2026): every tree of odd order with at most two vertices of degree 2 is edge-graceful, which implies antimagic. Method: zero-sum block partitions of Z_n combined with perfect and hooked Langford sequences. The residual case analysis is verified symbolically for all odd n <= 5001 and 'holds uniformly beyond'. The construction was also re-checked on all 2,245,070 odd-order trees with at most 25 vertices and exactly two degree-2 vertices. Certificates are on Zenodo (doi 10.5281/zenodo.22085671). The abstract says this 'enlarges the family of trees known to be antimagic'. Sierra-Liu-Toy, [arXiv:2307.16836](https://arxiv.org/abs/2307.16836) (2023): Kaplan-Lev-Roditty (2009) and Liang-Wong-Zhu (2014) proved trees with at most one degree-2 vertex are antimagic; this paper extends that to forests. Lozano-Mora-Seara-Tey, [arXiv:1905.06595](https://arxiv.org/abs/1905.06595) (DMGT 42 (2022)): trees whose even-degree vertices induce a path; the abstract says the conjecture 'remains open, even for trees'. Lozano-Mora-Seara-Tey, [arXiv:1812.06715](https://arxiv.org/abs/1812.06715): caterpillars.
- **Route.** The zero-sum partition method (Kaplan-Lev-Roditty), extended by Meng with Langford sequences, reduces each class to explicit arithmetic constructions with a finite residual case split. Computers find partitions for small parameters and check parametric families symbolically. Lean can verify the parametric constructions because they are elementary integer arithmetic. Edge-graceful labelings cannot exist for even-order trees, so the even-order case needs a direct antimagic construction. Distinct integer sums is a weaker requirement than distinct sums mod p, which gives more freedom.
- **Partial result.** Antimagic for all trees with exactly two degree-2 vertices of even order. The adjacent case is already covered by the 'even-degree vertices induce a path' result, so the open case is non-adjacent. Further steps: odd order with three degree-2 vertices, or trees with at most k degree-2 vertices.
- **First milestone.** Exhaustively verify antimagic labelings, stored as certificates, for all even-order trees up to about 26 vertices with exactly two non-adjacent degree-2 vertices. In parallel, adapt Meng's block-partition construction to integer, non-modular sums and state the residual case split explicitly.
- **Verification.** Each labeling is checked directly. For the infinite family: a symbolic check over parameter regimes plus a Lean formalization of the uniform construction, which closes the 'holds uniformly beyond' step that Meng argues by hand.
- **Compute precedent.** Meng 2026: symbolic checks for odd n <= 5001 plus 2.2M trees. Branson-Sutton-Yan 2023: all trees with at most 25 vertices.
- **Race.** Moderate to high. Meng (Aug 2026, certificate-heavy preprint), the Daphne Liu group, Chang-Pan (Aug 2026), Lozano-Mora-Seara-Tey, and Beaudoire-Bentz-Picouleau (several 2025-2026 antimagic papers). No ProofAtlas workspace.
- **Main risk.** Meng's result is an unrefereed Aug 2026 preprint whose uniform step is argued by hand. The even-order case may not fit block partitions at all. The result is incremental relative to the full tree conjecture.
- **Card notes.** Builder: Zero-sum/Langford constructions reduce classes to arithmetic with finite residual checks; even order needs a new construction; open status of the even case is inferred. Structure: elementary arithmetic constructions are Lean-friendly, but the even-order case may not fit block partitions; incremental. Systems: labelings trivially checkable; the even-order general construction needs a new idea. Skeptic: builds on an unrefereed Aug 2026 preprint; the even-order case may not fit block partitions; crowded.
- **Sources.** <https://arxiv.org/abs/2608.23881>, <https://arxiv.org/abs/2307.16836>, <https://arxiv.org/abs/1905.06595>, <https://arxiv.org/abs/1812.06715>, <https://dl.acm.org/doi/10.1145/3594805.3607133>, <https://arxiv.org/abs/2608.11723>

#### `mols-spectrum`: MOLS lower-bound spectra: N(n) >= 4 and N(n) >= 5 for n >= 11

Consensus 65.7, rank 37 of 52; route R5; subarea Designs, codes and finite geometry; status `partially`.

- **Statement.** N(n) >= 4 for all n >= 11, and N(n) >= 5 for all n >= 11. Phrasing from n >= 11 avoids order 10, which blocks every N(n) >= t statement.
- **Status.** I derived the open sets from Table 1 (n < 500) of Miller-Abel-Valkov-Fraser, Symmetry 16(12):1678 (Dec 2024). N >= 3: only n = 10 open. N >= 4: n = 10, 22 (22 is the only one >= 11). N >= 5: n = 10, 14, 15, 20, 22, 26, 30, 34, 38, 46 (9 values >= 11). N >= 6: 26 values from 10 up to 74. Improvements since the Handbook: N(14) >= 4 (Todorov 2012), N(18) >= 5 and N(60) >= 5 (Abel 2015), N(35) >= 6 (Janiszczak-Staszewski 2019), N(54) >= 8 and N(96) >= 10 ([arXiv:2412.00480](https://arxiv.org/abs/2412.00480)). 2025-26 arXiv work on MOLS is SAT on order 10 (2509.09633, 2605.02132); no new lower bounds found.
- **Route.** Constructive: quasi-difference matrices and V(m,t) vectors, difference matrices with an assumed automorphism, SAT. N(22) >= 4 is a TD(6,22) search.
- **Partial result.** Any single new value, e.g. N(22) >= 4 or N(20) >= 5.
- **First milestone.** 4 MOLS of order 22 under a prescribed group action, or UNSAT for a specific symmetric ansatz (checkable but only partial).
- **Verification.** Direct orthogonality check; LRAT for ansatz UNSAT.
- **Compute precedent.** Todorov 2012 (4 MOLS(14), computer search); Abel 2015 (5 MOLS(18)).
- **Race.** Moderate: Abel; Janiszczak-Staszewski; Bright's SAT group (focused on order 10).
- **Main risk.** If N(22) = 3 the statement is false and the proof is out of reach. Constructive-only progress.
- **Card notes.** Builder: N(n)>=4 for n>=11 reduces to N(22)>=4, a single long-open construction; N(n)>=5 has nine orders; open sets derived from a 2024 table. Structure: N(22)>=4 has resisted searches; constructive-only, with few targets. Systems: N(22)>=4 is a single hard search; ansatz UNSATs are weak partials. Skeptic: N(22)>=4 has resisted for decades; open set derived from a table.
- **Sources.** <https://doi.org/10.3390/sym16121678>, <https://eprints.gla.ac.uk/343648/1/343648.pdf>, <https://arxiv.org/abs/2412.00480>, <https://arxiv.org/abs/2509.09633>, <https://arxiv.org/abs/2605.02132>

#### `lonely-runner-16`: Lonely Runner Conjecture, next open case (16 runners)

Consensus 65.3, rank 38 of 52; route R1; subarea Additive and geometric combinatorics; status `verified`.

- **Statement.** For any k distinct positive integer speeds v_1..v_k there is a real t with ||t v_i|| >= 1/(k+1) for all i (k+1 runners). Target: 16 runners (k = 15 speeds).
- **Status.** 8 runners: Rosenfeld [arXiv:2509.14111](https://arxiv.org/abs/2509.14111) (Sep 2025; Math. Comp. to appear per later citations). 9 runners: Rosenfeld [arXiv:2512.01912](https://arxiv.org/abs/2512.01912) (v2 Jan 2026) and Trakulthongchai [arXiv:2511.22427](https://arxiv.org/abs/2511.22427), which also does 10 runners (v2 Apr 2026; EJC 33(2) (2026) P2.46). 11-13 runners: Sungkawichai-Trakulthongchai [arXiv:2604.23906](https://arxiv.org/abs/2604.23906) (v1 26 Apr 2026, v2 1 Sep 2026; thanks referees; the paper indexes by speeds, k in {10,11,12}). 14 and 15 runners: Allikvere [arXiv:2609.02604](https://arxiv.org/abs/2609.02604) (v1 2 Sep 2026 covered 14 only; v2 24 Sep 2026 adds 15). That claim is pending and not refereed; the paper says 'The full computation has not been independently reimplemented or formally verified.' The next open case is 16 runners.
- **Route.** Per-n reduction, in three steps. (1) Malikiosis-Santos-Schymura Theorem A, assuming LRC for fewer runners, bounds the speed product of a primitive counterexample. The log bounds are about 338, 435 and 546 for k = 10, 11, 12. Allikvere's Gram-Schmidt/KZ bound gives 341 for k = 13 (MSS gives 670) and about 402 for k = 14 (MSS gives about 810). (2) For each prime p, an exhaustive search modulo p (sieve, binary lifting, gcd test) shows J(k,p) is empty, which forces p to divide the product. (3) Once the product of such primes exceeds the bound, there is no counterexample. Tight tuples such as (1..k) need extra arguments: a polynomial method when k+1 is prime, or special handling when it is composite. For 16 = 2^4 neither published shortcut applies directly.
- **Partial result.** An independent reimplementation or certificate checker for the 14-15 runner claim, or a Lean-verified checker. For 16 runners, each prime p with J(15,p) empty is a standalone lemma.
- **First milestone.** Re-verify LRC(13) (14 runners, 61 primes up to 547) from the Zenodo artefacts with an independent C++ search plus a Lean proof of the reduction lemma.
- **Verification.** The per-prime searches are reproducible logs, not short certificates, so trust comes from independent reimplementation. The reduction lemma (Rosenfeld Lemma 6 / SuTr Prop 2.7) is elementary and formalisable. The MSS and Allikvere product bounds use lattice geometry and are hard to formalise.
- **Compute precedent.** Rosenfeld k=7: the last prime took about 32 h on one core. Trakulthongchai k=9: under 23 h on a 14-core M3 Max. SuTr: k=10 in 45 min on a 10-core M4; extrapolated about 40 h for k=11 and about 40 days for k=12, and 15 years for LRC(13) with their algorithm (before Allikvere's bound halved the number of primes needed).
- **Race.** Very high. Four groups have published within 12 months (Rosenfeld; Trakulthongchai; Sungkawichai-Trakulthongchai; Allikvere, who acknowledges SuTr). 16 runners is plausibly in progress.
- **Main risk.** Being scooped within months; steep cost growth; 16 is composite.
- **Card notes.** Builder: Per-n finite reduction with four successive 2025-26 precedents; per-prime searches are logs, not short certificates; lattice bounds hard to formalize; very high race. Structure: per-prime searches are logs, not certificates; lattice product bounds are hard to formalize; very high race. Systems: per-prime searches leave logs, not certificates; lattice bounds hard in Lean; very high race. Skeptic: the 15-runner claim is unverified, outputs are logs not certificates, and four groups are racing.
- **Sources.** <https://arxiv.org/abs/2509.14111>, <https://arxiv.org/abs/2512.01912>, <https://arxiv.org/abs/2511.22427>, <https://arxiv.org/abs/2604.23906>, <https://arxiv.org/abs/2609.02604>, <https://doi.org/10.5281/zenodo.22066772>, <https://doi.org/10.5281/zenodo.22667683>, <https://github.com/vzsky/13-lonely-runners>

#### `fractional-chromatic-plane`: Fractional chromatic number of the plane

Consensus 64.2, rank 39 of 52; route R4; subarea Additive and geometric combinatorics; status `verified`.

- **Statement.** Determine chi_f(R^2), the fractional chromatic number of the unit-distance graph of the Euclidean plane. Closely related: inf over finite unit-distance graphs G of alpha(G)/|V(G)|, which is Erdős's f(n)/n question.
- **Status.** Lower bound: Dúcz-Varga, [arXiv:2606.28157](https://arxiv.org/abs/2606.28157) (2026-06-26). A 29-point configuration G29 has geometric fractional chromatic number chi_gf(G29) > 4.0007 (Lemma 1, rational dual LP certificate). By the Matolcsi-Ruzsa-Varga-Zsámboki transfer theorem (sup chi_f = sup chi_gf over finite planar configurations), chi_f(R^2) > 4. The lemma as stated gives > 4.0007. It also implies a finite unit-distance graph with alpha/n < 1/4 exists, but it is astronomically large. MRVZ, [arXiv:2311.10069v4](https://arxiv.org/abs/2311.10069) (2025-03-27): chi_f >= 4 via a 27-vertex graph with chi_gf = 4, rational witness with ~250-digit entries. Dúcz, [arXiv:2606.12325](https://arxiv.org/abs/2606.12325): the whole Moser lattice is geometrically 4-colourable, so searches restricted to that lattice cap at 4. Upper bound chi_f < 4.36 via 1/delta_Croft, with delta_Croft = 0.22936. Measurable density m_1(R^2) <= 0.247 (Ambrus et al., Math. Program. 207 (2024)). Older explicit finite graphs: Bellitto-Pêcher-Sédillot 3.8991 (607 vertices, DMTCS 2021) and Parts ~3.9898 (1057 vertices, unpublished, 2022).
- **Route.** Augment G29 with points outside the Moser lattice, guided by the structure of the optimal face. Their method: the optimal geometric fractional colourings of G27 are the convex hull of 23 extremal colourings, and candidate points are filtered by finite CSPs. Certify the new chi_gf by a rational dual. (b) Build an explicit finite unit-distance graph of moderate size with chi_f > 4 or alpha/n < 1/4, certified by a rational fractional clique plus an exact max-weight independent set computation.
- **Partial result.** Any certified chi_gf(G) > 4.0007 is a new numeric record but has modest standalone value. An explicit moderate-size graph with alpha/n < 1/4 has clear standalone value: a constructive answer to Erdős's question.
- **First milestone.** Exactly re-verify the published G29 dual certificate. Then find one or two extra points that raise chi_gf above 4.0007, certified by a rational dual solution.
- **Verification.** Exact coordinates in the number field Q(sqrt3, sqrt11, ...), checked symbolically for unit distances and congruences. Rational LP duality check. For explicit finite graphs, a max-independent-set bound via SAT/ILP with a checkable proof (DRAT, VeriPB).
- **Compute precedent.** G27 LP: 182,304 primal variables, 16,855 constraints. G29 dual: 16,860 variables, 498,168 constraints; the exact optimum was 'beyond our available computational resources'. Used Gurobi and cddlib.
- **Race.** High. The Rényi group (Varga, Dúcz, Matolcsi, Zsámboki) is active and uses GPT-5.5/Codex per their AI declaration.
- **Main risk.** The LP grows quickly (independent sets times congruence classes) as configurations grow. Increments may be tiny. No route toward the upper bound.
- **Card notes.** Builder: Rational dual LP certificates on algebraic point sets; an explicit moderate-size graph with alpha/n<1/4 would be a real result; number-field geometry is heavy in Lean; active group. Structure: tiny numeric increments; the LP blows up; the moderate-size alpha/n<1/4 graph is far off. Systems: number-field coordinates plus a rational dual; LP blows up; Renyi group active. Skeptic: the LP was already beyond the authors' resources; tiny increments; AI-equipped group racing.
- **Sources.** <https://arxiv.org/abs/2606.28157>, <https://arxiv.org/abs/2311.10069>, <https://arxiv.org/abs/2606.12325>, <https://arxiv.org/abs/1810.00960>, <https://users.renyi.hu/~akos/ep1070/>

#### `planar-list-edge-colouring`: List Edge Colouring Conjecture for planar graphs (Δ-thresholds)

Consensus 62.9, rank 40 of 52; route R2; subarea Graph coloring; status `partially`.

- **Statement.** For planar G: (a) ch'(G) = Δ whenever Δ ≥ 7 (where χ'=Δ), known only for Δ ≥ 12; (b) Vizing's weakening ch'(G) ≤ Δ+1, known for Δ ≤ 4 and Δ ≥ 8, open for Δ ∈ {5,6,7}.
- **Status.** Bonamy, [arXiv:1303.4025](https://arxiv.org/abs/1303.4025) (2013): planar Δ ≥ 8 implies (Δ+1)-edge-choosable, improving Borodin's 1990 Δ ≥ 9. The List Colouring Conjecture holds for planar Δ ≥ 12 (Borodin–Kostochka–Woodall 1997). Planar 5 ≤ Δ ≤ 7 is only known to be 9-edge-choosable. Δ ≤ 4 is known (Juvan–Mohar–Škrekovski; Vizing). Restricted classes: Bonamy–Lévêque–Pinlou, [arXiv:1405.3422](https://arxiv.org/abs/1405.3422): planar Δ ≥ 7 with no triangle adjacent to a C4 is Δ-edge-choosable. I found no 2020-2026 arXiv paper improving either general threshold (searches on 'edge-choosable planar' and 'list edge coloring planar', sorted by date). That is an absence finding, not a primary statement.
- **Route.** Discharging plus reducibility, where reducibility is list extension on the line graph of a small configuration. Extension can be certified by Alon–Tarsi orientations (a polynomial coefficient or Eulerian-subgraph count, both computable), by Galvin-style kernel-perfect orientations, or by greedy degeneracy orders. These are all finite and machine-checkable without enumerating list assignments. An LP search for discharging rules (BDDP style) is plausible because the configurations are small, but nobody has done it for this problem. Bonamy 2013 is entirely by hand.
- **Partial result.** Planar Δ ≥ 11 implies Δ-edge-choosable. Or planar Δ=7 implies 8-edge-choosable, a question Bonamy left open. Or Δ-edge-choosability for planar Δ ≥ 7 under weaker local restrictions than Bonamy–Lévêque–Pinlou.
- **First milestone.** Formalize the reducible configurations of Borodin–Kostochka–Woodall at Δ ≥ 12 with AT or kernel certificates checked by our code. Rerun the discharging as an LP at Δ=11 and list which configurations are missing.
- **Verification.** Per-configuration AT or kernel certificates verified by independent code, plus an exact LP discharging certificate. Small AT checks are Lean-formalizable with decide.
- **Compute precedent.** None for this problem. The method precedent is BDDP LP discharging. AT certificates are routine in DP and list-colouring papers.
- **Race.** Low. The last threshold improvement was 2013. Chinese groups work on restricted classes (1-planar, forbidden cycles).
- **Main risk.** List edge colouring of Δ ≥ 7 configurations needs large configurations, and AT certificates grow exponentially with configuration size. The gap from 12 to 11 may need non-local arguments.
- **Card notes.** Builder: No automated precedent; AT certificates grow with configuration size; thresholds unchanged since 2013 (absence finding). Structure: AT certificates grow exponentially in configuration size; going from 12 to 11 may need non-local arguments. Systems: AT/kernel certificates are checkable but grow exponentially; no compute precedent. Skeptic: no compute precedent, AT certificates blow up, openness rests on an absence finding.
- **Sources.** <https://arxiv.org/abs/1303.4025>, <https://arxiv.org/abs/1405.3422>, <https://cs.nyu.edu/~cole/papers/list_col.pdf>

#### `strong-chromatic-index-delta4`: Erdős–Nešetřil strong edge-colouring conjecture for maximum degree 4

Consensus 61.6, rank 41 of 52; route R2; subarea Graph coloring; status `partially`.

- **Statement.** For every graph G, sq(G) ≤ 5Δ²/4. Infinite-class target: every graph with Δ ≤ 4 has strong chromatic index at most 20.
- **Status.** Erdős #149 page (last edited 2026-04-10): Huang–Santana–Yu proved sq ≤ 21 for Δ ≤ 4; Δ ≤ 3 is settled at 10; the best general bound is 1.772Δ². Kumar–Mohar–Pragada, [arXiv:2607.02698](https://arxiv.org/abs/2607.02698) (2026-07-02), treat Erdős–Nešetřil as open and improve the strong clique index bound to (2607/1987)Δ².
- **Route.** Minimal counterexample plus reducible configurations: each extension check of a precoloured neighbourhood in L(G)² is a finite list-colouring SAT instance. Combine with discharging. Easier subclasses first (bipartite, or C4-free with Δ = 4). An alternative finite target: the Faudree–Gyárfás–Schelp–Tuza clique bound ω(L(G)²) ≤ 31 for Δ = 5; it is finite because a strong clique spans a bounded subgraph, and the current bound gives ≤ 32.
- **Partial result.** sq ≤ 20 for Δ = 4 graphs in a natural subclass, or for all Δ = 4 graphs.
- **First milestone.** Build a SAT-certified reducibility library for 20-strong-colourings of Δ = 4 graphs (configurations with up to about 12 edges) and test whether it supports a discharging argument.
- **Verification.** DRAT per reducibility claim over enumerated boundary list-assignments; Lean or exact arithmetic for discharging.
- **Compute precedent.** 4CT-style reducibility; Huang–Santana–Yu 2018 (human). I recall Cranston's 22-colour Δ = 4 bound (2006) but have not re-verified it.
- **Race.** Moderate (Yu and coauthors, Cranston, Mohar's group on the clique version).
- **Main risk.** Strong-colouring constraints are distance-2, which weakens locality. Reaching 21 already took a long human proof, so 20 may need a new idea.
- **Card notes.** Builder: Distance-2 constraints weaken locality; 21 already took a long human proof; no automated precedent. Structure: distance-2 constraints weaken locality; 21 took a long human proof, so 20 likely needs a new idea. Systems: no planarity needed, but distance-2 constraints weaken locality. Skeptic: distance-2 constraints weaken locality; 21 already took a long human proof.
- **Sources.** <https://www.erdosproblems.com/149>, <https://arxiv.org/abs/1806.07012>, <https://arxiv.org/abs/2607.02698>

#### `planar-3choosable-no-4-to-7-cycles`: 3-choosability of planar graphs without cycles of length 4–7 (list version of Erdős's problem)

Consensus 61.3, rank 42 of 52; route R5/R2; subarea Graph coloring; status `verified`.

- **Statement.** Let ℓ be the smallest integer such that every planar graph with no cycles of length 4,...,ℓ is 3-choosable. It is known that 6 ≤ ℓ ≤ 8. Questions: are planar graphs without cycles of length 4–7 3-choosable (ℓ ≤ 7)? Without 4–6 (ℓ = 6)?
- **Status.** Xu–Zhu, [arXiv:2511.12914](https://arxiv.org/abs/2511.12914) (2025-11-17): 'It was proved by Voigt that ℓ ≥ 6, and proved by Dvořák and Postle that ℓ ≤ 8', and P_{4,7,9}, P_{3,6,7,8}, P_{4,5,6,9} and P_{4,6,8,9} are DP-3-colourable. Jin–Kang–Zhu, [arXiv:2412.19059](https://arxiv.org/abs/2412.19059) (2024-12): P_{4,6,8} is DP-3-colourable, hence 3-choosable.
- **Route.** This fits SAT better than the 3-colouring version. A counterexample is a planar graph plus a list assignment with no proper colouring, which is one UNSAT instance with an LRAT proof. Voigt-style constructions glue gadgets with forced list behaviour. Known results prune the search: a non-3-choosable graph in P_{4,...,7} must contain both 8-cycles (P_{4,6,8} is DP-3-colourable) and 9-cycles (P_{4,5,6,9} is DP-3-colourable). The proof direction uses DP-colouring reducible configurations, which are finite and checkable, as in Dvořák–Postle and Jin–Kang–Zhu.
- **Partial result.** A certified non-3-choosable graph in P_{4,5,6} or P_{4,...,7}, which pins ℓ to 7 or 8. Or DP-3-colourability of P_{4,...,7} under one additional excluded length, such as P_{4,5,6,7,9}, which may already follow from P_{4,5,6,9}; check first.
- **First milestone.** Reproduce Voigt's non-3-choosable P_{4,5} graph with an LRAT certificate. Then run a bounded search for list-forcing gadgets in P_{4,5,6} that contain 8- and 9-cycles.
- **Verification.** Independent planarity and cycle-length check, plus a CaDiCaL LRAT proof of non-colourability for the explicit list assignment.
- **Compute precedent.** Dvořák–Postle DP-colouring (P_{4..8} 3-choosable). Voigt's construction (by hand).
- **Race.** Moderate: Zhu, Jin–Kang, the Wang group, Dvořák–Postle.
- **Main risk.** The search space is large and no counterexample may exist. A proof that ℓ ≤ 7 would need new DP-reducibility ideas.
- **Card notes.** Builder: A counterexample is one planar graph plus lists with an LRAT proof; search is unbounded; the proof direction needs new DP-reducibility ideas. Structure: any counterexample must contain 8- and 9-cycles, so it is large; the search is unbounded and negatives are weak. Systems: a counterexample would be one LRAT instance, but the search is unbounded. Skeptic: well-certified SAT side, but the search space is huge and may hold no counterexample.
- **Sources.** <https://arxiv.org/abs/2511.12914>, <https://arxiv.org/abs/2412.19059>

#### `planar-3col-no-4-5-6-cycles`: 3-colourability of planar graphs without cycles of length 4, 5, 6 (Erdős's k=6 question after Steinberg)

Consensus 58.1, rank 43 of 52; route R5/R2; subarea Graph coloring; status `verified`.

- **Statement.** Is every planar graph with no cycles of length 4, 5 or 6 properly 3-colourable? Equivalently: is the smallest k such that P_{4,...,k} graphs are 3-colourable equal to 6, given that 7 is known?
- **Status.** Xu–Zhu, [arXiv:2511.12914](https://arxiv.org/abs/2511.12914) (2025-11-17): 'Now it remains a challenging open question whether graphs in P_{4,5,6} are 3-colorable.' The same paper says that for 4<i<j<10 with (i,j) not in {(5,6),(7,8),(5,9),(8,9)}, P_{4,i,j} graphs are 3-colourable. That leaves P_{4,5,6}, P_{4,7,8}, P_{4,5,9} and P_{4,8,9} open. Jin–Kang–Zhu, [arXiv:2412.19059](https://arxiv.org/abs/2412.19059) (2024-12): 'the current known best upper bound is k ≤ 7, obtained by Borodin, Glebov, Raspaud, and Salavatipour. It remains open whether k = 6 or k = 7'. They also prove P_{4,6,8} is DP-3-colourable and cite P_{4,5,6,9} as DP-3-colourable. Jin–Kang–Schubert–Wang, [arXiv:1702.07558](https://arxiv.org/abs/1702.07558): P_{4,5,7} and P_{4,5,8} are 3-colourable. Steinberg's {4,5} conjecture was disproved by Cohen-Addad–Hebdige–Král'–Li–Salgado ([arXiv:1604.05108](https://arxiv.org/abs/1604.05108)). Bordeaux conjecture (Borodin–Raspaud 2003: no 5-cycles and no intersecting triangles implies 3-colourable) and its Strong version (no adjacent triangles): open per search snippets and older arXiv papers (1407.5138, 1508.07890). Borodin–Glebov (JGT 2011) handle 'close' triangles.
- **Route.** There are two checkable directions. (A) Disproof by gadgets, as Cohen-Addad et al. did. Their gadget G2 has three contact vertices at pairwise distance 4 that cannot all share one colour, and copies of it are joined around triangles. Cycles through copies have length at least 6, so the construction contains 6-cycles. A P_{4,5,6} gadget is new territory. Known theorems constrain any counterexample: it must contain cycles of lengths 7 (Borodin et al. {4..7}), 8 (Jin et al. {4,5,8}) and 9 (P_{4,5,6,9} is DP-3-colourable), and it must have intersecting or close triangles. A SAT or CEGAR search can look for small plane gadgets with forcing properties. Each forcing property and the final non-3-colourability are UNSAT statements with LRAT proofs, and absence of 4-, 5- and 6-cycles plus planarity are checked by a separate program.
- **Partial result.** 3-colourability of P_{4,5,6} under one weaker extra hypothesis, for example no intersecting triangles or no 7-cycles adjacent to triangles. Or resolving one of P_{4,7,8}, P_{4,5,9}, P_{4,8,9}. Or a certified catalogue of non-extendable precolourings of 3- and 7-faces in P_{4,5,6}. On the disproof side: a P_{4,5,6} gadget that forbids some colour pattern on its contact vertices, with an LRAT certificate.
- **First milestone.** Build the certified pipeline on the known counterexample: generate the {4,5} counterexample, check it has no 4- or 5-cycles, and produce an LRAT-checked non-3-colourability proof. Then run a bounded SAT gadget search in P_{4,5,6} with contact vertices at distance at least 4, which yields either gadgets or exhaustive negative results up to n vertices.
- **Verification.** Planarity and cycle-length checks by independent code. CaDiCaL LRAT proofs for every colouring claim. Discharging inequalities checked exactly. Small graph-level facts are formalizable in Lean with decide plus an LRAT checker.
- **Compute precedent.** The {4,5} counterexample authors thank Dvořák for 'insights on a computer-assisted approach towards a possible solution of Steinberg's Conjecture'. DP-colouring reducibility proofs (Dvořák–Postle; Jin–Kang–Zhu 2024).
- **Race.** Zhu, Jin, Kang, Xu (Zhejiang Normal), the Wang Yingqian group, Borodin–Glebov, and Dvořák/Král' (dormant since 2017). Moderate.
- **Main risk.** The gadget search space is huge and a counterexample may not exist. The proof direction has resisted attack since 2005, when the {4..7} result appeared. Intersecting triangles break most reductions.
- **Card notes.** Builder: Gadget SAT search is unbounded; the discharging direction has resisted since 2005. Siblings P_{4,7,8}, P_{4,5,9}, P_{4,8,9} give graded targets. Structure: no mechanism closes the hard step; bounded gadget-search negatives have little standalone value. Systems: gadget search unbounded; LRAT fine but the route is speculative. Skeptic: gadget search is unbounded and the proof side has stalled since 2005.
- **Sources.** <https://arxiv.org/abs/2511.12914>, <https://arxiv.org/abs/2412.19059>, <https://arxiv.org/abs/1604.05108>, <https://arxiv.org/abs/1702.07558>, <https://onlinelibrary.wiley.com/doi/10.1002/jgt.20486>, <https://arxiv.org/abs/1407.5138>

#### `ryser-small-cases`: Ryser's conjecture: next small (r,nu) cases, e.g. (5,2) tau<=8, r=6 intersecting

Consensus 55.1, rank 44 of 52; route R6; subarea Extremal set theory; status `verified`.

- **Statement.** Every r-partite r-uniform hypergraph H satisfies tau(H) <= (r-1) nu(H).
- **Status.** DeBiasio-Kamel-McCourt-Sheats ([arXiv:2009.07239](https://arxiv.org/abs/2009.07239), v3 2021): known only for r<=3 (Aharoni 2001), or for nu=1 with r<=5 (intersecting case: Gyárfás for r=4, Tuza for r=5). Haxell-Scott: tau <= (r-eps)nu for r in {4,5}, which gives tau<=7 at (4,2). Francetić-Herke-McKay-Wanless (1508.00951, EJC 2017): linear intersecting case for r<=9. PENDING: White ([arXiv:2609.14281](https://arxiv.org/abs/2609.14281), 2026-09-13; unrefereed; proof found with GPT-5.6 and checked with Claude) claims (r,nu)=(4,2), i.e. tau<=6. I read the full 5-page proof and checked each step: (1) every D(e) is intersecting with tau=3; (2) the min-max lemma with S empty gives 7 edges with matched bases; (3) a projection lemma: 4 base-disjoint edges in an intersecting family force a 2-cover, and the case split on the multiplicities d_t is exhaustive; (4) each edge's label meets at least 2 labels of M; (5) three König cases give tau<=5, a contradiction. I found no gap. This is my reading, not a referee report. White's Remark 4.4: the same method gives only tau<=9 at (5,2), where the target is 8. r=4 and r=5 in general, and r=6 intersecting, remain open.
- **Route.** For each fixed (r,nu) the problem is finite (my derivation, not from a source). A minimal counterexample is tau-critical with tau=(r-1)nu+1, so Bollobás's set-pair theorem bounds it by C(r+(r-1)nu, r) edges: (4,2) <=210, (4,3) <=715, (5,2) <=1287, (6,1) <=462. These are finite but far too large to enumerate naively. Practical use: SAT/ILP counterexample searches under structural constraints (e.g. White's Step 1: every D(e) is an extremal intersecting family), and computational testing of candidate lemmas on known extremal families (truncated projective planes, Abu-Khazneh cores). Short proofs like White's can be checked in Lean. I know of no finite reduction for fixed r with nu unbounded.
- **Partial result.** An independent Lean check of (4,2); (5,2) with tau<=8; (4,3) with tau<=9; r=6 intersecting with tau<=5.
- **First milestone.** Formalize White's (4,2) proof in Lean 4, importing Gyárfás's intersecting r=4 theorem and using König from Mathlib if it is there. Then test sharper projection lemmas for r=5 exhaustively on the classified intersecting extremal families, aiming at (5,2).
- **Verification.** Lean kernel for proofs; finite-instance claims re-run independently with MILP/brute force, or SAT with LRAT.
- **Compute precedent.** Francetić et al. 2017 (linear intersecting, r<=9); Aharoni-Barát-Wanless 2016 and Abu-Khazneh et al. (extremal families); White 2026 (MILP checks of lemmas).
- **Race.** Rising. AI-assisted independent researchers are now posting small (r,nu) cases; extremal-hypergraph groups (Haxell, Szabó, Wanless) are active.
- **Main risk.** White's (4,2) claim is three weeks old and unrefereed, so treat (4,2) as pending. The next cases may need ideas beyond projection lemmas, as White himself says for (5,2). The Bollobás bounds are too large to enumerate.
- **Card notes.** Builder: Short proofs are Lean-checkable (White's (4,2) is five pages, pending); White's method stops at 9 for (5,2); Bollobas bounds too large to enumerate. Structure: Lean check of White (4,2) is concrete; (5,2) needs new ideas and the Bollobas bounds are too large to enumerate. Systems: a Lean check of White (4,2) is concrete; (5,2) needs ideas; Bollobas bounds too big to enumerate. Skeptic: (4,2) claim is pending, finite bounds are unusable, and AI posters are rising.
- **Sources.** <https://arxiv.org/abs/2609.14281>, <https://arxiv.org/abs/2009.07239>, <https://arxiv.org/abs/1508.00951>

#### `tree-independence-unimodality`: Unimodality of independence sequences of trees (Erdős #993)

Consensus 55.1, rank 45 of 52; route R6/R5; subarea Other; status `partially`.

- **Statement.** For every tree or forest T, the sequence i_k(T), the number of independent sets of size k, is unimodal (Alavi–Malde–Schwenk–Erdős).
- **Status.** Erdős #993 status is 'falsifiable' (page edited 2026-02-01). Forum: exhaustive checks with no failures through n = 32 (2026-08-09); a Lean-checked proof that trees with at most two vertices of degree ≥ 3 are log-concave (2026-08-21); PatternBoost sampling up to n = 101 (Ramos–Sun, Oct 2025). Log-concavity fails from n = 26 (Kadrawi–Levit, [arXiv:2305.01784](https://arxiv.org/abs/2305.01784)). Levit–Kadrawi, [arXiv:2603.17114](https://arxiv.org/abs/2603.17114) (2026-03), continue the family programme.
- **Route.** Class theorems via exact polynomial identities, checkable in Lean. (c) Structured counterexample search over non-log-concave families (Kadrawi–Levit T_{3,m,n}, Galvin and Ramos–Sun trees, products for forests).
- **Partial result.** Unimodality for trees with at most three branch vertices, or for the Kadrawi–Levit non-log-concave families in general.
- **First milestone.** Extend the Lean-checked two-hub log-concavity result to three hubs. Where log-concavity fails, prove unimodality directly with a mode-location lemma.
- **Verification.** Lean (polynomial identities, log-concavity and real-rootedness lemmas); exact integer DP for exhaustive runs, with counts checked against OEIS A000055.
- **Compute precedent.** n = 32 exhaustive: 1.1×10^11 trees, about 27 hours.
- **Race.** Very high: a crowd of AI-assisted contributors active July–August 2026.
- **Main risk.** Since log-concavity fails, class arguments must handle sequences that are unimodal but not log-concave. Counterexample search is unbounded, and small class results are likely to be scooped.
- **Card notes.** Builder: Lean-checkable polynomial identities for tree classes; counterexample search unbounded; crowd of AI-assisted contributors active. Structure: class results are Lean-friendly but incremental, and log-concavity fails; very crowded. Systems: Lean-friendly, but a crowd race and no computational engine. Skeptic: AI-assisted crowd active; small class results get scooped.
- **Sources.** <https://www.erdosproblems.com/993>, <https://www.erdosproblems.com/forum/thread/993>, <https://arxiv.org/abs/2603.17114>, <https://arxiv.org/abs/2305.01784>

#### `burning-trees`: Burning number conjecture

Consensus 54.7, rank 46 of 52; route R6; subarea Structural and decomposition; status `verified`.

- **Statement.** Every connected graph on n vertices has burning number b(G) <= ceil(sqrt(n)). It suffices to prove this for trees.
- **Status.** Norin-Turcotte ([arXiv:2207.04035](https://arxiv.org/abs/2207.04035); JCTB 168, 2024): b(G) <= (1+o(1))sqrt(n). The threshold N comes from a constant K_{5.3}(eps) in a probabilistic argument. Their text cites Bastide et al.'s bound ceil(sqrt(4n/3))+1 and the result that the conjecture holds for sufficiently large graphs with minimum degree >=4. Murakami (2312.13972; Graphs Combin. 2024): true for trees with no degree-2 vertices. Ning-Jin-Zhang (2509.03144, 2025; Graphs Combin. 2026, s00373-026-03024-w): true for trees with at most floor(sqrt(n-1)) degree-2 vertices; they call the conjecture open. I found no 2024-2026 claim of a full proof, for trees or in general. Recent arXiv work is mostly variants (games, hypergraphs, ILP solvers).
- **Route.** The asymptotic result gives no finite reduction even with an explicit threshold, because (1+eps)sqrt(n) exceeds ceil(sqrt(n)). The general route is induction over tree classes in the style of Murakami and Ning-Jin-Zhang, which is elementary and can be formalized in Lean. Computation can verify all trees up to n≈25 (a burning sequence is a cheap witness) and find near-tight trees to guide induction lemmas, but gives finite ranges only.
- **Partial result.** The conjecture for trees with up to c*sqrt(n) degree-2 vertices for some c>1, or for other structured classes such as bounded-diameter spiders or caterpillars (check prior status first).
- **First milestone.** Formalize Ning-Jin-Zhang's bound in Lean and try to weaken its degree-2 hypothesis. In parallel, compute b(T) for all trees with n <= 22-25 to map the tight and near-tight cases.
- **Verification.** Lean for class theorems. In finite checks, a burning sequence certifies an upper bound in linear time per tree.
- **Compute precedent.** Exact ILP/row-generation solvers handle real-world graphs with about 200,000 vertices (Pereira et al., ESA 2024). I found no published exhaustive range of trees checked against the conjecture.
- **Race.** Moderate: Murakami; Ning-Jin-Zhang; Tan-Teh; the Bonato school.
- **Main risk.** Class results are incremental. Trees with many degree-2 vertices (path-like) are where the conjecture is tight and hardest. Finite checks never close it.
- **Card notes.** Builder: Elementary tree-class inductions formalizable; computation gives finite ranges only. Structure: no finite reduction; class inductions are human and incremental. Systems: elementary induction, Lean-easy; computation only gives finite ranges. Skeptic: incremental class induction; the path-like tight cases are the hard part.
- **Sources.** <https://arxiv.org/abs/2207.04035>, <https://arxiv.org/abs/2509.03144>, <https://link.springer.com/article/10.1007/s00373-026-03024-w>, <https://arxiv.org/abs/2312.13972>, <https://arxiv.org/abs/2404.17080>

#### `matheson-tarjan`: Matheson–Tarjan conjecture: dominating sets of size n/4 in plane triangulations

Consensus 54.6, rank 47 of 52; route R2; subarea Structural and decomposition; status `verified`.

- **Statement.** Every plane triangulation on n vertices, for n sufficiently large, has a dominating set of size at most n/4.
- **Status.** Enami, Matsumoto, Yashima, [arXiv:2506.10471](https://arxiv.org/abs/2506.10471) (revised 2025-10-27): Albertson–Berman and Matheson–Tarjan 'remain unsolved'. Christiansen, Rotenberg, Rutschmann, [arXiv:2310.11254](https://arxiv.org/abs/2310.11254): 2n/7 for n > 10, and a 3(n−1)/11 lower bound for 3-connected near-triangulations. King–Pelsmajer, [arXiv:0806.2421](https://arxiv.org/abs/0806.2421) (via search snippet): n/4 for max degree ≤ 6 when n > 4.5×10^6.
- **Route.** Two options. Prove the conjecture for a new infinite class, triangulations with Δ ≤ 7, by reducible configurations and discharging. Or lower the 2/7 constant by automating Christiansen–Rotenberg–Rutschmann's penalty-function induction: search penalty weights by LP and machine-check the finite boundary-configuration case analysis.
- **Partial result.** n/4 for Δ ≤ 7 triangulations, or γ ≤ cn with c < 2/7 for all triangulations.
- **First milestone.** Re-implement the Christiansen–Rotenberg–Rutschmann case analysis as an exhaustive checker over skeletal-triangulation boundary configurations, then LP-search penalties to reach c < 2/7 for triangulations.
- **Verification.** Enumerate configurations and check domination exactly with SAT/ILP certificates; Lean for the weight inequalities.
- **Compute precedent.** plantri enumeration; the Jooken survey ([arXiv:2508.20825](https://arxiv.org/abs/2508.20825)) flags Matheson–Tarjan as a computer-assisted target.
- **Race.** Low to moderate (Christiansen et al., Francis et al., Enami et al.).
- **Main risk.** The near-triangulation class used for induction cannot go below 3/11, so reaching n/4 needs a new inductive class. The current proofs are human and may not mechanize.
- **Card notes.** Builder: Automating the 2/7 penalty induction is plausible but the inductive class bottoms out at 3/11; human proofs may not mechanize. Structure: automating the penalty-function induction is speculative; c<2/7 would be a new general bound. Systems: penalty induction is human and may not mechanize; triangulations expensive in Lean. Skeptic: the inductive class is capped at 3/11 and the human proofs may not mechanize.
- **Sources.** <https://arxiv.org/abs/2506.10471>, <https://arxiv.org/abs/2310.11254>, <https://arxiv.org/abs/0806.2421>

#### `gallai-path-new-class`: Gallai's path decomposition conjecture for a new infinite class

Consensus 52.3, rank 48 of 52; route R2; subarea Structural and decomposition; status `partially`.

- **Statement.** Every connected graph on n vertices decomposes into at most ⌈n/2⌉ edge-disjoint paths.
- **Status.** Erdős #583 page (edited 2026-04-01) lists class results: Δ ≤ 5 (Bonamy–Perrett), planar, 2-degenerate, and Chu–Fan–Zhou 2026. Forum: exhaustive verification for n ≤ 11 (2026-08-31 and 2026-09-17); n = 12 was running. Botler–Sambinelli ([arXiv:1911.04546](https://arxiv.org/abs/1911.04546)) cover E-subgraph classes with blocks of max degree ≤ 3.
- **Route.** Extend Bonamy–Perrett's minimal-counterexample and reducibility scheme to Δ ≤ 6, or to E-subgraphs (the subgraph on even-degree vertices) whose blocks have max degree ≤ 4. Use SAT to search for and certify local reductions.
- **Partial result.** Gallai's conjecture for Δ ≤ 6.
- **First milestone.** Mechanize Bonamy–Perrett's reducibility lemmas as finite checks, then search for reducible configurations around degree-6 and degree-4 E-vertices.
- **Verification.** Exhaustive enumeration and SAT certificates for the local lemmas; Lean for the global counting.
- **Compute precedent.** Crowd exhaustive search to n = 11 (about 10^9 graphs in 4.5 minutes on 9 cores).
- **Race.** High for small n (several AI-assisted contributors on erdosproblems); low for class results.
- **Main risk.** Path-decomposition reductions are non-local because paths can be long. Class results so far are human proofs, and computing small n does not count as general progress.
- **Card notes.** Builder: Path reductions are non-local; class results so far are human; small-n verification is crowded and not general progress. Structure: path reductions are non-local and existing class proofs are human. Systems: path reductions non-local; class proofs are human. Skeptic: path reductions are non-local and class proofs are human prose.
- **Sources.** <https://www.erdosproblems.com/583>, <https://www.erdosproblems.com/forum/thread/583>, <https://arxiv.org/abs/1609.06257>, <https://arxiv.org/abs/1911.04546>

#### `cerny-classes`: Černý conjecture

Consensus 46.7, rank 49 of 52; route R6; subarea Other; status `verified`.

- **Statement.** Every synchronizing DFA with n states has a reset word of length at most (n-1)^2.
- **Status.** Volkov, 'List of Results on the Černý Conjecture...' ([arXiv:2508.15655](https://arxiv.org/abs/2508.15655); abstract v4 dated 2026-01-13, HTML text says state of the art as of 2026-08-24): the conjecture 'remains neither confirmed nor refuted', and not even a quadratic upper bound is known. Best general bound: Shitov (JALC 2019), (7/48 + 15625/798768) n^3 + o(n^3) ≈ 0.1654 n^3, slightly better than Szykuła (STACS 2018, ≈ 0.1664 n^3). Trahtman's proof claims (arXiv/ResearchGate 2012-2024) were withdrawn by him in a 2024-02-10 email cited by Volkov. Szykuła, 'Synchronizing Automata: Open Problems' (2608.24245, EPTCS 451, 2026-08-25), surveys the field; no new general bound. Exhaustive checks: Kisielewicz-Kowalski-Szykuła (1607.04025, CIAA 2016) verified all binary automata with <=12 states and all ternary with <=8. I found no newer exhaustive range and could not confirm any 'all alphabets up to n' figure.
- **Route.** Computation can only extend finite ranges (binary n=13, ...), which never settles the conjecture. General routes are combinatorial or linear-algebraic proofs: proving (n-1)^2 for a new automaton class (Volkov lists classes that have quadratic but not (n-1)^2 bounds), or lowering the cubic constant with better avoiding/extension lemmas. These are human-style arguments Lean can check; SAT can test candidate lemmas on small automata.
- **Partial result.** (n-1)^2 for a new class from Volkov's list, or a cubic coefficient below 0.1654.
- **First milestone.** Take one Volkov class that has a quadratic bound and try to bring it to (n-1)^2, using exhaustive small-n data to guess the extension lemma. Alternatively, formalize an existing class proof in Lean as infrastructure.
- **Verification.** Lean for class theorems. For finite ranges, a reset word certifies an upper bound; proving it is shortest needs a search certificate.
- **Compute precedent.** KKS 2016: binary n<=12, ternary n<=8. Szykuła 2026: average-case experiments up to n=10,000 (heuristic).
- **Race.** Moderate: Szykuła, Volkov, Rystsov, Hoffmann. Class results appear steadily; the general bound has not moved since 2019.
- **Main risk.** Open for about 60 years. Class results are incremental, and computation gives only finite ranges.
- **Card notes.** Builder: Class targets from Volkov's list are human proofs; computation only tests lemmas and extends finite ranges. Structure: human combinatorics only; computation only extends finite ranges. Systems: class proofs are prose-first; computation gives finite ranges only. Skeptic: class proofs are human-style; computation gives only finite ranges.
- **Sources.** <https://arxiv.org/abs/2508.15655>, <https://arxiv.org/abs/2608.24245>, <https://arxiv.org/abs/1607.04025>

#### `graham-haggkvist`: Graham-Häggkvist conjecture

Consensus 45.7, rank 50 of 52; route R6; subarea Structural and decomposition; status `partially`.

- **Statement.** Every tree T with m edges decomposes every 2m-regular graph into edge-disjoint copies of T. A companion conjecture says T also decomposes every m-regular bipartite graph.
- **Status.** Botler-Talon ([arXiv:1607.01456](https://arxiv.org/abs/1607.01456), Discrete Math 2017; arXiv text dated 2021-06-26) state it as open. Häggkvist proved it when girth(G) >= diam(T). Kouider-Lonc proved balanced path decompositions P_l when girth >= (l+3)/2. Botler-Talon proved the Kouider-Lonc strengthening for paths of length 4, so every 8-regular graph decomposes into P_4. Double stars are known (cited in Akbari et al., 1505.05432). Montgomery-Müyesser-Pokrovskiy-Sudakov (2406.02514, 2024) give approximate path decompositions of regular graphs. Chalise-Clark-Gnang (2409.01981) claimed every tree decomposes K_{n,n} and K_{2n+1}, which would imply the graceful tree conjecture; v3 (2026-09-01) is WITHDRAWN for an error in Lemma 4.3. I found no 2025-2026 source restating the general status, and no computational ranges.
- **Route.** Relation to Ringel and graceful labelings: Ringel's conjecture is exactly the case G=K_{2m+1}. Graceful and rho-labelings give cyclic decompositions of K_{2m+1} only, and beta-labelings give K_{m,m} in the bipartite version. Labeling search therefore says nothing about general 2m-regular graphs, except circulants, where a labeling with a prescribed difference set gives a cyclic decomposition. The checkable general route is a structural proof for one fixed small tree (case analysis in the style of Botler-Talon) formalized in Lean. Exhaustive checks on small 10-regular graphs are cheap but give only finite evidence.
- **Partial result.** GH (or Kouider-Lonc) for P_5 or another 5-edge tree on all 10-regular graphs; GH for 2m-regular circulants via labelings, which is where the existing graceful infrastructure transfers.
- **First milestone.** P_5-decompositions of 10-regular graphs that contain triangles. Triangle-free ones are covered by Kouider-Lonc, since (5+3)/2 = 4; I did not confirm the triangle case is still open. Side target: labeling search for 2m-regular circulants with small m.
- **Verification.** Lean for the structural theorem; explicit decompositions of finite instances can be checked directly.
- **Compute precedent.** None found specifically for GH. The framework's graceful/Ringel searches apply only to complete graphs and circulants.
- **Race.** Moderate: Botler and coauthors; Montgomery, Pokrovskiy, Sudakov on approximate versions.
- **Main risk.** Proofs for a fixed tree need intricate case analysis that grows with m. The graceful machinery transfers only to complete graphs and circulants, so the link is closer in name than in method.
- **Card notes.** Builder: Fixed-tree structural case analysis; graceful infrastructure transfers only to circulants; no 2025-26 status restatement. Structure: fixed-tree case analysis grows with m; the labeling machinery does not transfer; open status unconfirmed. Systems: fixed-tree case analysis in prose; labelings only cover circulants. Skeptic: intricate prose case analysis; first target's openness unconfirmed.
- **Sources.** <https://arxiv.org/abs/1607.01456>, <https://arxiv.org/abs/2409.01981>, <https://arxiv.org/abs/2406.02514>, <https://arxiv.org/abs/1505.05432>

#### `vizing-planar-delta6`: Vizing's planar graph conjecture, Δ = 6

Consensus 43.7, rank 51 of 52; route R2; subarea Graph coloring; status `verified`.

- **Statement.** Every planar graph with maximum degree 6 has chromatic index 6 (is class 1). The cases Δ ≥ 8 (Vizing 1965) and Δ = 7 (Zhang 2000; Sanders–Zhao 2001) are proved. Δ = 6 is the only remaining case.
- **Status.** 2026-10-01, Zenodo record 23091647 (earlier version 22955310, 2026-09-25), author 黄铭涛 (Huang Mingtao): 'A Candidate Proof of Vizing's Edge-Coloring Conjecture for Planar Graphs with Maximum Degree 6: A Three-Part Series'. It is three Chinese-language TeX/PDF papers with no abstract on the record. I read Paper III v0.9. Its abstract says plainly that it does not claim the Δ=6 conjecture is proved ('本文仍不声称平面 Δ=6 Vizing 猜想已经证明'). It lists open obligations: the 'FIRSTCHANGE-FAN-FACTOR exhaustive producer census and decoder table remain main open; P2 has not yet obtained the empty fixed-point certificate'. Its introduction says the published literature still treats Δ=6 as open, citing Lu–Shi (DAM 2022) and Goetze et al. (2026). Older primary source: Jin–Kang–Steffen (EJC 23(3) 2016, [arXiv:1501.00869](https://arxiv.org/abs/1501.00869)) call Δ=6 'the only remaining case'. Restricted classes known to be class 1 (from ScienceDirect abstracts and search snippets;
- **Route.** Reducibility in edge colouring is not local extension. A minimal counterexample is a 6-critical planar graph, and existing proofs exclude configurations with Kempe-chain and fan arguments (the Vizing adjacency lemma, Kierstead paths, multi-fan lemmas). These depend on the colouring of the whole rest of the graph. A 4CT-style D-reducibility check would have to range over 6-edge-colourings of a boundary with 20 or more dangling edges and 15 Kempe colour pairs, which looks infeasible. The realistic computational route is LP-based automatic discharging (Bousquet–de Meyer–Deschamps–Pierron style) over a fixed library of already-proved adjacency lemmas. It would either find discharging certificates for new restricted classes or show that the known lemmas cannot close Δ=6.
- **Partial result.** Class 1 for a new, strictly larger restricted class of Δ=6 planar graphs, for example vertices on at most 4 triangles with an extra local condition, improving Wang–Xu 2013 and Lu–Shi 2022. Alternatively, a certified negative result: an LP infeasibility certificate showing that the standard adjacency lemmas plus any discharging over a given rule family cannot prove Δ=6.
- **First milestone.** Encode the Sanders–Zhao Δ=7 proof (its lemma library plus discharging) in an LP framework and reproduce it automatically. Then run the same LP at Δ=6 and get either an exact-rational infeasibility certificate or a rule set for a new restricted class.
- **Verification.** Exact-rational LP certificates checked by an independent program. The adjacency lemmas used stay human-proved, and formalizing them in Lean would be heavy because Mathlib has no planar embeddings. The 2026 Lean 4CT ports bring their own hypermap library, which might be reusable but is unreviewed.
- **Compute precedent.** None found for Δ-edge-colouring of planar graphs. Tait-colouring precedents: 4CT (Gonthier's Coq proof; Lean ports from 2026-09), and [arXiv:2405.16586](https://arxiv.org/abs/2405.16586) (projective-planar cubic graphs, more than 6000 reducible configurations, code on GitHub).
- **Race.** Chinese discharging groups (Wang Yingqian et al., Lu–Shi, Luo–Miao–Zhao) and Steffen's group. The unvetted Zenodo series (Huang, two versions in Sept–Oct 2026) is an active amateur or independent effort.
- **Main risk.** Open since 1965/68. Kempe-chain reducibility does not reduce to finite certificates, so a full proof is unlikely through this route. Restricted-class results are incremental and of low prestige.
- **Card notes.** Builder: Kempe-chain reducibility does not reduce to finite certificates; LP discharging over a human lemma library yields at most restricted classes. Structure: Kempe and fan reducibility is non-finite; the route only yields restricted classes or an LP meta-negative. Systems: Kempe reducibility does not reduce to finite certificates; adjacency lemmas stay in prose. Skeptic: Kempe reducibility is non-local; the LP runs over human-proved lemmas.
- **Sources.** <https://zenodo.org/records/23091647>, <https://arxiv.org/abs/1501.00869>, <https://www.sciencedirect.com/science/article/abs/pii/S0166218X2200035X>, <https://www.sciencedirect.com/science/article/pii/S0166218X12003113>, <https://www.sciencedirect.com/science/article/pii/S0012365X06002184>, <https://onlinelibrary.wiley.com/doi/10.1155/2021/3562513>, <https://arxiv.org/abs/2405.16586>

#### `erdos-hajnal-six-vertex`: Erdős-Hajnal for an uncovered six-vertex prime graph (e.g. C6), Lean-checked modulo cited theorems

Consensus 41.8, rank 52 of 52; route R6; subarea Ramsey and related; status `verified`.

- **Statement.** For every graph H there is c(H)>0 such that every n-vertex graph with no induced H has a clique or a stable set of size at least n^c.
- **Status.** Nguyen-Scott-Seymour, Induced subgraph density VII ([arXiv:2312.15333](https://arxiv.org/abs/2312.15333), v3 2026-02-23, accepted; PLMS 2026 per Huang-Ju-Zhou): proves EH for P5, completing all graphs on <=5 vertices. NSS IV (2307.06455, v4 2026-04-18, TAMS 2026): infinitely many prime H via a 'buildable' criterion. NSS III (2307.06379): {C,D-bar}-free for cycles C,D, so only the pair {C6, C6-bar} is covered, not C6 alone. NSS V (2307.15032): every path gets 2^{(log n)^{1-o(1)}}, not polynomial. Huang-Ju-Zhou (2606.06258, v3 2026-08-31): EH for the six-vertex E-graph and Bird graph, 'the first two six-vertex graphs whose validity does not follow from known operations'; calls EH a central open problem. PENDING: github.com/machine-qed/erdos-hajnal-six-vertex-path (created 2026-09-27) claims EH for P6 (and so P6-bar). It was produced by Claude Opus 5.5, is not refereed and is not on arXiv. It has a 24-page paper and a Lean 4 proof that takes three published theorems (Rödl for P6-bar, EH for P5, NSS comb lemma) as hypotheses. Smallest open H: six-vertex prime graphs.
- **Route.** There is no computational route: the statement is asymptotic and its constants are not effective. The checkable route is a Lean proof for one H at a time, with the published theorems it uses stated as explicit hypotheses. Precedent: Bonnet's Lean formalizations of EH for C5 and P5 (repos created 2026-08-20/21) and the machine-qed P6 repo. Python/nauty can list exactly which six-vertex prime graphs no known theorem covers (complementation, Alon-Pach-Solymosi substitution, NSS-IV buildable criterion, NSS-III pairs, E-graph/Bird). SAT has no role.
- **Partial result.** EH for one more six-vertex prime H (e.g. C6) with a Lean proof modulo cited theorems; two-graph versions ({H1,H2}-free) for new pairs; an independent check of the P6 claim.
- **First milestone.** Compute and publish the exact list of uncovered six-vertex prime graphs (a short nauty script anyone can re-run). Then pick one, preferably C6, adapt the NSS iterative-sparsification and comb machinery, and formalize in Lean as the P6 repo did.
- **Verification.** Lean 4 kernel check. Axioms limited to propext/Classical.choice/Quot.sound plus explicitly stated imported theorems, which must be checked by hand against their sources. The uncovered-graph list is reproducible by script.
- **Compute precedent.** None computational. Formal precedent: the machine-qed P6 Lean project and Bonnet's EH-C5 and EH-P5.
- **Race.** Extreme. Nguyen-Scott-Seymour; Huang-Ju-Zhou (2026); Bonnet formalizing; an AI-generated P6 claim posted 6 days ago. AI-assisted groups are evidently working through the six-vertex cases.
- **Main risk.** Each new H has needed new structural ideas. The P6 README says its method fails for P7. C6 has no degree-1 vertex, which the buildable framework needs. Being scooped is likely. If P6 is the target, it is D2 (pending claim).
- **Card notes.** Builder: A Lean-checked AI-produced P6 claim shows the formal route exists, but each new H needs new structural ideas; no computation; extreme race. Structure: pure structural proof with no computational route; high value, extreme race. Systems: no computation; Lean modulo hand-checked imports; extreme race. Skeptic: no computation route, Lean depends on imported hypotheses, extreme AI race.
- **Sources.** <https://arxiv.org/abs/2312.15333>, <https://arxiv.org/abs/2307.06455>, <https://arxiv.org/abs/2307.06379>, <https://arxiv.org/abs/2307.15032>, <https://arxiv.org/abs/2606.06258>, <https://github.com/machine-qed/erdos-hajnal-six-vertex-path>, <https://github.com/EdouardBonnet/EH-C5>, <https://github.com/EdouardBonnet/EH-P5>

## 6. Round 0: disqualifications

| ID | Problem | Code | Reason |
|---|---|---|---|
| `brouwer-laplacian` | Brouwer's conjecture on Laplacian eigenvalue sums | D1 | Proved by Kothari-Tudose ([arXiv:2606.12197](https://arxiv.org/abs/2606.12197), 2026-06-10); built on by two independent groups in July-August 2026. Unrefereed, but treated as a theorem. |
| `cycle-double-cover` | Cycle double cover conjecture | D1 | Proof with two expert expositions and a Lean repository; the first report's D2 is upgraded to D1. |
| `hedetniemi-small-c` | Hedetniemi's conjecture for small numbers of colours | D1 | Fails for every n>=4 (Tardif, Combinatorica 2023) and holds for n<=3 (El-Zahar-Sauer 1985), per Zhu's 2025 survey. The brief's premise that c=5 is open was wrong. |
| `cubic-3-decomposition` | Hoffmann-Ostenhof cubic 3-decomposition | D3 | Exact batches run by proofGraph; also D2 (Ma, [arXiv:2608.25385](https://arxiv.org/abs/2608.25385), unrefereed). |
| `graceful-family` | Graceful tree conjecture, Ringel's conjecture, harmonious and lobster sub-cases | D3 | Already in use (spider packs, six-arm universal campaign). |
| `hajos-general` | Hajós cycle-decomposition conjecture (any class) | D3 | Already in use (Hajós V1-V9). |
| `ssnc-general` | Seymour's second neighbourhood conjecture | D3 | Historical proofGraph project. |
| `total-colouring-general` | Total colouring conjecture (any class) | D3 | Already in use (6/12/24-hour comparisons). |
| `tuza-general` | Tuza's conjecture (any class) | D3 | Already in use (adaptive_tuza_delta8_v1). |
| `chromatic-number-plane` | Hadwiger-Nelson problem (chi of the plane) | D4 | Ruling out 5 or reaching 6 has no finite target of feasible size; the fractional version is scored. |
| `erdos-hajnal-full` | Erdős-Hajnal conjecture (all H) | D4 | Grand challenge; asymptotic with ineffective constants. The concrete target (one uncovered six-vertex H) is scored separately. |
| `erdos-szekeres-general` | Erdős-Szekeres happy-ending conjecture ES(k)=2^(k-2)+1 | D4 | No finite reduction for general k; ES(7) is a first-tournament specific. |
| `hadamard-conjecture` | Hadamard conjecture (all orders 4m) | D4 | Infinite; all admissible orders below 2000 reported constructed in August 2026 (Epoch, provisional); no general route. |
| `hadwiger-full` | Hadwiger's conjecture (all t) | D4 | Grand challenge. Concrete targets were extracted: t=7 / K7^- (D8 above) and alpha(G)=2 (scored). |
| `out-of-scope-grand` | P vs NP, Riemann hypothesis, Collatz (general) | D4 | Out of scope and no checkable intermediate target in graph theory or combinatorics. |
| `sunflower-full` | Erdős-Rado sunflower conjecture | D4 | Open ([arXiv:2606.02667](https://arxiv.org/abs/2606.02667) proves only shifted families, so the first report's 'proof claim' was wrong). No finite route; small f(w,k) values are the first tournament's #2 specific. |
| `union-closed-full` | Frankl's union-closed sets conjecture (1/2) | D4 | Grand challenge. The constant-improvement target is D5 (method saturated); n=13 and FC(k,n) are first-tournament specifics. |
| `alspach-6-valent` | Alspach's Hamilton-decomposition conjecture for 6-valent abelian Cayley graphs | D5 | No finite reduction known; individual decompositions are checkable but no finite set implies the theorem. |
| `chvatal-toughness` | Chvátal's toughness conjecture (lower bound on t_0) | D5 | No finite target known; Bauer-Broersma-Veldman families reach 9/4 only in the limit; certifying toughness of large graphs is hard. |
| `efl-general` | Erdős-Faber-Lovász conjecture below the large-n threshold | D5 | Proved for large n with an inexplicit n0; only finite ranges (specific subcases) remain workable. The n=13 slice was a first-tournament candidate. |
| `efrs-cycle-complete-k8` | Erdos-Faudree-Rousseau-Schelp cycle-complete Ramsey conjecture, case K_8 | D5 | 18 remaining K_8 cases concern graphs on 106-225 vertices with no computational reduction; the Keevash-Long-Skokan constant is inexplicit; the R(C_5,K_9) and R(C_4,K_11) cells lie outside the conjecture's range. |
| `graham-pebbling-general` | Graham's pebbling conjecture via the Lemke square | D5 | Graham's product conjecture has no reduction; the only finite target is the L x L instance (a specific subcase, scored 69.2 in the first tournament), whose gap 96 vs 64 has resisted three computational papers (D6 for the instance). |
| `jorgensen-general` | Jorgensen's conjecture below the large-n threshold | D5 | Large-graph threshold inexplicit and huge (structure theory). |
| `kelly-general` | Kelly's conjecture below the large-n threshold | D5 | Large-n threshold inexplicit (robust expanders). |
| `kotzig-p1f-general` | Kotzig's perfect 1-factorization conjecture | D5 | Only per-order search, which never yields general progress; K_64 is probably a compute wall (K_56 took about 1e6 CPU-hours). |
| `oberwolfach-general` | Oberwolfach problem below the large-n threshold | D5 | Large-n threshold inexplicit; extending the verified range (order 61) is the first tournament's specific candidate. |
| `odd-covering` | Erdős-Selfridge odd covering problem (Erdős #7) | D5 | Per-lcm exclusions are LRAT-checkable but never add up to a proof (the lcm is unbounded); a resolution needs an unbounded positive search or new theory. |
| `one-factorization-general` | 1-factorization conjecture below the large-n threshold | D5 | Large-n threshold inexplicit. |
| `pythagorean-3colour` | Pythagorean triples, three colours (3-regularity of x^2+y^2=z^2) | D5 | Compactness gives only an inexplicit N_3; two colours already needed N=7825 and a 200 TB proof; the 2026 SDP method does not extend directly. |
| `reconstruction-general` | Graph reconstruction conjecture | D5 | No computer-assisted class route; the next finite step (all graphs on 14 vertices, about 2.9e16) is a wall; the 2024 O'Shea-Wilkins claim is unassessed. |
| `sidorenko-mobius-ladder` | Sidorenko's conjecture, smallest open case K_{5,5} minus C_10 | D5 | No sum-of-squares (flag-algebra) certificate exists for the smallest open case (Blekherman-Raymond-Singh-Thomas); the only finite checkable output is a counterexample from unbounded search. |
| `sumner-general` | Sumner's universal tournament conjecture below the large-n threshold | D5 | Large-n threshold inexplicit; small-n verification is infeasible beyond tiny n. |
| `union-closed-constant` | Frankl's union-closed sets conjecture (best constant) | D5 | The pointwise entropy method is saturated at about 0.3828853 (two independent September 2026 preprints reached the ceiling); further progress needs new theory, not a certificate. |
| `evasiveness-n10` | Aanderaa-Karp-Rosenberg evasiveness conjecture | D6 | n=10 is finite in principle but the property space (S_10-invariant down-sets over about 1.2e7 graph classes) and the per-property decision-tree check are infeasible; status source is from 2016. |
| `rota-basis-general` | Rota's basis conjecture | D6 | Rank 5 over all matroids is finite but likely infeasible; only small-field special cases look tractable and their novelty is unverified. |
| `turan-density-tetrahedron` | Turán density of the tetrahedron K_4^(3) (Turán's 5/9 conjecture) | D6 | The 7-vertex flag level has converged near 0.55779 (authors' repo, 2026-10-02); the 8-vertex level is about 1e4 times larger (agent estimate); the incumbent group iterates weekly. |
| `acyclic-edge-coloring-delta5` | Acyclic edge colouring a'(G)<=7 at max degree 5 | D8 | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 43.6. |
| `berge-fulkerson-general` | Berge-Fulkerson conjecture | D8 | Same as Fan-Raspaud: computable classes are low-value gadget families; meaningful progress is structural prose. |
| `bermond-thomassen-k4` | Bermond-Thomassen at k=4 | D8 | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 46.15. |
| `borodin-kostochka-delta9` | Borodin-Kostochka at Delta=9 | D8 | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 47.95. |
| `fan-raspaud-general` | Fan-Raspaud conjecture | D8 | Computation reaches only gadget-generated snark families (low value) or finite snark ranges; meaningful classes come from structural theory with no certificate format. |
| `hadwiger-k7-minus` | Hadwiger's conjecture for t = 7 and its intermediates (K7−-minor-free implies 6-colourable; K7-minor-free implies 7-colourable) | D8 | The named intermediate (K7^- -minor-free graphs are 6-colourable, via the Dvorak-Norin-Rahman density conjecture) needs a long structural proof; computation gives only small-n minor certificates; Mathlib has no minors. Hadwiger t=7 itself is D4. Leading experts are on the same step. |
| `linear-arboricity-delta7` | Linear arboricity conjecture at max degree 7 | D8 | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 43.85. |
| `tutte-3-flow` | Tutte's 3-flow conjecture | D8 | Recent class results (cut-interval 6..40, Cayley graphs) come from flow-extension theory; computation reaches only finite ranges with no implication for the conjecture; no certificate format for the class step. |
| `woodall-dijoin` | Woodall's dijoin conjecture | D8 | Universal statement over an infinite degree-bounded class with no finite reduction or computer-assisted precedent; progress would be a structural proof with no certificate format. First-tournament consensus 41.5. |

Counts: D1 3, D3 6, D4 8, D5 16, D6 3, D8 9. No candidate needed D7. The D5 group holds the theorems proved for large parameters with inexplicit thresholds (Erdős-Faber-Lovász, Oberwolfach, Sumner, Kelly, 1-factorization, Jørgensen). That is the most common way a famous general statement fails this metric: progress is possible only on finite ranges, and those are specific subcases.

## 7. Round 1: criterion scores

Rank agreement between cards (Spearman rho over 52 candidates): builder vs reviewer_structure 0.905; builder vs reviewer_systems 0.909; builder vs reviewer_skeptic 0.904; reviewer_structure vs reviewer_systems 0.931; reviewer_structure vs reviewer_skeptic 0.941; reviewer_systems vs reviewer_skeptic 0.942. The largest per-candidate spreads are Erdős-Hajnal six-vertex (26.4: high value against no route), P_{4,5,6} 3-colouring (17.6), lonely runner (15.6), and P_{4..7} 3-choosability, Feder-Subi and Barnette (14.8 each). In each case the skeptic discounted race exposure or an untested next step.

| Rank | ID | Kind | Subarea | G1 | G2 | G3 | G4 | G5 | G6 | G7 | G8 | G9 | Consensus | Builder | Structure | Systems | Skeptic | Spread | Median rank | Top-12 freq |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `sunflower-small-f43` | specific | Extremal set theory | 4.00 | 4.75 | 4.75 | 4.75 | 5.00 | 5.00 | 3.00 | 5.00 | 3.00 | **85.6** | 87.6 | 87.2 | 87.2 | 80.4 | 7.2 | 1 | 1.000 |
| 2 | `oberwolfach-61` | specific | Designs, codes and finite geometry | 4.25 | 5.00 | 4.25 | 4.25 | 5.00 | 5.00 | 2.50 | 3.75 | 4.00 | **85.4** | 90.8 | 82.8 | 85.2 | 82.8 | 8.0 | 2 | 1.000 |
| 3 | `ramsey-codegree-bipartite-cells` | specific | Ramsey and related | 3.75 | 4.25 | 4.00 | 4.75 | 5.00 | 5.00 | 2.75 | 4.25 | 4.50 | **83.9** | 88.8 | 80.8 | 86.0 | 80.0 | 8.8 | 3 | 1.000 |
| 4 | `covering-designs-gap1` | specific | Designs, codes and finite geometry | 4.00 | 4.50 | 4.75 | 4.75 | 5.00 | 5.00 | 2.75 | 4.50 | 3.00 | **83.8** | 86.4 | 84.4 | 87.2 | 77.2 | 10.0 | 4 | 1.000 |
| 5 | `stahl-k4` | general | Graph coloring | 3.50 | 4.50 | 4.00 | 4.25 | 5.00 | 4.50 | 3.00 | 4.75 | 4.50 | **82.9** | 78.8 | 88.4 | 87.2 | 77.2 | 11.2 | 5 | 1.000 |
| 6 | `kchrom-girth-table` | specific | Graph coloring | 3.50 | 4.75 | 4.00 | 4.00 | 5.00 | 5.00 | 3.00 | 5.00 | 3.50 | **82.1** | 86.0 | 79.6 | 86.0 | 76.8 | 9.2 | 6 | 1.000 |
| 7 | `ramsey-books-small` | specific | Ramsey and related | 4.00 | 4.00 | 4.00 | 4.75 | 5.00 | 5.00 | 2.75 | 3.75 | 3.50 | **81.2** | 80.0 | 84.8 | 83.6 | 76.4 | 8.4 | 7 | 1.000 |
| 8 | `ramsey-3unif-k4minus-k5` | specific | Ramsey and related | 4.75 | 2.00 | 4.75 | 5.00 | 5.00 | 5.00 | 3.00 | 4.50 | 3.00 | **80.7** | 75.6 | 82.8 | 82.8 | 81.6 | 7.2 | 8 | 1.000 |
| 9 | `turan-small-cycle-families` | specific | Extremal graph theory and cages | 3.00 | 4.75 | 4.00 | 4.50 | 5.00 | 5.00 | 3.00 | 3.75 | 3.50 | **79.4** | 82.4 | 78.4 | 82.4 | 74.4 | 8.0 | 9 | 0.993 |
| 10 | `ramsey-wheels-small` | specific | Ramsey and related | 3.50 | 3.50 | 4.00 | 4.75 | 5.00 | 5.00 | 2.75 | 4.25 | 3.75 | **79.0** | 76.8 | 80.8 | 83.6 | 74.8 | 8.8 | 10 | 1.000 |
| 11 | `wegner-planar-delta4` | general | Graph coloring | 3.50 | 4.75 | 4.00 | 2.25 | 4.50 | 4.00 | 3.50 | 4.75 | 3.75 | **77.6** | 80.4 | 78.8 | 80.8 | 70.4 | 10.4 | 12 | 0.652 |
| 12 | `kakeya-f3-k4` | specific | Designs, codes and finite geometry | 5.00 | 2.50 | 5.00 | 5.00 | 5.00 | 5.00 | 1.75 | 2.00 | 2.75 | **77.5** | 78.4 | 80.0 | 80.0 | 71.6 | 8.4 | 12 | 0.569 |
| 13 | `feder-subi-constant` | general | Ramsey and related | 3.75 | 2.75 | 4.25 | 4.25 | 5.00 | 5.00 | 3.25 | 5.00 | 2.75 | **77.1** | 78.0 | 78.0 | 83.6 | 68.8 | 14.8 | 13 | 0.368 |
| 14 | `earth-moon-alpha3` | general | Graph coloring | 3.75 | 3.50 | 5.00 | 3.25 | 5.00 | 5.00 | 3.00 | 5.00 | 2.00 | **76.8** | 77.2 | 78.8 | 76.0 | 75.2 | 3.6 | 14 | 0.204 |
| 15 | `ramsey-multicolor-small` | specific | Ramsey and related | 3.25 | 3.25 | 4.00 | 4.75 | 5.00 | 5.00 | 2.75 | 4.25 | 3.50 | **76.7** | 74.4 | 80.8 | 80.8 | 70.8 | 10.0 | 15 | 0.151 |
| 16 | `hypercube-c4free-q7` | specific | Extremal graph theory and cages | 3.25 | 3.00 | 4.00 | 4.75 | 5.00 | 5.00 | 3.00 | 4.25 | 3.50 | **76.5** | 73.2 | 82.0 | 78.0 | 72.8 | 9.2 | 16 | 0.028 |
| 17 | `erdos-gyarfas-pk-free` | general | Structural and decomposition | 3.50 | 3.25 | 4.00 | 3.75 | 5.00 | 4.75 | 3.75 | 4.75 | 2.75 | **76.4** | 80.8 | 76.0 | 80.0 | 68.8 | 12.0 | 16 | 0.009 |
| 18 | `binary-covering-codes-gap1` | specific | Designs, codes and finite geometry | 3.25 | 3.00 | 4.25 | 4.75 | 5.00 | 5.00 | 2.75 | 3.25 | 3.75 | **75.9** | 73.2 | 75.6 | 82.8 | 72.0 | 10.8 | 19 | 0.000 |
| 19 | `caccetta-haggkvist-triangle-small` | specific | Structural and decomposition | 3.75 | 3.50 | 4.00 | 4.50 | 5.00 | 5.00 | 2.25 | 2.00 | 3.75 | **75.9** | 74.8 | 79.2 | 81.2 | 68.4 | 12.8 | 19 | 0.009 |
| 20 | `hypercube-square-chi-q9` | specific | Graph coloring | 3.00 | 3.50 | 4.00 | 4.50 | 5.00 | 5.00 | 3.00 | 3.25 | 3.75 | **75.9** | 74.4 | 76.8 | 78.4 | 74.0 | 4.4 | 19 | 0.004 |
| 21 | `cage-lower-bound-ladder` | specific | Extremal graph theory and cages | 3.00 | 4.00 | 3.00 | 3.75 | 5.00 | 5.00 | 3.00 | 5.00 | 3.50 | **75.6** | 74.8 | 77.2 | 77.2 | 73.2 | 4.0 | 21 | 0.013 |
| 22 | `steiner-s26v-spectrum` | general | Designs, codes and finite geometry | 2.75 | 3.75 | 4.00 | 4.50 | 5.00 | 5.00 | 3.00 | 5.00 | 2.75 | **75.3** | 74.4 | 76.8 | 78.4 | 71.6 | 6.8 | 22 | 0.000 |
| 23 | `mms-k8` | general | Extremal set theory | 3.00 | 4.00 | 4.00 | 3.75 | 5.00 | 4.75 | 3.00 | 2.75 | 3.75 | **75.0** | 78.8 | 76.8 | 76.8 | 67.6 | 11.2 | 23 | 0.000 |
| 24 | `barnette-faces-10` | general | Structural and decomposition | 3.00 | 4.25 | 4.25 | 2.25 | 4.75 | 3.75 | 3.25 | 4.75 | 3.75 | **74.2** | 75.2 | 74.0 | 81.2 | 66.4 | 14.8 | 25 | 0.001 |
| 25 | `turan-density-k4-minus` | general | Extremal graph theory and cages | 3.50 | 2.75 | 4.75 | 4.25 | 5.00 | 5.00 | 3.25 | 3.00 | 2.50 | **74.1** | 72.8 | 77.6 | 79.6 | 66.4 | 13.2 | 25 | 0.000 |
| 26 | `erdos-gyarfas` | specific | Structural and decomposition | 4.25 | 3.50 | 3.75 | 4.25 | 5.00 | 5.00 | 1.25 | 5.00 | 1.75 | **73.8** | 78.0 | 78.4 | 73.2 | 65.6 | 12.8 | 25 | 0.000 |
| 27 | `rado-3colour-families` | general | Ramsey and related | 3.00 | 3.50 | 4.00 | 4.25 | 4.00 | 4.00 | 2.50 | 4.00 | 3.75 | **71.4** | 72.0 | 71.2 | 75.6 | 66.8 | 8.8 | 27 | 0.000 |
| 28 | `cyclic-colouring-delta5` | general | Graph coloring | 3.00 | 4.50 | 4.00 | 2.25 | 4.25 | 3.75 | 3.25 | 3.00 | 3.50 | **70.7** | 70.8 | 72.4 | 74.4 | 65.2 | 9.2 | 29 | 0.000 |
| 29 | `steiner-s27v-s28v-spectra` | general | Designs, codes and finite geometry | 2.75 | 3.75 | 3.25 | 4.50 | 5.00 | 5.00 | 2.75 | 3.75 | 2.25 | **70.6** | 72.0 | 71.2 | 74.0 | 65.2 | 8.8 | 29 | 0.000 |
| 30 | `caccetta-haggkvist-constant` | general | Structural and decomposition | 3.00 | 2.75 | 4.50 | 3.25 | 4.75 | 4.00 | 3.75 | 3.50 | 3.00 | **70.3** | 73.6 | 69.2 | 74.4 | 64.0 | 10.4 | 30 | 0.000 |
| 31 | `thrackle-dumbbell-bound` | general | Additive and geometric combinatorics | 3.00 | 3.75 | 4.00 | 2.00 | 4.75 | 3.25 | 3.00 | 5.00 | 3.50 | **70.1** | 71.6 | 72.0 | 72.0 | 64.8 | 7.2 | 30 | 0.000 |
| 32 | `gerver-ramsey-k7` | specific | Additive and geometric combinatorics | 2.00 | 2.50 | 4.50 | 4.75 | 5.00 | 5.00 | 2.25 | 5.00 | 2.75 | **68.7** | 71.6 | 66.4 | 71.6 | 65.2 | 6.4 | 33 | 0.000 |
| 33 | `sensitivity-vs-degree` | general | Other | 2.00 | 2.75 | 5.00 | 4.25 | 5.00 | 5.00 | 2.25 | 4.25 | 2.75 | **68.7** | 72.0 | 68.8 | 70.4 | 63.6 | 8.4 | 33 | 0.000 |
| 34 | `hadwiger-alpha2` | general | Graph coloring | 3.00 | 4.00 | 3.25 | 3.50 | 3.50 | 2.75 | 3.75 | 5.00 | 3.00 | **68.5** | 70.8 | 68.8 | 73.6 | 60.8 | 12.8 | 33 | 0.000 |
| 35 | `antimagic-trees` | general | Structural and decomposition | 3.00 | 3.50 | 4.00 | 4.25 | 3.00 | 3.00 | 2.75 | 4.25 | 3.00 | **66.4** | 66.4 | 66.0 | 70.8 | 62.4 | 8.4 | 35 | 0.000 |
| 36 | `ramsey-r5-c4` | specific | Ramsey and related | 2.50 | 2.25 | 3.25 | 4.25 | 5.00 | 4.75 | 3.00 | 4.25 | 2.50 | **66.2** | 65.2 | 60.8 | 72.4 | 66.4 | 11.6 | 36 | 0.000 |
| 37 | `mols-spectrum` | general | Designs, codes and finite geometry | 2.00 | 2.50 | 4.00 | 4.50 | 5.00 | 5.00 | 3.25 | 3.00 | 2.25 | **65.7** | 68.8 | 67.6 | 64.0 | 62.4 | 6.4 | 37 | 0.000 |
| 38 | `lonely-runner-16` | general | Additive and geometric combinatorics | 3.00 | 4.00 | 2.25 | 2.00 | 5.00 | 4.00 | 3.25 | 4.75 | 1.75 | **65.3** | 73.2 | 65.2 | 65.2 | 57.6 | 15.6 | 38 | 0.000 |
| 39 | `fractional-chromatic-plane` | general | Additive and geometric combinatorics | 2.75 | 2.75 | 4.00 | 2.00 | 5.00 | 4.25 | 2.50 | 5.00 | 2.00 | **64.2** | 68.4 | 64.4 | 66.4 | 57.6 | 10.8 | 39 | 0.000 |
| 40 | `planar-list-edge-colouring` | general | Graph coloring | 2.50 | 3.75 | 4.00 | 2.25 | 3.50 | 3.50 | 3.00 | 2.50 | 3.25 | **62.9** | 62.8 | 64.0 | 69.6 | 55.2 | 14.4 | 40 | 0.000 |
| 41 | `strong-chromatic-index-delta4` | general | Graph coloring | 2.00 | 3.50 | 3.50 | 3.50 | 3.50 | 3.00 | 3.25 | 4.25 | 2.75 | **61.6** | 58.4 | 66.0 | 66.8 | 55.2 | 11.6 | 41 | 0.000 |
| 42 | `planar-3choosable-no-4-to-7-cycles` | general | Graph coloring | 2.00 | 2.75 | 4.50 | 2.50 | 4.25 | 3.25 | 2.50 | 5.00 | 2.75 | **61.3** | 68.4 | 62.4 | 60.8 | 53.6 | 14.8 | 42 | 0.000 |
| 43 | `planar-3col-no-4-5-6-cycles` | general | Graph coloring | 2.00 | 3.00 | 4.00 | 2.25 | 3.25 | 2.75 | 2.75 | 5.00 | 2.75 | **58.1** | 67.2 | 56.8 | 58.8 | 49.6 | 17.6 | 43 | 0.000 |
| 44 | `ryser-small-cases` | general | Extremal set theory | 2.00 | 2.75 | 3.75 | 4.00 | 2.25 | 2.75 | 3.25 | 3.50 | 2.00 | **55.1** | 60.4 | 58.8 | 55.2 | 46.0 | 14.4 | 45 | 0.000 |
| 45 | `tree-independence-unimodality` | general | Other | 2.00 | 2.75 | 4.00 | 4.25 | 2.50 | 3.00 | 2.75 | 4.25 | 1.25 | **55.1** | 56.0 | 58.4 | 56.8 | 49.2 | 9.2 | 45 | 0.000 |
| 46 | `burning-trees` | general | Structural and decomposition | 2.00 | 2.75 | 3.50 | 4.25 | 2.00 | 2.25 | 2.50 | 4.75 | 2.50 | **54.7** | 56.0 | 58.0 | 57.2 | 47.6 | 10.4 | 46 | 0.000 |
| 47 | `matheson-tarjan` | general | Structural and decomposition | 2.00 | 2.75 | 3.00 | 2.00 | 3.00 | 2.25 | 3.75 | 4.75 | 2.50 | **54.6** | 58.8 | 56.8 | 52.4 | 50.4 | 8.4 | 46 | 0.000 |
| 48 | `gallai-path-new-class` | general | Structural and decomposition | 2.00 | 2.75 | 3.00 | 3.25 | 2.50 | 2.00 | 3.25 | 4.25 | 2.00 | **52.3** | 56.4 | 54.8 | 50.0 | 48.0 | 8.4 | 48 | 0.000 |
| 49 | `cerny-classes` | general | Other | 1.25 | 2.25 | 2.75 | 3.50 | 2.00 | 1.75 | 3.00 | 5.00 | 2.00 | **46.7** | 53.6 | 45.2 | 46.8 | 41.2 | 12.4 | 49 | 0.000 |
| 50 | `graham-haggkvist` | general | Structural and decomposition | 1.75 | 2.25 | 2.75 | 3.50 | 2.00 | 1.75 | 3.00 | 2.50 | 2.00 | **45.7** | 51.2 | 45.6 | 48.4 | 37.6 | 13.6 | 50 | 0.000 |
| 51 | `vizing-planar-delta6` | general | Graph coloring | 1.50 | 2.75 | 2.75 | 1.25 | 2.00 | 1.75 | 2.25 | 4.75 | 2.00 | **43.7** | 46.4 | 46.8 | 46.8 | 34.8 | 12.0 | 51 | 0.000 |
| 52 | `erdos-hajnal-six-vertex` | general | Ramsey and related | 1.25 | 1.75 | 3.25 | 2.00 | 1.00 | 2.00 | 4.50 | 4.50 | 0.75 | **41.8** | 54.4 | 43.2 | 41.6 | 28.0 | 26.4 | 52 | 0.000 |

Carried specifics and their first-tournament ranks (old metric): `ramsey-codegree-bipartite-cells` T1 #1 (87.65); `sunflower-small-f43` T1 #2 (87.3); `kchrom-girth-table` T1 #3 (86.65); `oberwolfach-61` T1 #4 (82.95); `covering-designs-gap1` T1 #5 (82.9); `cage-lower-bound-ladder` T1 #6 (82.5); `turan-small-cycle-families` T1 #7 (80.85); `ramsey-books-small` T1 #8 (80.7); `ramsey-3unif-k4minus-k5` T1 #9 (80.4); `ramsey-wheels-small` T1 #10 (80.2); `hypercube-square-chi-q9` T1 #11 (79.45); `ramsey-multicolor-small` T1 #12 (78.3); `hypercube-c4free-q7` T1 #13 (77.95); `kakeya-f3-k4` T1 #14 (77.75); `ramsey-r5-c4` T1 #15 (77.1); `binary-covering-codes-gap1` T1 #16 (77.0); `erdos-gyarfas` T1 #18 (76.0); `caccetta-haggkvist-triangle-small` T1 #19 (75.85); `gerver-ramsey-k7` T1 #24 (72.9).

Where general problems gain and lose (mean consensus, 33 general against 19 specific): G7 value 3.08 against 2.66, G8 openness 4.25 against 4.05; but G1 route 2.58 against 3.58, G4 Lean 3.27 against 4.57, G5 computation 3.86 against 5.00, G6 prose risk 3.57 against 4.99, G9 protocol fit 2.66 against 3.33. G1 carries the largest weight, so the route gap decides most comparisons. G4 is lowest for the planar targets because Mathlib has no planar embeddings; the unreviewed Lean ports of the Four Colour Theorem from September 2026 could change that.

## 8. Rounds 2-4: head-to-head and robustness

### 8.1 Round 2: round robin among the top 16

| RR rank | ID | Kind | Subarea | Points | W-D-L | Cum. diff | Consensus |
|---:|---|---|---|---:|---|---:|---:|
| 1 | `sunflower-small-f43` | specific | Extremal set theory | 43 | 14-1-0 | +83.4 | 85.6 |
| 2 | `oberwolfach-61` | specific | Designs, codes and finite geometry | 43 | 14-1-0 | +80.2 | 85.4 |
| 3 | `ramsey-codegree-bipartite-cells` | specific | Ramsey and related | 39 | 13-0-2 | +56.2 | 83.9 |
| 4 | `covering-designs-gap1` | specific | Designs, codes and finite geometry | 36 | 12-0-3 | +54.6 | 83.8 |
| 5 | `stahl-k4` | general | Graph coloring | 31 | 10-1-4 | +40.2 | 82.9 |
| 6 | `ramsey-3unif-k4minus-k5` | specific | Ramsey and related | 31 | 10-1-4 | +5.0 | 80.7 |
| 7 | `kchrom-girth-table` | specific | Graph coloring | 25 | 8-1-6 | +27.4 | 82.1 |
| 8 | `ramsey-books-small` | specific | Ramsey and related | 25 | 8-1-6 | +13.0 | 81.2 |
| 9 | `turan-small-cycle-families` | specific | Extremal graph theory and cages | 19 | 6-1-8 | -15.8 | 79.4 |
| 10 | `ramsey-wheels-small` | specific | Ramsey and related | 17 | 5-2-8 | -22.2 | 79.0 |
| 11 | `kakeya-f3-k4` | specific | Designs, codes and finite geometry | 16 | 5-1-9 | -46.2 | 77.5 |
| 12 | `feder-subi-constant` | general | Ramsey and related | 12 | 4-0-11 | -52.6 | 77.1 |
| 13 | `wegner-planar-delta4` | general | Graph coloring | 3 | 0-3-12 | -44.6 | 77.6 |
| 14 | `earth-moon-alpha3` | general | Graph coloring | 3 | 0-3-12 | -57.4 | 76.8 |
| 15 | `ramsey-multicolor-small` | specific | Ramsey and related | 3 | 0-3-12 | -59.0 | 76.7 |
| 16 | `hypercube-c4free-q7` | specific | Extremal graph theory and cages | 3 | 0-3-12 | -62.2 | 76.5 |

Profiles disagreed in direction in 7 of 120 matches (one profile favouring each side); every one of them involves a general candidate, which is where the profiles separate route-and-value from verification:

| A | B | base | discovery | verification | Result |
|---|---|---:|---:|---:|---|
| `stahl-k4` | `ramsey-3unif-k4minus-k5` | +2.20 | -1.84 | +1.50 | draw |
| `turan-small-cycle-families` | `wegner-planar-delta4` | +1.80 | -1.76 | +4.86 | turan-small-cycle-families |
| `turan-small-cycle-families` | `feder-subi-constant` | +2.30 | -1.99 | +2.86 | turan-small-cycle-families |
| `wegner-planar-delta4` | `ramsey-multicolor-small` | +0.90 | +2.94 | -3.21 | draw |
| `wegner-planar-delta4` | `hypercube-c4free-q7` | +1.10 | +2.72 | -3.07 | draw |
| `earth-moon-alpha3` | `ramsey-multicolor-small` | +0.10 | +2.57 | -2.79 | draw |
| `earth-moon-alpha3` | `hypercube-c4free-q7` | +0.30 | +2.35 | -2.64 | draw |

Matches of the four general top-16 entrants against the other general entrants and the leaders:

| A | B | base | discovery | verification | Result |
|---|---|---:|---:|---:|---|
| `sunflower-small-f43` | `stahl-k4` | +2.70 | +3.68 | +1.71 | sunflower-small-f43 |
| `sunflower-small-f43` | `wegner-planar-delta4` | +8.00 | +6.84 | +9.79 | sunflower-small-f43 |
| `sunflower-small-f43` | `feder-subi-constant` | +8.50 | +6.62 | +7.79 | sunflower-small-f43 |
| `sunflower-small-f43` | `earth-moon-alpha3` | +8.80 | +7.21 | +9.36 | sunflower-small-f43 |
| `oberwolfach-61` | `stahl-k4` | +2.50 | +2.43 | +2.00 | oberwolfach-61 |
| `oberwolfach-61` | `wegner-planar-delta4` | +7.80 | +5.59 | +10.07 | oberwolfach-61 |
| `oberwolfach-61` | `feder-subi-constant` | +8.30 | +5.37 | +8.07 | oberwolfach-61 |
| `oberwolfach-61` | `earth-moon-alpha3` | +8.60 | +5.96 | +9.64 | oberwolfach-61 |
| `ramsey-codegree-bipartite-cells` | `stahl-k4` | +1.00 | +0.66 | +2.00 | ramsey-codegree-bipartite-cells |
| `ramsey-codegree-bipartite-cells` | `wegner-planar-delta4` | +6.30 | +3.82 | +10.07 | ramsey-codegree-bipartite-cells |
| `ramsey-codegree-bipartite-cells` | `feder-subi-constant` | +6.80 | +3.60 | +8.07 | ramsey-codegree-bipartite-cells |
| `ramsey-codegree-bipartite-cells` | `earth-moon-alpha3` | +7.10 | +4.19 | +9.64 | ramsey-codegree-bipartite-cells |
| `covering-designs-gap1` | `stahl-k4` | +0.90 | +1.54 | +0.43 | covering-designs-gap1 |
| `covering-designs-gap1` | `wegner-planar-delta4` | +6.20 | +4.71 | +8.50 | covering-designs-gap1 |
| `covering-designs-gap1` | `feder-subi-constant` | +6.70 | +4.49 | +6.50 | covering-designs-gap1 |
| `covering-designs-gap1` | `earth-moon-alpha3` | +7.00 | +5.07 | +8.07 | covering-designs-gap1 |
| `stahl-k4` | `wegner-planar-delta4` | +5.30 | +3.16 | +8.07 | stahl-k4 |
| `stahl-k4` | `feder-subi-constant` | +5.80 | +2.94 | +6.07 | stahl-k4 |
| `stahl-k4` | `earth-moon-alpha3` | +6.10 | +3.53 | +7.64 | stahl-k4 |
| `wegner-planar-delta4` | `feder-subi-constant` | +0.50 | -0.22 | -2.00 | feder-subi-constant |
| `wegner-planar-delta4` | `earth-moon-alpha3` | +0.80 | +0.37 | -0.43 | draw |
| `feder-subi-constant` | `earth-moon-alpha3` | +0.30 | +0.59 | +1.57 | feder-subi-constant |

### 8.2 Round 3: seeded single-elimination bracket

- Round 1: `sunflower-small-f43` v `hypercube-c4free-q7` -> **sunflower-small-f43** (3-0); `ramsey-3unif-k4minus-k5` v `turan-small-cycle-families` -> **ramsey-3unif-k4minus-k5** (2-0); `stahl-k4` v `kakeya-f3-k4` -> **stahl-k4** (3-0); `covering-designs-gap1` v `feder-subi-constant` -> **covering-designs-gap1** (3-0); `ramsey-codegree-bipartite-cells` v `earth-moon-alpha3` -> **ramsey-codegree-bipartite-cells** (3-0); `kchrom-girth-table` v `wegner-planar-delta4` -> **kchrom-girth-table** (3-0); `ramsey-books-small` v `ramsey-wheels-small` -> **ramsey-books-small** (2-0); `oberwolfach-61` v `ramsey-multicolor-small` -> **oberwolfach-61** (3-0)
- Round 2: `sunflower-small-f43` v `ramsey-3unif-k4minus-k5` -> **sunflower-small-f43** (3-0); `stahl-k4` v `covering-designs-gap1` -> **covering-designs-gap1** (0-1); `ramsey-codegree-bipartite-cells` v `kchrom-girth-table` -> **ramsey-codegree-bipartite-cells** (2-0); `ramsey-books-small` v `oberwolfach-61` -> **oberwolfach-61** (0-3)
- Round 3: `sunflower-small-f43` v `covering-designs-gap1` -> **sunflower-small-f43** (2-0); `ramsey-codegree-bipartite-cells` v `oberwolfach-61` -> **oberwolfach-61** (0-1)
- Round 4: `sunflower-small-f43` v `oberwolfach-61` -> **sunflower-small-f43** (0-0, tiebreak)

The bracket's final four are the round robin's top four, so the bracket confirms the top tier. Stahl k=4 lost its quarter-final to the covering designs on the discovery profile alone, by 1.55 points against a draw margin of 1.5; the other two profiles were draws.

### 8.3 Round 4: weight perturbation and profile checks

All nine weights were multiplied by independent uniform factors in [0.7, 1.3] (2,000 trials, seed 20261004). The eight leading round-robin finishers, Stahl k=4 among them, were in the top 12 in every trial, and the ninth (small Turán numbers) in 99.3%. Ranks 11-16 swap freely: Wegner 0.652, Kakeya 0.569, Feder-Subi 0.368, Earth-Moon 0.204, multicolour Ramsey 0.151. No other general candidate exceeds 0.01.

Rank of the best general candidates under each profile. The last three profiles are post-hoc stress tests, added after scoring and labelled as such; they do not affect selection.

| Profile | stahl-k4 | wegner-planar-delta4 | feder-subi-constant | earth-moon-alpha3 | erdos-gyarfas-pk-free | mms-k8 | barnette-faces-10 | General candidates in top 12 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| base | 5 | 11 | 13 | 14 | 17 | 23 | 24 | 2 |
| discovery | 6 | 10 | 9 | 11 | 12 | 26 | 20 | 5 |
| verification | 5 | 23 | 17 | 20 | 21 | 18 | 26 | 1 |
| posthoc_value_x3 | 4 | 9 | 12 | 14 | 10 | 22 | 20 | 4 |
| posthoc_no_G9 | 8 | 17 | 12 | 9 | 14 | 25 | 26 | 3 |
| posthoc_route_value | 6 | 11 | 10 | 14 | 13 | 24 | 25 | 3 |

Under the discovery profile, which weights route, value and openness, four further general problems reach the top 12. Under the verification profile only Stahl does. Dropping protocol fit (G9) moves Earth-Moon to 9th, which shows that its race exposure is what holds it back.

## 9. Final shortlist

Selection: walk the round-robin standings and admit at most two per subarea. All 16 places were walked, giving nine finalists. Extending past the round robin by consensus would add Erdős-Gyárfás P_k-free, Caccetta-Häggkvist small cases and MMS k=8. Each of those has top-12 frequency at most 0.009, so they were treated as padding and listed as alternates. Every finalist's status was re-checked on 2026-10-03: the eight specifics in the first tournament that day, and Stahl here (no follow-up to [arXiv:2407.05730](https://arxiv.org/abs/2407.05730) found on arXiv).

| Rank | Finalist | Kind | Subarea | Basis | Consensus | Top-12 freq |
|---:|---|---|---|---|---:|---:|
| 1 | Small Erdős-Rado sunflower numbers f(4,3), f(3,4) | specific | Extremal set theory | RR 1, 43 pts (14-1-0) | 85.6 | 1.000 |
| 2 | Oberwolfach problem for order 61 | specific | Designs, codes and finite geometry | RR 2, 43 pts (14-1-0) | 85.4 | 1.000 |
| 3 | Small bipartite Ramsey cells R(K_{s,t},K_{u,v}) | specific | Ramsey and related | RR 3, 39 pts (13-0-2) | 83.9 | 1.000 |
| 4 | Gap-one covering numbers C(v,k,t), v<=16 | specific | Designs, codes and finite geometry | RR 4, 36 pts (12-0-3) | 83.8 | 1.000 |
| 5 | Stahl's conjecture for k=4 (all n), first instance chi_45(K(11,4)) | general | Graph coloring | RR 5, 31 pts (10-1-4) | 82.9 | 1.000 |
| 6 | Hypergraph Ramsey number R(K4^-, K5; 3) | specific | Ramsey and related | RR 6, 31 pts (10-1-4) | 80.7 | 1.000 |
| 7 | Smallest k-chromatic graphs of girth g: n_6(4), n_5(5), n_7(4) | specific | Graph coloring | RR 7, 25 pts (8-1-6) | 82.1 | 1.000 |
| 8 | Small Turán numbers ex(n;C4), ex(n;{C3,C4}) and siblings | specific | Extremal graph theory and cages | RR 9, 19 pts (6-1-8) | 79.4 | 0.993 |
| 9 | Maximum C4-free subgraph of Q_7 (Erdős #86) | specific | Extremal graph theory and cages | RR 16, 3 pts (0-3-12) | 76.5 | 0.028 |

Alternates, in order (blocked by the cap, then outside the round robin):

| Alternate | Kind | Consensus (rank) | Top-12 freq | Why not a finalist |
|---|---|---:|---:|---|
| `ramsey-books-small` | specific | 81.2 (#7) | 1.000 | Round-robin 8th (25 points), top-12 in every perturbation; blocked by the two-per-subarea cap (Ramsey). |
| `ramsey-wheels-small` | specific | 79.0 (#10) | 1.000 | Round-robin 10th; top-12 in every perturbation; blocked by the cap (Ramsey). |
| `kakeya-f3-k4` | specific | 77.5 (#12) | 0.569 | Round-robin 11th; calibration-grade; blocked by the cap (designs). |
| `feder-subi-constant` | general | 77.1 (#13) | 0.368 | General. Round-robin 12th (12 points), top-12 frequency 0.368; blocked by the cap (Ramsey; also blocked if classed as colouring). Strongest R1 general target after Stahl. |
| `wegner-planar-delta4` | general | 77.6 (#11) | 0.652 | General. Consensus 11th (77.6), top-12 frequency 0.652, the highest-scoring general problem after Stahl; 0-3-12 in the round robin, losing most heavily under the verification profile (planar formalization, G4); blocked by the cap (colouring). |
| `earth-moon-alpha3` | general | 76.8 (#14) | 0.204 | General. Consensus 14th (76.8), lowest card spread among general items (3.6); blocked by the cap (colouring); direct race with Szeider. |
| `ramsey-multicolor-small` | specific | 76.7 (#15) | 0.151 | Round-robin 15th; blocked by the cap (Ramsey). |
| `erdos-gyarfas-pk-free` | general | 76.4 (#17) | 0.009 | General. Consensus 17th (76.4), outside the round robin; P14-free is the next infinite class by the published search method; termination not guaranteed; crowded area. |
| `mms-k8` | general | 75.0 (#23) | 0.000 | General. Consensus 23rd (75.0); exact reduction to seven instances with Farkas-certificate route; low race; the 2013 attempt at k=8 failed. |
| `barnette-faces-10` | general | 74.2 (#24) | 0.001 | General. Consensus 24th (74.2); a certified re-check of the faces<=8 theorem is valuable on its own after the June 2026 checker bug fix. |

### 9.1 General finalist: Stahl's conjecture for k = 4

- **Exact statement.** A k'-fold colouring of a graph assigns each vertex a set of k' colours with adjacent vertices getting disjoint sets; chi_{k'}(G) is the least number of colours that allows one. The Kneser graph K(n,k) has the k-subsets of [n] as vertices, adjacent when disjoint. Stahl's conjecture: for n >= 2k and k' = qk - r with q >= 1 and 0 <= r <= k-1, chi_{k'}(K(n,k)) = qn - 2r. Target: k = 4, for all n >= 8 and all k'.
- **Why it is open.** Stahl proved k = 2 and k = 3. van den Heuvel and Xu ([arXiv:2407.05730](https://arxiv.org/abs/2407.05730), v2 2025-01-09) prove (Theorem 1.8) that for fixed k it suffices to verify one value chi_{qk-(k-1)}(K(n,k)) = qn - 2(k-1), with q >= q0(n,k), for each 2k <= n <= n0(k). For k = 4 their text states that only chi_{4q-3}(K(n,4)) is needed, for 8 <= n <= 10 with q = 13 and for 11 <= n <= 39 with q = 12 (the research agent reads the paper's Lemma 3.4 as possibly covering n = 39, leaving 28). Here n = 8, 9 follow from Stahl's cases and n = 10 from Kincses-Makay-Maróti-Osztényi-Zádori (EJC 2013). The first open case is whether chi_45(K(11,4)) = 126; Stahl's construction gives <= 126 and their Theorem 1.5 gives >= 124. An arXiv search on 2026-10-03 found no later work. Tardif and Zhu ([arXiv:1906.03748](https://arxiv.org/abs/1906.03748)) show the conjecture would bound the Poljak-Rödl ratio for Hedetniemi-type products, so it matters beyond Kneser graphs.
- **Route to checkable progress (R1).** Each instance asks: does K(n,4) have a 45-fold colouring with 12n-7 colours? Equivalently: is there a multiset of 12n-7 intersecting families of 4-subsets of [n] covering every 4-subset exactly 45 times? A counting reduction, derived by a research agent and not yet in the literature, makes n = 11 small. Stars (all 4-sets through one point) are the largest intersecting families (size C(n-1,3) = 120 at n = 11, by Erdős-Ko-Rado), and every non-star family has at most C(n-1,3) - C(n-5,3) + 1 = 101 (Hilton-Milner). The total deficit against all-star classes is (12n-7)C(n-1,3) - 45C(n,4) = C(n-1,3)(3n/4 - 7), which is 150 at n = 11. Hence at most 7 of the 125 colour classes are non-trivial (not contained in a star), every other class is a subset of a star, and the deficits of all classes sum to exactly 150, because coverage is exact. That is a small ILP/SAT model with S_11 symmetry. The builder checked the arithmetic; with 124 colours the total deficit is exactly 30 and at most one class can be non-trivial.
- **Smallest concrete first milestone.** Show that K(11,4) has no 45-fold colouring with 124 colours (deficit 30, at most one non-star class). This is calibration-grade and moves the bound to chi_45(K(11,4)) >= 125. The open instance comes next: no 45-fold colouring with 125 colours, giving chi_45(K(11,4)) = 126. Each further n is a separate theorem: n = 12, 13, ..., 39.
- **How progress is verified.** A Lean proof of the counting lemma (Erdős-Ko-Rado and Hilton-Milner bounds plus the deficit identity, all elementary), then LRAT-checked UNSAT of the reduced model with a separately proved symmetry-breaking predicate, or an exact rational ILP certificate (Farkas leaves of a branch tree). A colouring found on the positive side would disprove the conjecture and is checked directly. Theorem 1.8 specialised to k = 4 is counting and could be formalized to close the loop from 29 instances to the general k = 4 statement.
- **Main risk.** Growth in n. The deficit-to-Hilton-Milner ratio rises from about 7.9 at n = 11 to about 31 at n = 39, and K(39,4) has 82,251 vertices and 462 colours, so the full k = 4 theorem may be a wall and the realistic outcome is the first several n. The paper notes that smaller q suffices for larger n, which may shrink later instances; this has not been checked. The counting reduction is an agent derivation that must be proved before use. Race risk is low: only the original authors have worked on this since 2024.
- **Protocol fit.** 29 graded obligations with executable acceptance, which supply one task family for the controlled cohort and a frontier obligation (n = 11) for the case study. The first milestone fits within hours.

### 9.2 The specific finalists (dossiers in the first report)

- **1. Small Erdős-Rado sunflower numbers f(4,3), f(3,4).** 54 <= f(4,3) <= 83 and 39 <= f(3,4) <= 49 (Axante-Budala-Chitic-Dumitru-Nacu, [arXiv:2609.06175](https://arxiv.org/abs/2609.06175), 2026-09-05). First milestone: reproduce 83 and 49, then f(4,3) <= 82 or f(3,4) <= 48 by LRAT. Risk: the same group may tighten the bounds during the experiment. First report Section 9.2.
- **2. Oberwolfach problem for order 61.** Every 2-factor type of order 61 (about 38,000 types before known families) decomposes K_61; orders <= 60 were done computationally ([arXiv:1903.12112](https://arxiv.org/abs/1903.12112)). Positive-only, polynomial checker, thousands of independent obligations; low reasoning content per instance. First report Section 9.4.
- **3. Small bipartite Ramsey cells R(K_{s,t},K_{u,v}).** Open cells of DS1 Tables IVb-IVc, first R(K_{3,3},K_{3,4}) in {19,20}; unchanged since 2021. Colourings check in O(n^3); nonexistence needs LRAT plus certified symmetry breaking. First report Section 9.1.
- **4. Gap-one covering numbers C(v,k,t), v<=16.** Gap-one covering numbers, e.g. C(13,6,3) in {20,21}; Krug's C(12,6,4)=41 ([arXiv:2607.23766](https://arxiv.org/abs/2607.23766)) is the LRAT and cake_lpr precedent. Krug is active on the same families. First report Section 9.5.
- **6. Hypergraph Ramsey number R(K4^-, K5; 3).** R(K_4^-,K_5;3) in [14,16] (DS1 rev. 18, Section 7.1(b)): 2-colour the triples of [14] with no 4-set spanning >= 3 red triples and every 5-set containing a red triple. The CNF is tiny (455 variables at n=15). It is the smallest instance in the pool and a good calibration-to-frontier bridge, but it is one family of two obligations.
- **7. Smallest k-chromatic graphs of girth g: n_6(4), n_5(5), n_7(4).** 29 <= n_6(4) <= 64 (Rampone, [arXiv:2608.23652](https://arxiv.org/abs/2608.23652)) and 32 <= n_4(6) <= 40 (Goedgebeur, [arXiv:1707.07581](https://arxiv.org/abs/1707.07581)). Witnesses check via an LRAT proof of non-colourability; lower bounds need certified canonical enumeration. First report Section 9.3.
- **8. Small Turán numbers ex(n;C4), ex(n;{C3,C4}) and siblings.** ex(41;C_4) >= 132 with ex(40;C_4)=127 exact, plus the first open girth-5 and other cycle-family orders (Afzaly-McKay data). Many first-open orders and replays of unpublished exact ranges. First report Section 9.7.
- **9. Maximum C4-free subgraph of Q_7 (Erdős #86).** Erdős #86: a(n) = maximum edges of a C_4-free subgraph of Q_n; 304 <= a(7) <= 308 (OEIS A245762, 2026-08-27). a(6) = 132 rests on an unchecked 1994 upper bound, so certifying it is a cheap first step. a(7) <= 307 needs a global argument; ILP already failed.

### 9.3 General alternates closest to the cut

These are not finalists. They are the substitutions to make if a campaign wants a second general target, or is willing to relax the subarea cap.

**Wegner's conjecture for planar graphs with Delta <= 4 (chi(G^2) <= 9).** Open; the best bound is 12 (Bousquet-de Meyer-Deschamps-Pierron, [arXiv:2204.05791](https://arxiv.org/abs/2204.05791), arXiv-only since 2022), named as the current best in [arXiv:2604.01126](https://arxiv.org/abs/2604.01126) (2026-04-01). An August 2026 paper ([arXiv:2608.23590](https://arxiv.org/abs/2608.23590)) cites 13 instead. Route (R2): LP-driven automatic discharging over a library of configurations whose reducibility is list extension on the square of the configuration. That is checkable per configuration by greedy orders, Alon-Tarsi coefficients or SAT with LRAT, and the authors' code is public. First milestone: an independent exact re-verification of the 12 (rational LP solution plus re-certified reducibility of every configuration), which also settles its unrefereed status. Then run the loop at 11. Verification: an exact LP certificate plus per-configuration certificates; the global Euler-formula argument is a trusted wrapper unless it is built on the unreviewed Lean 4CT hypermap ports. Main risk: local reducibility may not reach 11, planar formalization is expensive, and the original group can move first.

**Feder-Subi colour-change constant.** The conjecture: every 2-edge-colouring of Q_n has an antipodal path with at most one colour change. Quantitatively, the best bound on colour changes along an antipodal geodesic is 0.3125n + 6. Kirchweger-Peitl-Subercaseaux-Szeider ([arXiv:2511.08386](https://arxiv.org/abs/2511.08386), 2025-11-11) verified Feder-Subi for n <= 7. Their Lemma 8 bounds the number of changes by floor(n/k)(f-hat(k)+1) + (n mod k), where f-hat(k) is a finite maximum over 2-colourings of Q_k defined in that paper, and a SAT computation of f-hat(6) gives 0.3125. Route (R1): certify f-hat(7). The paper calls it the more immediate candidate, with under 1M clauses. f-hat(7) < 1.1875 gives a constant below 0.3125 for all n. Verification: a witness colouring for the lower bound and LRAT with a verified cardinality encoding for the upper bound; Lemma 8's arithmetic in Lean. Main risk: f-hat(7) may not fall below the threshold; computing f-hat is an optimisation rather than a decision problem; the authors named it as their next step. The Wu-Yang Norine claim ([arXiv:2607.19276](https://arxiv.org/abs/2607.19276)) does not cover Feder-Subi.

**Earth-Moon for biplanar graphs of bounded independence number.** The bounds 9 <= max chi(biplanar) <= 12 are untouched. Szeider ([arXiv:2609.28102](https://arxiv.org/abs/2609.28102), 2026-09-23) proved that biplanar graphs with alpha <= 2 are 9-colourable, by SMS enumeration (3271 candidates) and LRAT refutations streamed into Lean, modulo three planar facts. Route (R1): the same pipeline. Target statement: every biplanar graph with alpha <= 3 is 9-colourable. This is finite: by a Turán count the complement is K_4-free, which forces n <= 37 (an agent derivation, unverified). First milestone: no 18-vertex biplanar graph with alpha = 2, the only order left for an alpha = 2 example to Gethner-Sulanke's Open Problem 2 according to the source sweep. Verification: SMS completeness certificate plus LRAT checked in Lean, trusting the same planar facts. Main risk: Szeider names these follow-ups himself (ten days old), the alpha = 3 enumeration may be infeasible, and none of this moves 9..12 without a construction.

Further back: **Erdős-Gyárfás for P_14-free graphs** (R3; the P13-free search took 12 serial hours, P14 ran out of memory in parallel; termination not guaranteed), **MMS for k = 8** (R1; exactly seven instances n = 33..39 by Chowdhury's lemma and divisibility; exact re-certification of k = 6, 7 is new; failed on 2013 hardware), and **Barnette's conjecture** (R2; a certified re-check of faces <= 8 is valuable after the 2026-06-17 checker fix; faces <= 10 needs reductions that preserve 3-connectivity).

### 9.4 How the shortlist maps onto the paper protocol

- **Controlled cohort.** All nine finalists supply frozen exact obligations with executable acceptance. Stahl adds one family of graded instances, with Theorem 1.8's counting lemma as a reusable formal component. Retrospective tasks are the neighbouring known values: Stahl's k = 2, 3 cases and the n = 10 instance of k = 4 (Kincses et al. 2013), Oberwolfach orders <= 60, C(12,6,4) = 41, DS1 exact cells. Adding Wegner (re-verifying the 12) or Feder-Subi (reproducing f-hat(6)) would add one general-flavoured family each.
- **Frontier case study.** The general option is chi_45(K(11,4)) = 126, a first open instance with low race risk. The specific options from the first report remain f(4,3) <= 82, n_4(6) >= 33 and R(K_{3,3},K_{3,4}).

## 10. Are there general problems wise to attempt?

Yes, but only one clears the bar outright, and it is general in the computer-assisted-proof sense rather than a famous conjecture in full. **Stahl's conjecture for k = 4** has a published finite reduction, graded checkable obligations, an elementary Lean surface, and low race risk. It ranked above 15 of the 19 strongest specific cells from the first tournament and stayed in the top 8 under every weighting tested. Expect the first few n, not the whole k = 4 theorem.

Three more general targets are credible and close: Wegner Delta = 4, the Feder-Subi constant, and Earth-Moon at alpha <= 3. They sit at ranks 11-14, each ahead of at least nine of the 19 specific cells. Each has a concrete first milestone that can be finished and checked. Each loses ground for a stated reason: planar formalization cost (Wegner), an optimisation step that may miss its threshold (Feder-Subi), or a direct race with the author who named the step (Earth-Moon, Feder-Subi).

The rest of the general pool is not wise to attempt now:

1. **Proved for large parameters with inexplicit thresholds** (Erdős-Faber-Lovász, Oberwolfach, Sumner, Kelly, 1-factorization, Jørgensen). Only finite ranges remain, and those are specific subcases.
2. **No certificate route** (Hadwiger t = 7 and its K_7^- intermediate, Tutte's 3-flow conjecture, Fan-Raspaud, Berge-Fulkerson, reconstruction, colouring conjectures for general degree-bounded graphs). The next result would be a long structural proof.
3. **Saturated method or computational wall** (the union-closed constant, the tetrahedron Turán density, Sidorenko's smallest open case, evasiveness at n = 10, Rota at rank 5, Kotzig at K_64).
4. **Credible but outranked** (Erdős-Gyárfás P_14-free, MMS k = 8, Barnette faces <= 10, the K_4^- Turán density, the Caccetta-Häggkvist constant, Steiner spectra, cyclic colouring at Delta* = 5, the thrackle bound, Rado 3-colour families, sensitivity versus degree, Hadwiger at alpha = 2, antimagic trees, MOLS spectra, 16 lonely runners, the fractional chromatic number of the plane). These score 64-76 and lose on an untested next step, small gains, or races. They are reasonable second-campaign targets once a first campaign has measured throughput.
5. **Unbounded search or a missing idea** (planar 3-colouring without 4-6 cycles, planar 3-choosability without 4-7 cycles, the planar list-edge-colouring thresholds, strong chromatic index at Delta = 4, Ryser's small cases, unimodality for trees). These score 55-63: their checkers are good, but the next step is either an open-ended counterexample search or a new reducibility idea.
6. **Mostly prose** (Erdős-Hajnal for six-vertex graphs, Černý, Graham-Häggkvist, burning, Gallai, Matheson-Tarjan, Vizing Delta = 6). These are the seven lowest-ranked candidates (42-55).

The famous conjectures in full (Hadwiger, Erdős-Hajnal, union-closed, sunflower, Hadamard, Erdős-Szekeres, chromatic number of the plane) are not wise targets. Two recent counter-signals are worth noting. In September 2026 an AI system produced a Lean-checked claim of Erdős-Hajnal for P_6, modulo cited theorems. In 2026 several famous conjectures were settled by AI-assisted work. Both show that proof-style progress on general statements is possible for model-driven teams. But the evidence from those cases does not identify a route that a proofGraph campaign could follow with measurable, checkable steps under the paper protocol, and that is what this metric scores.

## 11. Caveats and limitations

- All four scorecards are model judgments. The reviewers saw only dossiers written by the builder and the research agents, so framing errors in a dossier propagate to every card.
- Several load-bearing facts are agent derivations, not published statements: the Hilton-Milner reduction for Stahl at n = 11 (the builder checked the arithmetic), the n <= 37 bound for Earth-Moon at alpha <= 3, the Bollobás bounds for Ryser, and the tau values for thrackle dumbbells. Each must be proved before a campaign relies on it.
- Some general targets are anchored on unrefereed results: Wegner's 12, Barnette's faces <= 8 (after a checker bug fix), Allikvere's 14-15 runners, White's Ryser (4,2), Meng's antimagic trees. Their first milestones are re-verification. That is valuable, but it is not new mathematics.
- Subarea assignment affects the cap. Feder-Subi was classed as Ramsey; it would also be blocked as colouring.
- The arXiv API rate-limited every agent. Status checks then relied on abstract pages, listing pages and HTML search. An 'open' verdict that rests on not finding a resolution is marked `partially`.
- No candidate was piloted on proofGraph hardware. Compute estimates come from the last published step. Measure a bounded slice per family (for Stahl, the 124-colour case at n = 11) before fixing budgets.
- The repository was read only. No file was created except the two deliverables (and scratch files in the session scratchpad).
