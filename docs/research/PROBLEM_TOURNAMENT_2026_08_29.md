# ProofGraph problem-feasibility tournament — 2026-08-29

Dated research report. Its product capabilities, mathematical status and rankings
describe the assessment below, not a continuously updated comparison. See the
[problem guide](../CHOOSING_A_PROBLEM.md) for current target-selection practice.

## Executive finding

The V1 evidence tournament puts **total coloring at maximum degree six** and
**Tuza's triangle packing-cover conjecture at maximum degree eight** in a
statistical and substantive top tier. Both finished the 18-target round robin
at 16 wins, one draw, and no losses, and their head-to-head match was a draw:
78.87 versus 78.83 on the weighted 100-point rubric. Total coloring is ranked
first only by the frozen deterministic score-difference tie-break.

That 0.04-point separation is not a meaningful claim that one problem is
mathematically easier. The useful result is the shortlist:

1. **Total coloring Δ≤6** is the best default first onboarding pilot. It has a
   tiny local certificate, excellent reuse of the current graph/SAT/Lean
   stack, and clean recoloring and critical-graph handoffs.
2. **Tuza Δ≤8** is the strongest causal-handoff pilot. The immediately prior
   Δ≤7 work used reducible sets and a catalog of 1,144 checked local
   certificates, unusually close to ProofGraph's intended architecture. It is
   also an active-race target, so novelty and duplicate-work checks are
   mandatory before committing.
3. **Erdős–Gyárfás** and **Hajós Δ≤6** form the next tier. The former has
   exceptionally small two-sided artifacts and current cubic reductions; the
   latter has direct cycle-partition certificates and strong formalization
   fit.

The recommendation is therefore a **bounded onboarding bake-off**, not an
immediate theorem-scale run: implement and measure the checker/generator/node
surface for total coloring and Tuza, with Erdős–Gyárfás or Hajós as a third
control if the budget allows. Select the first full discovery campaign using
measured throughput, useful-node yield, independent replay rate, and causal
handoff rate. Literature-only model scoring cannot supply those measurements.

## What was actually evaluated

This was an evidence tournament, not a set of mathematical discovery pilots.
Three fresh, role-isolated model executions received the exact same frozen
packet and independently scored all 20 dossiers against nine criteria:

- a causal graph-theory, certificate, and formalization reviewer;
- a systems, checker, and fixed-budget tractability reviewer;
- a skeptical status, novelty, onboarding, and extrapolation reviewer.

Each execution produced one complete criterion-by-criterion scorecard. The
builder then deterministically converted those global dossier scores into a
full round robin. The calls used the same model family with different frozen
roles and fresh contexts, so “independent” means operationally separate—not
statistically independent and not independent human peer review.

The prospective run contains:

- 18 candidates and 153 unique pairings;
- 459 derived evaluator ballots and 4,131 criterion assessments;
- zero abstentions and zero unresolved matches;
- 140 matches with at least one criterion-level evaluator dissent.

The high dissent count is useful. The skeptical reviewer consistently
discounted proposed-but-unimplemented generators, checkers, and Lean adapters;
for example, it scored total coloring 65.32 and Tuza 60.34, versus 84–89 from
the two fit/causality reviewers. All three still placed total coloring in their
top two; two placed Tuza first, while the skeptical reviewer demoted Tuza to
fifth because of its active-race and universal-extrapolation risks.

The two prior-project controls—graceful spiders and the historical SSNC
surface—were evaluated in their own bracket. They never enter prospective
standings or novelty comparisons.

The complete replayable records are in the
[tournament package](../../problems/proofgraph_target_tournament_2026_08_29/README.md),
including the [prospective standings](../../problems/proofgraph_target_tournament_2026_08_29/results/prospective-standings.json),
[all ballots and match records](../../problems/proofgraph_target_tournament_2026_08_29/results/prospective-run.json),
and the [content-binding manifest](../../problems/proofgraph_target_tournament_2026_08_29/result-manifest.json).

## Rubric and admission gates

The 100-point rubric was frozen before evaluator calls:

| Criterion | Weight |
|---|---:|
| Certificate simplicity and independent replay | 18 |
| Finite parameterization and canonical generation | 15 |
| Causal decomposition and reusable sublemmas | 15 |
| Fit with the current ProofGraph stack | 12 |
| Fixed-budget tractability and distributability | 10 |
| Formalization readiness | 10 |
| Value of proof-, counterexample-, or bounded-progress outcomes | 8 |
| Novelty, open-status freshness, and clean evaluation | 7 |
| Value of partial mathematical progress | 5 |

Four gates run before scheduling: frozen finite semantics, an identified
independent checker path, clean prospective/control separation, and—in the
prospective bracket—a primary or authoritative status basis. The last gate is
an evidence-admission check, not an openness certificate: exact-slice
inferences are encoded as uncertainties. No gate certifies that an
implementation exists. Every selected target still needs a fresh exact-status
audit, an implemented checker, and a measured pilot before launch.

The final ordering is deterministic: tournament points, cumulative score
difference, wins, opponent points, the frozen criterion order, then lexical
candidate ID. A weighted match difference within 1.5 points is a draw. Votes
have no mathematical authority, cannot create claim status, and cannot close a
ProofGraph node.

## Ranked candidates

“Mean” is the average of the three reviewers' weighted scores, not a proof
probability. W–D–L is the pairwise tournament result.

| Rank | Candidate | Mean | W–D–L | Why it placed here; principal limitation |
|---:|---|---:|---:|---|
| 1 | [Total coloring Δ≤6](https://arxiv.org/abs/2507.12737) | 78.87 | 16–1–0 | Direct vertex-and-edge coloring certificate; near-maximal current-stack and Lean fit; rich fan/recoloring handoffs. Universal reducibility coverage is still unevidenced. |
| 2 | [Tuza Δ≤8](https://arxiv.org/abs/2608.06538) | 78.83 | 16–1–0 | Best causal decomposition, replay, and partial-progress profile; recent Δ≤7 certificate-catalog method is highly transferable. The August 2026 boundary is an active race and Δ8 scaling is unknown. |
| 3 | [Erdős–Gyárfás](https://arxiv.org/abs/2605.22844) | 76.45 | 14–1–2 | Cycle or counterexample witnesses are tiny; cubic reductions and [certified bipartite computation](https://arxiv.org/abs/2608.02675) fit the graph stack. Universal closure may remain far beyond bounded census results. |
| 4 | [Hajós Δ≤6](https://arxiv.org/abs/1705.07066) | 76.28 | 14–1–2 | Exact cycle-partition certificates, finite exact-cover search, and local splicing lemmas are excellent ProofGraph objects. A complete degree-six reduction tree is not known. |
| 5 | [Linear arboricity Δ≤7](https://arxiv.org/abs/2207.07169) | 74.48 | 12–1–4 | Four linear forests give a cheap exact checker and strong coloring/partition stack reuse. The exact degree-seven status is inferred from neighboring resolved degrees and needs a stricter launch audit. |
| 6 | [Strong chromatic index Δ≤4](https://arxiv.org/abs/1806.07012) | 73.41 | 11–2–4 | A clean 21-to-20 one-color gap, local distance-two coloring checks, and critical-neighborhood handoffs. Status confidence is medium and canonical census growth is unmeasured. |
| 7 | [Gallai path decomposition Δ≤6](https://arxiv.org/abs/1609.06257) | 72.38 | 10–2–5 | Path lists and exact edge coverage are compact certificates; splicing and endpoint obligations are naturally causal. The degree-six frontier and current outside activity need rechecking. |
| 8 | [Fan–Raspaud](https://arxiv.org/abs/2607.29511) | 71.55 | 10–1–6 | Three perfect matchings with empty triple intersection are tiny replayable artifacts with useful cut/exchange lemmas. Heavy literature and an [active ProofAtlas effort](https://www.proofatlas.ai/collaboration/fan-raspaud-conjecture/) lower clean-experiment novelty. |
| 9 | [Acyclic edge coloring Δ≤5](https://arxiv.org/abs/2306.15813) | 68.83 | 7–2–8 | Reuses coloring SAT and gives useful alternating-path nodes. Bichromatic-cycle constraints, negative certificates, and exact fixed-degree status need work. |
| 10 | [Berge–Fulkerson](https://arxiv.org/abs/2607.29511) | 68.26 | 7–2–8 | Six matching bitsets with exact edge multiplicity are exceptionally easy to replay. It is structurally stronger and likely much harder than Fan–Raspaud. |
| 11 | [Borodin–Kostochka Δ=9](https://arxiv.org/abs/1203.5380) | 67.53 | 6–3–8 | Critical-graph, clique, and reducible-configuration nodes align with current coloring machinery. The universal degree-nine nonexistence leap and medium status confidence suppress tractability. |
| 12 | [Bermond–Thomassen k=4](https://arxiv.org/abs/2608.12948) | 66.12 | 6–1–10 | A clean first-open parameter and four disjoint directed cycles make a tiny positive certificate. The scope is simple loopless digraphs with outdegree counted by distinct out-neighbors; directed generation and formal semantics are a new domain layer. |
| 13 | [Exact R(3,10)](https://www.cs.rit.edu/~spr/ElJC/ejcram18.pdf) | 64.04 | 5–0–12 | Exact 40/41 boundary, strong saturation/cube decomposition, and mature SAT-proof precedent. It is an excellent distributed-system stress test but probably too expensive for the first theorem campaign. |
| 14 | [Planar Vizing Δ=6](https://doi.org/10.1007/s00453-025-01350-8) | 62.33 | 3–1–13 | Embedding-local configurations and discharging can yield meaningful lemmas. Canonical planar generation, embedding replay, and formal discharging dominate onboarding. |
| 15 | [Tutte 5-flow](https://link.springer.com/article/10.1007/s00493-025-00159-x) | 61.67 | 3–1–13 | A modular flow is checked locally and cut contractions make reusable nodes. The unrestricted conjecture is extremely deep and has an [active ProofAtlas collaboration](https://www.proofatlas.ai/collaboration/tuttes-5-flow-conjecture/). |
| 16 | [Woodall dijoin packing](https://link.springer.com/article/10.1007/s00493-025-00159-x) | 59.51 | 2–0–15 | Tight cuts, flows, and improved packing bounds give valuable partial results. Directed-cut infrastructure and optimality/coverage certificates are substantial new work. |
| 17 | [Barnette](https://arxiv.org/abs/2202.11641) | 57.70 | 0–1–16 | Tight cuts, braces, and Hamiltonian witnesses are structurally attractive. Existing work reports enormous case counts—[339,068,624 cases in one restricted setting](https://arxiv.org/abs/2508.03531)—and non-Hamiltonicity replay is heavy. |
| 18 | [Graph reconstruction](https://arxiv.org/abs/2601.00620) | 57.02 | 0–1–16 | Excellent canonical-labeling and deck-hashing stress test with useful reconstructible invariants. Certified nonisomorphism is new infrastructure, and bounded census has a weak bridge to universal proof. |

## How to use the ranking

The top two expose a productive design choice:

- Choose **total coloring Δ≤6** when the priority is the smallest domain delta
  and fastest honest end-to-end onboarding.
- Choose **Tuza Δ≤8** when the priority is testing whether causal handoff and
  reusable local certificate catalogs—the distinctive ProofGraph thesis—work
  on a live frontier.
- Choose **Erdős–Gyárfás** when the priority is balanced construction/search
  outcomes and meaningful bounded computation.
- Keep **R(3,10)** as a later distributed scale and proof-replay benchmark, not
  as the first measure of whether research-node collaboration works.

A good first bake-off should freeze one informative bounded slice per target,
then measure the same quantities under the same wall-clock/model/CPU envelope:

1. canonical instances generated and independently coverage-checked;
2. proposed versus accepted nodes, with rejection reasons;
3. independently replayed certificates and bytes/time per certificate;
4. nonduplicate causal handoffs that another worker actually reuses;
5. useful verified lemmas or bounded exclusions per unit budget;
6. Lean onboarding surface and any unformalized semantic gap.

After that run, the fixed-budget tractability and current-stack-fit scores
should be replaced with measurements and the tournament replayed. This is the
direct route to giving the first full discovery experiment its best chance,
without turning target selection into a production-audit project.

## Status hygiene and exclusions

The status cutoff is 2026-08-29. The source-capture pass attempted 36 frozen
URLs and retained 32 successful response digests. Four URLs were unavailable:
two prior-project control links, one ScienceDirect graph-reconstruction page,
and one ScienceDirect planar-edge-coloring page. The two prospective dossiers
also have successfully retrieved alternative sources. A response digest proves
what bytes were fetched on that date; it does not replace expert reading or a
launch-day literature search.

The pre-freeze semantic audit corrected the Bermond–Thomassen dossier from a
directed-multigraph interpretation (which would make the statement false) to
the standard simple loopless digraph domain used by its sources. None of the
three retained scoring rationales depended on parallel arcs; the corrected
packet and every downstream digest were regenerated before this checkpoint.

Four candidates are explicitly provisional at the exact-slice level. Tuza
Δ≤8, linear arboricity Δ≤7, Hajós Δ≤6, and acyclic edge coloring Δ≤5 are
inferred from sourced neighboring results or a sourced general conjecture; the
retained sources do not directly say those exact slices are open. Their
dossiers carry `exact-slice-status-inferred`, and none may be launched without
a targeted literature and expert check.

Five superficially attractive targets were deliberately kept out:

| Target | Disposition | Reason |
|---|---|---|
| [Cycle Double Cover](https://arxiv.org/abs/2607.16356) | Excluded | 2026 proof expositions make it proof-ingestion material, not a clean open target. |
| [Cubic 3-decomposition](https://arxiv.org/abs/2608.25385) | Quarantined | A proof claim appeared on 2026-08-26 and needs expert verification. |
| [1–2–3 conjecture](https://arxiv.org/abs/2604.15138) | Excluded | Current literature reports it solved. |
| [Total 1–2 coloring](https://arxiv.org/abs/2506.14253) | Quarantined | A 2025 proof claim conflicts with papers continuing to call it open. |
| [Goldberg–Seymour](https://arxiv.org/abs/2407.09403) | Excluded | Published proof routes remove it from clean open targets. |

Every prospective entry is marked `launch_time_status_recheck_required=true`.
No full experiment should begin until that recheck, exact campaign semantics,
the independent checker, and the bounded resource envelope are all frozen.

## Limitations

- No candidate in this tournament was given an empirical ProofGraph discovery
  pilot. Proposed adapters, generators, and replay routes remain hypotheses.
- Three model roles reduce single-prompt bias but do not replace graph-theory
  experts or independent literature review.
- The fixed CPU, memory, token, and wall-clock envelope was described
  qualitatively rather than calibrated with candidate-specific measurements.
- Pairwise ballots are deterministic projections of three global scorecards;
  they are not 459 separate debates or model calls.
- The ranking is a research-priority artifact only. It is not mathematical
  evidence, an openness certificate, a probability of proof, or a reason to
  promote any ProofGraph claim.
