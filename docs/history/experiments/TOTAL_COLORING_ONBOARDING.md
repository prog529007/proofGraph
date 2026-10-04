# Total Coloring vs. Tuza: measured onboarding decision

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: prospective target lane, generic campaign adapter, evidence-rich causal
stages, positive Lean route, pinned distributed driver, and spawned no-model
rehearsal are implemented. The exact-commit live promotion and archive replay
remain empirical launch gates.
Checked: 2026-08-30.

The selected theorem-scale workload and its operator sequence are frozen in
[`TOTAL_COLORING_THEOREM_SCALE_PLAN.md`](TOTAL_COLORING_THEOREM_SCALE_PLAN.md)
and
[`THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md`](THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).

## Decision

Use **Total Coloring at maximum degree six** for the first theorem-frontier
distributed campaign. Retain **Tuza** as the causal-control lane, initially on
the exact degree-seven certificate corpus and conceptual sublemmas rather than
asserting that its finite method transfers to degree eight.

This is not because Total Coloring scored 0.04 points higher in the tournament.
It is because the implementation audit exposed a real asymmetry:

- Total Coloring has a clean direct certificate, an exact linear-size SAT
  encoding, a small extension to the current finite-graph Lean surface, and a
  status argument anchored by an unresolved planar subclass.
- The August 2026 Tuza paper is exceptionally well aligned with ProofGraph's
  causal architecture, but its concluding remarks explicitly say that all
  finite classifications used at degree seven must be redone beyond that
  boundary and make no prediction that the method survives. The paper proposes
  `mad(G) < 8` and a conceptual proof of its 1,144-certificate proposition as
  natural next questions; it does not state that `Delta <= 8` is the next
  tractable theorem.

Primary sources:

- [Su–Fang–Zhu, Total Coloring](https://arxiv.org/abs/2507.12737v1): defines
  the target semantics, records the known degree-below-six boundary, and says
  even the planar maximum-degree-six case remains open.
- [Gupta, Tuza maximum degree seven](https://arxiv.org/abs/2608.06538v1):
  proves the degree-seven result with reducible pairs and 1,144 checked local
  certificates. Sections 12 and Appendix A state the transfer limitation and
  exact computation boundary.

The launch must still receive a final expert novelty/status check. The frozen
snapshot is evidence, not authoritative mathematical-status certification.

## What is implemented

The authority-inert `proofgraph_target_pilots` package now provides:

1. strict canonical total-eight-color certificates bound to exact
   `SimpleGraph` bytes;
2. a primary replay based on incident-color sets and a differently structured
   replay over all conflicting total-graph object pairs;
3. exact Tuza packing/cover certificates and Puleo-style reducible-vertex-set
   certificates, each with set-based and integer-mask replay paths;
4. a deterministic Total Coloring CNF:
   - object order: vertices, then lexicographic graph edges;
   - variable order: object-major, then ascending color;
   - exact-one clauses in object/color order;
   - conflict clauses over sorted unique adjacent/incident object pairs;
5. a bounded CaDiCaL candidate-producer boundary whose SAT assignments are
   checked by both existing generic SAT-model replayers before decoding;
6. a result-free generic `ResearchCampaign` seed and adapter with exact live
   action construction, route identities, checker capabilities, budgets, tool
   policy, and unrestricted-network policy for Codex research workers;
7. a model-output task → direct certificate → dual checker → recoloring-profile
   handoff, where the distributed-capable deterministic worker actually
   consumes the accepted certificate bytes;
8. structured recoloring-lemma and skeptic/generalization stages. The lemma is
   bound to exact checked handoffs, and the skeptic can consume only the
   canonical checker-approved lemma record and handoffs, never an unchecked
   predecessor prose memo;
9. explicit authority-inert artifacts and research assessments at every stage,
   with diagnostics that distinguish semantic certificate replay from mere
   structural/causal checking of research proposals; and
10. a pinned Lean 4.32.2 positive-certificate package with executable total
   coloring semantics, `checkTotalColoring_sound`, an exact deterministic
   Python-to-Lean witness bridge, and accepted/rejected generated probes. It has
   no UNSAT or negative-authority surface; and
11. a frozen statement, exact negation, status snapshot, positive control, and
   deliberately under-colored negative control.

Nothing in this package closes a claim or treats solver/model output as
mathematical authority. The adapter uses the generic experimental campaign
protocol and remains deliberately separate from the core authority registry.

## Measured local pilot

The replayable report is
[`benchmarks/poc/total_coloring_onboarding_2026_08_30`](../../../benchmarks/poc/total_coloring_onboarding_2026_08_30/README.md).
The command is:

```bash
PYTHONPATH=src python3 tools/run_total_coloring_onboarding_pilot.py \
  --solver /usr/bin/cadical --timeout-seconds 10 --repetitions 3
```

Five cases were each executed three times without network access:

| Case | Variables | Clauses | Outcome | Median proposal time |
|---|---:|---:|---|---:|
| `K2`, 3 colors | 9 | 21 | checked assignment | 2 ms |
| `K2`, 2 colors | 6 | 12 | untrusted refuted candidate | 2 ms |
| `K1,6`, 8 colors | 104 | 641 | checked target handoff | 2 ms |
| `K7`, 8 colors | 224 | 2,156 | checked target handoff | 2 ms |
| `K6,6`, 8 colors | 384 | 3,696 | checked target handoff | 3 ms |

All repeated SAT cases produced the same complete-model digest. All three
target candidates passed both target replays and produced digest-bound
downstream handoffs. The negative control requested no LRAT and therefore
records only `refuted_candidate`, never accepted negative evidence.

The installed solver was CaDiCaL 2.1.3, exact binary digest
`sha256:4acf586001aa286dff6e1a390a273023c3160f0175aba2693e3e6a0065089e70`.
It is not the repository's selected 3.0.1 proof-producing profile. That is
acceptable for positive proposals because direct certificates are replayed;
it is not acceptable for negative conclusions.

These milliseconds establish that target semantics and handoff overhead are
not bottlenecks. They do not measure discovery yield or make bounded examples
evidence for the universal theorem.

## Measured generic campaign canary

The generic four-stage no-model control is recorded in
[`benchmarks/poc/total_coloring_campaign_canary_2026_08_30`](../../../benchmarks/poc/total_coloring_campaign_canary_2026_08_30/README.md).
Reproduce it with:

```bash
PYTHONPATH=src python3 tools/run_total_coloring_campaign_canary.py \
  --solver /usr/bin/cadical \
  --timeout-seconds 10 \
  --run-date 2026-08-30 \
  --output benchmarks/poc/total_coloring_campaign_canary_2026_08_30/result.json
```

It completed four generic campaign steps with zero failures and stopped with
`no_actions` in under one second:

```text
SAT/model candidate
  -> two direct semantic replays
  -> exact deterministic recoloring handoff
  -> structured lemma proposal fixture
  -> structured skeptic fixture
```

The report locks the important causal equalities: the handoff names the exact
accepted certificate digest, the lemma task names the exact handoff digest,
and the skeptic task names the exact retained lemma digest. The lemma and
skeptic text are fixed plumbing fixtures, explicitly not discoveries or
mathematical evidence. This control establishes campaign compatibility and
causal handoff behavior; only a live-model rehearsal can measure research
quality.

## The scientifically informative bake-off

Before freezing the theorem-scale campaign, run one equal-budget, two-lane
research bake-off on this 8-vCPU VM. Reserve two logical CPUs for the
coordinator/UI/checkers and allow at most six concurrent one-action research
workers. If live model-worker memory exceeds the measured envelope, use four
model workers and two checker/Lean workers rather than swapping.

Budget per lane:

- 90 minutes wall clock;
- at most 72 model actions;
- at most six active leases;
- 10 seconds per deterministic SAT/checker action;
- no more than 48 frozen mathematical obligations; and
- identical model/tool budgets and stopping rules.

### Total Coloring lane

Freeze 48 tasks:

- 8 positive semantic controls spanning stars, complete graphs, complete
  bipartite graphs, and sparse degree-six graphs;
- 20 partial-color extension obligations, balanced between extendable and
  deliberately blocked boundaries;
- 12 recoloring-chain or fan obligations whose downstream input is an exact
  accepted predecessor handoff; and
- 8 generalization/skeptic tasks asking whether an observed local recipe is a
  checkable configuration lemma rather than an instance anecdote.

The fully colored graph is not the research prize. Useful outputs are checked
partial-extension lemmas, minimal blocked boundaries, recoloring recipes, and
configurations that another worker actually reuses.

### Tuza causal-control lane

First replay the exact degree-seven source at pinned companion commit
`bf8415fac44f4eeed6c0f7a2273b843d689b065e`. On this VM its fast subset took
4.54 seconds/31 MB, codegree four took 11.32 seconds/21 MB, and codegree five
took 100.77 seconds/16 MB. This makes the complete prior certificate boundary
a cheap and excellent calibration.

Then freeze 48 tasks:

- 8 exact source-corpus replay/handoff controls;
- 16 conceptual compressions of the degree-seven codegree-four catalogue;
- 16 degree-eight local-neighborhood probes explicitly labeled exploratory,
  with no assumption that the degree-seven classification transfers; and
- 8 skeptic/generalization tasks around the reducible-set conditions and the
  paper's `mad(G) < 8` question.

Do not call this a `Delta <= 8` theorem campaign unless the launch status audit
and the measured nodes identify a valid global reduction architecture.

### Selection metrics

Count only checked records:

1. proposal-to-two-path acceptance rate;
2. unique accepted causal handoffs;
3. handoffs consumed by a different worker;
4. independently replayable SAT/packing/cover artifacts;
5. nontrivial local lemmas surviving a skeptic node;
6. Lean-ready statement count and remaining semantic gap; and
7. CPU/model budget per useful accepted node.

Total Coloring remains the default selection unless Tuza produces a materially
better cross-worker reuse rate **and** a credible global reduction target. A
reasonable promotion gate is at least six nonduplicate accepted handoffs, two
cross-worker reuses, and one skeptic-surviving lemma in the chosen lane.

## Generic campaign integration

The target module stays separate from the distributed coordinator and launcher
files, but it now implements the generic `ResearchDomainAdapter` protocol with
these exact stages:

```text
frozen target snapshot + exact graph/local obligation
  -> TotalColoringResearchTask
  -> live model or deterministic SAT candidate
  -> TotalColoringCertificate
  -> two-path CheckedTotalColoringCandidate
  -> TotalColoringRecoloringHandoff
  -> structured recoloring-lemma candidate
  -> structured generalization/skeptic report
```

The current seed is deliberately one finite-instance claim. A successful
certificate or even a promising structured lemma does not close the universal
degree-six theorem. The theorem-scale campaign must treat the lemma/skeptic
artifacts as reusable frontier research and eventually supply a separately
checked global reduction or formal proof architecture.

Implemented action kinds:

- `total-coloring-candidate` — untrusted producer, with the direct certificate
  accepted only after both target semantic paths agree;
- `total-coloring-handoff` — deterministic resolved-input worker and independent
  checker over the exact accepted predecessor;
- `total-coloring-lemma` — canonical proposal that must name all checked source
  handoff digests; and
- `total-coloring-skeptic` — canonical blocked/promising report that must name
  the retained lemma and cannot express a proved/clear disposition.

The seed persists the target, graph, formula, and instance statement. The
adapter persists the certificate, handoff, lemma candidate, and skeptic report
as separate authority-inert artifacts; the coordinator-generated checked
candidate binding is a separate exact observation. `derive_delta` reconstructs
the canonical selected route, recomputes every digest, and rejects a downstream
candidate that substitutes another valid coloring for the one checked
upstream.

The stable live construction surfaces are:

- `TotalColoringCandidateRoute.live_codex` plus
  `build_total_coloring_candidate_action` and
  `total_coloring_codex_output_role_specs`;
- `TotalColoringHandoffExecutor` with explicit worker/checker identity
  functions for a pinned deterministic distributed worker; and
- `TotalColoringTheoremRouteTemplate.live_codex` for the dynamically created
  lemma and skeptic tasks, with stage-specific output-role specs and checkers.

Live routes enable web search, command execution, file changes, and unrestricted
network access within the existing inspected Codex boundary. Exact target and
context bytes remain the only digest-bound campaign inputs.

## Remaining launch gates

The positive Lean package and generated witness bridge are green under normal
and optimized Python tests, a clean offline Lake build, and accepted/rejected
generated probes. Its scope is positive witness semantics only; it creates no
universal theorem or negative SAT authority.

The implementation is ready for the pinned distributed target rehearsal. The
remaining blockers are narrow and empirical:

1. Pass all required normal, optimized, Linux, Lean, browser, distributed, and
   target lanes on the exact clean launch commit.
2. Run a bounded live-model distributed promotion with candidate,
   lemma, and skeptic worker route. Confirm exact output-role handling,
   unrestricted research network access, cross-worker handoff consumption, and
   UI visibility; bind it to a fresh readiness permit and independently replay
   its target-aware archive.
3. Perform the launch-day expert/literature status audit and retain the frozen
   theorem-scale statement, 12 → 3 → 1 wave plan, strategy portfolio, global
   model-action cap, stop conditions, and steering policy.
4. Treat the earlier Total Coloring-versus-Tuza bake-off as an optional target
   comparison, not a hidden prerequisite for exercising the now-selected Total
   Coloring discovery path. Revisit Tuza if measured cross-worker reuse or
   research yield on Total Coloring is poor.

Two later capabilities are not blockers for the positive discovery rehearsal:

- materialize the repository-pinned CaDiCaL 3.0.1/normalized-LRAT route before
  any UNSAT local obligation can become accepted evidence; and
- add a pinned graph generator/isomorphism and coverage adapter before a finite
  census is allowed to support a coverage claim. Exact labeled instances are
  sufficient for discovery nodes but never establish the universal theorem.

This is the direct path to a serious discovery campaign. It closes the target
semantic gap without pretending that easy SAT instances or a larger audit
surface constitute mathematical progress.
