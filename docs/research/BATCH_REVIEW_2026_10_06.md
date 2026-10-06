# Stahl and Wegner: adaptive versus single-stream

Review date: October 6, 2026. Sources: the retained `stahl-24h-20261004` and
`wegner-24h-20261005` trial archives, declared research outputs, source snapshots,
accumulator outputs and final reports. Archived results were not rewritten.

## Bottom line

This batch demonstrates useful mathematical exploration, but **does not establish
that adaptive ProofGraph outperformed the control**. Stahl is approximately tied
on the strongest candidate claim, with a more compact control argument. Wegner
shows a breadth advantage for adaptive and a focused local-result/reporting
advantage for the control. Neither arm certified either full benchmark target.
The failures and unequal effective allocations make a numerical winner unjustified.

Here “control” means one continuing, checkpointed ProofGraph researcher. It is
not an unassisted or uninterrupted raw Codex conversation. Both methods used
`gpt-6.1-sol` at `xhigh`, full research internet and the same maximum aggregate
local CPU/RAM allocation. Adaptive had four concurrent researchers; model
inference was not equalized. These are two case studies, not repeated statistical
trials, and not a test isolating coordination from extra model parallelism.

## What actually ran

Times below are producer elapsed time, including the parts of wrap-up actually
executed, not productive mathematical work or total token expenditure.

| Problem / arm | Elapsed | Retained research | Accepted editorial report | Main interruption |
| --- | ---: | --- | --- | --- |
| Stahl / control | 2h 15m | 1 checked packet; 1 failed node | Yes | Second session hit the 512-task ceiling |
| Stahl / adaptive | 5h 51m | 17 progress nodes; 4 failed; 32 unfinished | No | Retained evidence exceeded 4 GiB |
| Wegner / control | 8h 00m | 4 checked packets; 1 failed node | Yes | A later session timed out; the serial chain ended |
| Wegner / adaptive | Almost 24h | 123 checked packets; 1 failed; 219 unexecuted nodes | No; four accumulator outputs survived | Oversized auxiliary editorial output; outer cutoff during drain |

All four automatic root-theorem verdicts remained unproved. A schema-checked
packet is a valid research record, not an independently checked mathematical
proof. The 219 Wegner nodes were proposed/materialized work that did not execute,
not 219 additional findings. Repeated claims and certificates must be deduplicated.

The controls did **not** intentionally declare the mathematical problems solved
and stop. The implementation treated a broken session as the end of its serial
chain and entered early synthesis. Likewise, Wegner adaptive's outer
`completed` result meant the experiment checker completed; its producer had
timed out, and its native status still said `draining`.

## Stahl: comparable mathematical reach, different routes

The scored instance was the 45-fold chromatic number of `KG(11,4)`, the graph
whose 330 vertices are four-element subsets of an eleven-element set, adjacent
when disjoint. The proposed equality is `chi_45(KG(11,4)) = 126`. This is one
instance, **not** the whole Stahl conjecture for all orders and multiplicities.

The control produced a substantial compact argument. Its cleanest intermediate
is a combinatorial lower bound of 125, using the known Hilton–Milner bound on
non-centred intersecting families. A centred colour class has capacity 120;
a non-centred one at most 101. With 124 colours, counting the 14,850 required
vertex-colour incidences leaves at most one non-centred class. The four least
frequent centres then force a contradiction. In the one-exceptional-colour case,
at least nine centres have count eleven; two disjoint four-sets among them would
both need that same exceptional colour. This is a useful human-readable
argument, conditional on the correctly scoped external extremal-set theorem,
not a newly completed Lean formalization.

For 126, the control reduced a hypothetical smaller colouring to **nine SAT
cases**: two intermediate `KG(10,4)` cases, followed by seven `KG(11,4)` defect
patterns. It also retained a constructive upper-bound witness. Its compact
route uses the `KG(9,4)` odd-cycle bound to constrain the intermediate centre
counts. The earlier post-run review replayed the nine residual refutations;
that does not independently certify the whole reduction from a multicolouring
to those formulas. The final editor's statement that proof bytes were missing
from its supplied material should not be read as “no proof bytes were retained
anywhere”: large evidence was outside that editor's immediate input window.

Adaptive developed a larger **57-case residual certificate bundle**, with
additional formula-generation, partition-coverage and criticism work. The
retained bundle audit reports exact formula/graph agreement and the earlier
post-run review replayed its residual refutations. These support the finite
UNSAT steps, not automatically the mathematical encoding or coverage argument.
The bundle itself explicitly says no full-target certificate was accepted.

Nine versus 57 is not a measure of mathematical strength: the two arguments
reduce the problem differently. More branches can represent a less compressed
reduction. Both arms reached a credible candidate computer-assisted route to
the same fixed-instance equality. Adaptive provided more checking material;
the control reached it with a smaller argument. Novelty and a complete,
independently reviewed end-to-end proof remain separate tasks.

**Assessment:** roughly tied on strongest candidate conclusion. There is no
defensible adaptive win from this experiment, and its larger certificate output
was directly involved in its operational cutoff.

Useful provenance anchors: control research memo
`sha256:356ed69399651a92af281ac3f7b519461c1232e1c538e369ffa79280d04961c7`;
control residual-certificate description
`sha256:336cf9463e8497d5825439096982363b4b0f8f931d79feed8b04d7c5c8d492e2`.
The adaptive bundle's `bundle-index.json` contains 57 records across profiles
of sizes 2, 3, 6, 9, 15 and 22. Its own audit is model-produced evidence, not an
external expert review. This report does not claim a new full replay of that
bundle on October 6.

## Wegner: breadth versus a focused extension result

The target was an eleven-colour square colouring for **every** finite simple
planar graph of maximum degree at most four. Vertices at distance one or two
must receive different colours. This would improve the reported twelve-colour
upper bound; Wegner's conjectured bound in this degree range is nine.

The control did considerably more than test small examples. It developed
separator/gluing and local-extension arguments, including balanced separators
of lengths three through five. These overlap with adaptive's later findings;
they should not be credited exclusively to adaptive.

Its most focused line concerned a nine-vertex obstruction graph: five central
vertices forming a clique, and four path-like “tip” vertices with prescribed
cross-adjacencies. It established candidate extension/repair statements under
**specific list geometry**, not arbitrary lists of the same sizes. The clean
eight-colour formulation allows a small repair changing at most two designated
roots. The seven-colour variant leaves additional boundary/provider conditions.
Finite boundary examples distinguish failures of a fixed-exterior strategy
from failures of the original eleven-colour conjecture. These examples are
colourable globally; calling them counterexamples to Wegner would be wrong.
The accepted control report exposes hypotheses and remaining transfer gaps.

Adaptive explored a broader collection of separator, adjacent-degree-three,
patch, palette and boundary-compatibility arguments. Its useful pattern was
claim → critic/countermodel → revised hypotheses → another check. The retained
work includes balanced short-separator claims, conditional adjacent-pair
extensions and four-cycle/equality-pattern analyses. Several stronger initial
claims were narrowed after counterexamples. That is meaningful research
progress even when the revised lemma is conditional.

Four accumulator outputs survived. They preserve exact finite probes, some
narrow Lean-checked fragments, competing formulations and explicit gaps. Their
certificate counts overlap and cannot be summed as distinct discoveries.
Some inputs were digest-only or excerpted, so a synthesis assertion about a
proof it did not receive is not independent verification. The missing bridge
is still global: prove appropriate configurations must occur, and show their
local colourings extend with all exterior constraints. There is no completed
universal eleven-colour proof or verified root counterexample in this batch.

The final adaptive editor actually exited normally, but its auxiliary
`evidence-ledger.json` was **2,159,722 bytes**, exceeding the 1 MiB per-file
contract. That invalidated its manifest. A partial inventory and four
accumulators are useful retained evidence, but not an accepted final report.
The exact blocking call during the later launcher drain was not established.

**Assessment:** adaptive generated more breadth and more visible criticism and
repair; the control produced a more concentrated local result and a finished
reader-facing synthesis. Since adaptive ran nearly three times as long and had
four researchers, this is not evidence of superior mathematical efficiency.
An arm-blind claim-by-claim proof and literature review could change the ranking;
packet totals cannot substitute for it.

## Implications for the next batch

Use [Fan–Raspaud, linear arboricity and general Tuza](../../benchmarks/general_discovery_2026_10_06/README.md),
with both methods on **`gpt-6-astra`, `xhigh`**. These are a new condition, not
additional repetitions to pool uncritically with the older model. Supply the
same broad statement and literature to both arms; do not prescribe a proof DAG.

Review distinct claims on correctness, scope, novelty and usefulness. Separate
complete general proofs, useful conditional reductions, exact finite evidence,
known reproduction and unsubstantiated claims. Report actual time, model usage,
failures and missing synthesis. This batch is valuable development evidence,
not yet the headline superiority result for a paper.

The [reliability changes and launch checks](../PROOF_EXPERIMENTS.md#2026-10-06-long-run-reliability-changes)
target the observed mechanisms: task/thread exhaustion, evidence retention,
output-manifest overflow, early serial termination after timeout, deadline
drain and mutable SQLite sidecars. Tests and small live qualification reduce
those risks. They cannot promise that a provider will remain available or that
every new mathematical workload will fit its declared limits for 24 hours.
