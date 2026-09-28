# Six-hour paired total-coloring research case study

The same package also supports a fresh twelve-hour-per-method pair with
`prepare_run.py --hours 12`. Generated prompts and both allocation budgets follow
the selected duration; mathematical cases are unchanged. Fresh plans use the
corrected 32-GiB/two-million-entry scratch allowance for both methods. See the
[twelve-hour protocol](../../docs/TOTAL_COLORING_TWELVEHOUR_2026_09_22.md).

One problem; two methods run sequentially, each for at most six hours on the
same VM. The user-facing protocol is in `RESEARCH_TASK.md`. This directory
builds only mathematical inputs; launcher/resource settings are recorded by
the parent run specification.

`build.py` exposes `public_files()`, `heldout_scopes()`, and `obligation_ids()`.
Public inputs contain 18 proper partial boundary colorings, **no completed
colorings**, and a research/evidence contract. Six further configurations
are frozen outside the model input set for portable-procedure evaluation.
The construction seeds and generator should not be passed as task inputs.
These are development case-study configurations, not a statistically
representative or secret mathematical benchmark. Tool/workspace access and
source-level exposure must still be reported as limitations of blindness.

The finite scorer distinguishes exact fixed-boundary classification from a
repair changing at most 12 originally colored edges. Both preserve all
originally colored vertices. The manual reusable-lemma obligation is never
automatically proved by finite certificates or prose. Finite negative claims
are decided by recursive matching and independently implemented exhaustive
Hall checks, not unverified SAT UNSAT output. Positive candidates use the two
existing exact total-color predicates and enforce frozen-boundary constraints.

Some boundaries do not strictly extend. This is intentional and is not a
counterexample to eight-total-colorability: recoloring can remove an
obstruction. Completing the finite cases is only a diagnostic milestone;
the research objective is a justified, reusable structural repair lemma.

The environment variable `PROOFGRAPH_TOTAL_COLORING_HOLDOUT` binds the exact
private held-out scope JSON during scoring. It must refer to a frozen input
outside the public task bundle and outside the producer workspace. Its bytes
and checker binding belong in the experiment manifest. No model process
should receive that variable or the held-out file.
