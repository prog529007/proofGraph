# Choosing and describing a problem

A UTF-8 brief is enough to start adaptive research. State the mathematical
question, its definitions and known results, and which partial outcomes would
help. The worker protocol supplies the tools, budgets, and packet format.

Copy the [brief template](../problems/research_problem_template.txt) and fill in
its sections. Networked briefs are limited to 256 KiB and local briefs to 8 MiB.
Link to relevant sources and include the excerpts needed to start. Ordinary
discovery allows literature research during the run.

## Selecting a target

For a first calibration, use a small known problem with a checkable answer,
such as constructing and validating a graph coloring. For discovery, choose a
question with several plausible routes and intermediate results that other
researchers can check. A reduction lemma, a counterexample to a strategy, or a
formalized building block can move the problem forward.

The [benchmark catalog](../benchmarks/README.md) has prepared briefs. The
[October problem report](research/PROBLEM_TOURNAMENT_2026_10_GENERAL.md) and
[earlier graph-theory tournament](research/PROBLEM_TOURNAMENT_2026_08_29.md)
record how candidate problems were compared. Refresh the exact target against
current primary literature. Record the search date and distinguish proof claims
from independently assessed results. The catalog includes known calibrations
and research targets whose status can change.

## Preparing a brief

- State all quantifiers and conventions. For a graph problem, specify graph
  simplicity, degree restrictions, and whether the target concerns one order,
  a finite range, or the whole family.
- List useful background and what has already been checked. Identify the source
  of any previous computations or proof files and their remaining assumptions.
- Ask for evidence a successor can use, such as a script and its input, an
  explicit construction, or a lemma with its exact hypotheses. Leave room for
  researchers to propose their own proof, search, and criticism tasks.

Save working files under the node's `work/` directory and include consequential
results in its packet. Workspace checkpoints can carry those files into a
continuation. Across worker profiles, the approved portability contract governs
checkpoint reuse. Other successors can read the submitted evidence in a fresh
workspace. See [architecture](ARCHITECTURE.md#adaptive-discovery-and-causal-handoff).

Use the explorer to see which results feed later work and where the argument
still has gaps. For a consequential claim, check the original witness, argument,
or Lean proof. See [proof packages](PROOF_PACKAGES.md).

## Examples and continuations

- [Tuza degree-eight brief](../problems/adaptive_tuza_delta8_v1_2026_09_13/problem.txt)
  gives exact definitions, certificate requirements, and several starting routes.
- [Hajós V9 continuation](../problems/adaptive_hajos_delta6_v9_2026_09_03/README.md)
  shows how a new run can cite earlier packets and identify recovery material
  whose claims are still unchecked.
- [Offline experiment calibration](PROOF_EXPERIMENTS.md#run-the-offline-calibration)
  checks finite graceful-labeling witnesses without model credentials.

To continue after the deadline, start a fresh campaign and give it a brief with
the prior results and their provenance. Keep the earlier campaign available for
checking the exact evidence it supplied.
