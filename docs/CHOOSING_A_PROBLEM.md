# Choosing and describing a problem

The adaptive launcher accepts a UTF-8 text file. It does not require a new
domain package before research can begin. State the mathematical problem,
definitions, existing knowledge, and useful evidence clearly; the worker
protocol already supplies the packet format, tools, budgets, and successor
instructions.

Copy [the problem template](../problems/research_problem_template.txt) to a new
file and replace its sections. For a network campaign keep the file below
256 KiB; local campaigns accept up to 8 MiB. Give URLs and concise extracts
instead of pasting entire archives. Workers can research online by default.

## Selecting a target

The [October general-problem report](research/PROBLEM_TOURNAMENT_2026_10_GENERAL.md)
is the latest supplied candidate inventory. It is a dated selection aid, not a
proof of openness or a calibrated probability of success. Its companion JSON
and earlier report were not supplied with this copy. The next
prospective suite is [general discovery](../benchmarks/general_discovery_2026_10_06/README.md):
Fan–Raspaud, linear arboricity and general Tuza. The historical
[Stahl instance](../benchmarks/stahl_k4_2026_10_03/README.md) retains its original
statement, starting sources and acceptance routes. In the original report's
finite Stahl threshold, read `4^k (n - 2k)`,
not `4 k (n - 2k)`; the frozen benchmark supplies the corrected source context.

The [August 29 tournament](research/PROBLEM_TOURNAMENT_2026_08_29.md) ranked 18 graph-theory
problems using decomposition, certificate checking, finite parameterization,
formalization, and useful partial progress. Total coloring at maximum degree
six and Tuza at maximum degree eight were essentially tied at the top.
That ranking is historical evidence about fit, not a probability of solving
either problem or a current certification of openness.

Before spending a campaign, check the exact target against current primary
literature. Record the search date and distinguish a claimed proof from an
independently assessed result. Some repository targets are calibrations or
were later overtaken by proof claims; a directory under `problems/` does not
automatically identify an open problem.

For a first operational check, choose a small **known** problem with an exact
answer, such as producing and independently checking a cycle or coloring
certificate. Label it calibration. Then choose an open target with small
checkable intermediate objects and several plausible routes. Useful outcomes
include a reduction lemma, an obstruction to a proposed strategy, a verified
finite case, or a formalized known lemma needed by a new argument.

## What makes discovery productive

Give the exact global target and a useful starting slice, without requiring
every node to follow a prewritten proof plan. Ask for scripts and certificates
that a successor can rerun, precise unresolved obligations, and explicit
reasons for abandoning an approach. Let the agent propose proof, search,
computation, critic, formalization, continuation, or synthesis successors.

Keep durable work under the node's `work/` directory and maintain the progress
notes and packet draft requested by its protocol. Temporary files and an
unreturned final answer are poor handoffs. Continuations restore checked
workspace inventories; different worker profiles need an explicit portable
checkpoint contract or start with retained evidence in a fresh workspace.

Research packet acceptance means the framework can safely read and route that
packet. It does not independently establish every mathematical sentence inside
it. For important claims, ask for separate checker scripts, exact witnesses,
or Lean proofs. The certification kernel and the
[comparison checkers](PROOF_EXPERIMENTS.md) provide stronger claim-specific
validation, with explicit trust boundaries.

Use the UI to inspect whether successors consume predecessor evidence, whether
critical branches get checked, and whether joins address the root's remaining
obligations. Node counts alone do not measure mathematical progress.

## Examples and continuations

- [Tuza degree-eight input](../problems/adaptive_tuza_delta8_v1_2026_09_13/problem.txt)
  illustrates definitions, literature context, certificate semantics, and
  multiple possible directions. Its dated openness assessment must be refreshed.
- [Hajós V9 continuation](../problems/adaptive_hajos_delta6_v9_2026_09_03/README.md)
  illustrates reuse with source provenance and separate labels for accepted
  packets and unaccepted recovery material.
- [The experiment demo](PROOF_EXPERIMENTS.md#run-the-offline-calibration) checks
  finite graceful-labeling witnesses without model credentials.

A generic theorem-book/continuation importer is still future work. An expired
campaign's deadline cannot be reset. Retain its source, state, and evidence,
and use a new problem file with explicit provenance for a fresh continuation.
