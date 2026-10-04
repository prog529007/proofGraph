# Paired six-hour total-coloring research case study

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

This replaces additional broad pilot trials with **one problem, two sequential
methods, at most six hours of search per method**. The earlier pilot is retained
unchanged and supplies no mathematical results to either method.

## Question and comparison

Discover a useful, precisely stated extension/recoloring lemma for
eight-total-colorings around a degree-six vertex. Investigate applications,
obstructions, proofs, and prior art, not merely a list of small colorings.
The shared [research task](../../../benchmarks/total_coloring_sixhour_2026_09_20/RESEARCH_TASK.md)
defines the mathematical and artifact contracts.

| Order | Method | Research resources | Search limit |
| --- | --- | --- | --- |
| 1 | One persistent, non-branching research stream | One worker, 20 GiB maximum RAM | 6 hours |
| 2 | Adaptive ProofGraph | Two workers, 10 GiB maximum RAM each | 6 hours |

Both methods may use all eight VM vCPUs. No other benchmark trial runs alongside
them. Four GiB of physical RAM is reserved for the host; research scopes cannot
swap. Both use the same pinned model (`gpt-5.6-sol`), reasoning configuration,
native tools, public inputs, and open research internet. Adaptive node count and
causal depth are unlimited; the elapsed deadline is the stopping budget. A single
session/node may take at most 90 minutes, with checkpointed continuations.
The baseline is **one chain of sessions**, not one uninterrupted chat and not a
portfolio of independent attempts. Model-proposed branching is disabled there.

The match is elapsed time and maximum aggregate research RAM on the same machine,
not model tokens, API invocations, or reserved worker-hours. Report those observed
quantities separately where available. Single-stream-first order is declared
before results. This one-pair case study is not sufficient for a statistical
claim that either method is better.

## Evidence and deadlines

- Eighteen public and six withheld proper partial colorings span three diagnostic
  families. Withheld cases test procedural transfer within those families, not
  generalization to unseen families or all degree-six graphs.
- Classification and bounded repair give 48 fixed finite milestones. Positive
  certificates use two total-color predicates; strict nonextension uses two exact
  finite algorithms. A separate reusable-lemma milestone always requires manual
  mathematical review. Automatic global success therefore stays false even if
  every finite milestone passes. That is not an infrastructure failure.
- Up to four submitted procedures run offline on withheld cases, each with a
  20-second, 2-GiB execution bound. These evaluation limits do not restrict live
  research internet or tools. Evaluation gets up to 15 minutes after each search.
- Each method has a monitored 16-GiB scratch allowance, separate from 512 MiB of
  retained evidence. Individual retained files remain bounded at 64 MiB. These
  filesystem limits are sampled guards, not hard filesystem quotas.
- The outer search deadline stops producers and their native scopes. Bounded
  work/output candidates from interrupted sessions are retained for independent
  checking; temporary solver files and model state are not evidence. An interrupted
  candidate is not an accepted checkpoint or a proof by itself.
- Infrastructure failures stop the sequential runner for inspection rather than
  silently rerunning a method. Mathematical non-success does not stop the pair.

Maximum scheduled search is twelve hours, plus checking and startup/cleanup. A
13-hour service limit covers both methods and their separate evaluation windows.
Model knowledge and remote literature are not frozen. Withheld inputs are excluded
from task inputs and research workspaces, but this is a development benchmark,
not a formally blind external evaluation.

## Reproduction and operation

`benchmarks/total_coloring_sixhour_2026_09_20/prepare_run.py --help` lists required
runtime paths. Prepare against a private source snapshot, then freeze its
`spec.json` with `python -m proofgraph_research.experiment_cli freeze`. Run the
frozen experiment with `tools/run_guarded_proof_experiment.py`. The wrapper
executes exactly its two frozen trials in order and does not retry a previously
interrupted trial. See [experiment CLI instructions](../../PROOF_EXPERIMENTS.md).

Public mathematical inputs and private held-out obligations are generated
separately. Do not put `build.py`, its generation seeds, or the private evaluation
file into the model's task bundle. Source and executable identities, the declared
order, both budgets, and the held-out binding are pinned before launch.

On this VM the first launch uses:

- Run directory: `/root/proofgraph-runs/total-coloring-sixhour-20260920-v1`
- Service: `proofgraph-totalcoloring-sixhour-20260920-v1.service`

Use `systemctl status` and `journalctl -u` for that exact service. Each active
campaign's explorer URL is emitted in its trial's `artifacts/000/process.log`;
the experiment report is authoritative for completed trial results, not live
campaign activity. Preserve research reports, procedure receipts, finite scores,
resource use, and operational failures alongside any eventual paper claims.

## September 21: explicitly authorized adaptive rerun

The baseline completed its six-hour allocation and passed all 48 finite checks;
the general-lemma obligation remains subject to manual review. The first adaptive
attempt stopped after approximately 46 minutes because a legitimate Mathlib
installation exceeded the runner's hardcoded 100,000 scratch-entry traversal
limit. It had used only about 5.5 GiB of its 16-GiB scratch allowance. This was an
infrastructure failure, not a mathematical negative result. Its final checker
never ran, so its recorded zero proved obligations is not an evaluated score.

The user authorized correcting the guard and rerunning **only the adaptive arm**.
The rerun has a fresh six-hour search budget, the same two workers and RAM limits,
and no imported results/checkpoints from either previous arm. The same public
inputs, withheld cases, model, and mathematical checks are used. Preparation
checks their input digests against the original frozen experiment.

Operational changes:

- Scratch is allowed **32 GiB and 2,000,000 entries**, shared by the two workers
  in the native campaign. This accommodates dependency trees without removing
  safeguards against runaway disk/inode use.
- Scratch size scans occur approximately every five seconds rather than on every
  fast process-supervision tick. Deadlines and cleanup remain separately checked.
- Entry-limit overruns produce an explicit `output_limit` / `scratch_entries`
  receipt instead of throwing away the producer's measurements as `invalid`.
- Retained evidence remains limited to 512 MiB; temporary dependency trees are
  not promoted to mathematical evidence. Bounded cutoff harvesting reports
  traversal truncation instead of invalidating evidence already collected.

Use `prepare_run.py --adaptive-rerun-of ORIGINAL_EXPERIMENT_ROOT` with the usual
runtime arguments to prepare exactly one new trial. The new protocol records the
old experiment digest and failed slot. Preserve the original record, including
the completed baseline and failed attempt; do not silently substitute results.
Comparisons must disclose this guard/scratch-allocation change. This remains an
exploratory case study, not an identical-protocol statistical comparison.

Rerun directory: `/root/proofgraph-runs/total-coloring-sixhour-20260921-adaptive-v2`.
Service: `proofgraph-totalcoloring-sixhour-20260921-adaptive-v2.service`.
Only six hours of search plus up to fifteen minutes of checking are scheduled;
the service has a seven-hour outer safety limit.
