# Twelve-hour-per-method total-coloring comparison

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

User-authorized follow-up to the [six-hour case study](TOTAL_COLORING_SIXHOUR_2026_09_20.md):
one fresh single-stream trial followed by one fresh adaptive trial, each capped
at **12 hours of search** on this VM. Previous results and checkpoints are not
fed to either arm. All prior experiments remain unchanged.

The question, public configurations, withheld configurations, and mathematical
checker are unchanged. The generated research task changes only its advertised
time allowance from six to twelve hours. Finite cases are diagnostic milestones;
the substantive objective remains a defensible reusable recoloring lemma, its
applications and limitations, and an honest proof/formalization record.

| Order | Method | Concurrent researchers | Maximum research RAM | Search cap |
| --- | --- | --- | --- | --- |
| 1 | Persistent single research stream | 1 | 20 GiB | 12 hours |
| 2 | Adaptive ProofGraph | 2 | 10 GiB each | 12 hours |

Both can use all eight vCPUs, the same model/reasoning/tools, and open research
internet. Node count and causal depth are unlimited. Each individual session
retains the 90-minute cap with checkpointed handoff; the original campaign
deadline cannot be extended by continuation. The experiment wall budget is
43,200,000 ms and its reserved worker-time allowance is 86,400,000 ms, so the
two-worker arm actually receives twelve hours, not six.

Both arms have **32 GiB scratch and 2,000,000 scratch entries**, separate from
512 MiB of retained evidence. Scratch sampling and deadline cleanup use the
corrected runner from the September 21 rerun. The four-GiB host reserve and
zero per-worker swap remain unchanged. Independent evaluation has up to fifteen
minutes per trial. A 25-hour service safety ceiling covers the two search windows,
checking, and startup/cleanup. An infrastructure failure stops for inspection;
ordinary mathematical non-success does not stop the sequential pair.

The 48 finite obligations cannot automatically close the separate manual-review
general-lemma obligation. The earlier runs both saturated the finite score, so
comparisons should examine correctness, scope, novelty (after prior-art review),
counterexamples, and complete versus partial formalization. More nodes or more
Lean declarations are not themselves a stronger mathematical result. One pair
does not establish statistical superiority, and the comparison matches elapsed
time/machine capacity, not remote-model tokens.

## Preparation and operation

Use `benchmarks/total_coloring_sixhour_2026_09_20/prepare_run.py --hours 12`
with the usual pinned runtime paths, against a private source snapshot. Freeze
the resulting `spec.json`, then run `tools/run_guarded_proof_experiment.py`.
The historical directory name is retained; the generated plan/protocol and
problem prompt contain the correct twelve-hour allowance. Fresh preparation
now uses the corrected scratch settings for either supported duration.

- Run directory: `/root/proofgraph-runs/total-coloring-twelvehour-20260922-v1`
- Service: `proofgraph-totalcoloring-twelvehour-20260922-v1.service`
- Expected order: `degree6_extension--000--single_stream`, then
  `degree6_extension--000--adaptive2`.

Each active campaign emits its explorer port in its trial's
`artifacts/000/process.log`. The port changes between methods and the live server
stops when its method ends. Use the service journal and sealed trial results for
completion status; a retained campaign `status.json` may reflect its last poll
before the outer deadline, not a currently running process.
