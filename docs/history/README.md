# ProofGraph history

These records preserve useful mathematical work, design decisions and experiment
evidence. Their commands, model choices, resource allocations and readiness claims
describe the recorded revision. They are not current deployment instructions or
an active development queue. Start at [the current documentation index](../README.md).

## Experiments

- [Six-arm spider mathematical frontier](experiments/SIX_ARM_SPIDER_PREPARATION.md):
  the canonical retained diary, with conditional assumptions and scope caveats.
- [First end-to-end research POC](experiments/END_TO_END_RESEARCH_EXPERIMENT.md),
  [exact-41 spider runs](experiments/SPIDER_EXACT41_EXPERIMENTS.md), and
  [single-host distributed spider POC](experiments/SPIDER_EXACT41_DISTRIBUTED_POC.md).
- [Cubic causal handoff](experiments/CUBIC3DC_CAUSAL_V2_EXPERIMENT.md) and
  [order-44 batch](experiments/CUBIC3DC_EXACT44_BATCH2_EXPERIMENT.md).
- [Total-coloring onboarding](experiments/TOTAL_COLORING_ONBOARDING.md),
  [fixed portfolio](experiments/TOTAL_COLORING_DISTRIBUTED_CAMPAIGN.md),
  [theorem-scale plan](experiments/TOTAL_COLORING_THEOREM_SCALE_PLAN.md), and
  [its historical runbook](experiments/THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).
- [September pilot](experiments/BENCHMARK_PILOT_2026_09_20.md),
  [six-hour comparison](experiments/TOTAL_COLORING_SIXHOUR_2026_09_20.md), and
  [twelve-hour comparison](experiments/TOTAL_COLORING_TWELVEHOUR_2026_09_22.md).
- AWS comparisons: [initial twelve-hour pilot](experiments/AWS_TWELVEHOUR_2026_09_24.md),
  [concurrent replacement](experiments/AWS_CONCURRENT_2026_09_24.md),
  [asymmetric 24-hour pair](experiments/AWS_24HOUR_2026_09_25.md), and
  [corrected pair](experiments/AWS_24HOUR_2026_09_26.md).
- [Wegner cuboctahedron example](experiments/wegner_cuboctahedron.py) checks
  the finite counting obstruction used in the worklog.

Preserve their failures, cutoffs and unequal experimental conditions in any paper
analysis. Retained `runtime/` paths are machine-local artifacts and need not exist
in a clean clone. These records are not a claim that old services remain live.

## Design and development

- [Original project design](design/ORIGINAL_DESIGN.md) and
  [first adaptive contract](design/ADAPTIVE_PROOFGRAPH_V1.md).
- Early distributed contracts: [readiness/design snapshot](design/DISTRIBUTED_READINESS.md),
  [control plane](design/DISTRIBUTED_CONTROL_PLANE.md),
  [durable control](design/DURABLE_DISTRIBUTED_CONTROL.md),
  [fixed portfolios](design/DISTRIBUTED_PORTFOLIO.md),
  [archive gate](design/DISTRIBUTED_CAMPAIGN_ARCHIVE.md), and
  [original distributed runtime](design/EXPERIMENTAL_DISTRIBUTED_RUNTIME.md).
- [Performance measurements](development/PERFORMANCE_BRANCH.md),
  [network merge verification](development/NETWORK_RUNTIME_MERGE_VERIFICATION.md),
  [September mainline integration](development/MAINLINE_INTEGRATION_2026_09_19.md), and
  [October benchmark source audit](development/MAINLINE_BENCHMARK_AUDIT_2026_10_03.md).
- [Earlier implementation README](README_IMPLEMENTATION_RECORD_2026-09-04.md).

The current architecture is [documented separately](../ARCHITECTURE.md).

## Calibration and native acceptance

- [Phase 0 and 1 traceability](calibration/PHASE1_TRACEABILITY.md),
  [approved C5 replay](calibration/C5_APPROVED_REPLAY.md), and
  [Ramsey calibration](calibration/RAMSEY_R33_CALIBRATION.md).
- Network hardware records: [live two-host acceptance](acceptance/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md),
  [concurrent failover](acceptance/NETWORK_RUNTIME_CONCURRENT_ACCEPTANCE.md), and
  [Mac Studio and fleet partition](acceptance/NETWORK_RUNTIME_FLEET_ACCEPTANCE.md).

Machine-readable receipts remain under [docs/evidence](../evidence/). Frozen
problem packages, benchmark fixtures, approvals and Lean sources remain at their
original repository paths; moving them would invalidate their provenance locks.

## Recover removed material

The redundant `IMPLEMENTATION_STATUS.md`, `NEXT_CAMPAIGNS.md` and
`PARALLEL_DEVELOPMENT.md` were removed after retaining their useful information
in dedicated records. Retired Hajós V1/V5/V7/V8 input/build/launch files were
unused by current code, tests and recipes and were removed from the checkout.
The V9 continuation retains the useful checked-result/recovery library.

All of those tracked removals are recoverable from the immutable source tag:

```sh
git show benchmark-freeze-2026-10-03:IMPLEMENTATION_STATUS.md
git show benchmark-freeze-2026-10-03:docs/NEXT_CAMPAIGNS.md
```

Use a separate checkout of that revision for historical reproduction. Do not
mix its saved campaign state with today's runtime or reset an expired deadline.
