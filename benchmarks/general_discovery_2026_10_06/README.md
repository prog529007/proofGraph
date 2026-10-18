# General discovery: the next three paired benchmarks

Order: **Fan–Raspaud → linear arboricity → general Tuza**. The root statements
are unbounded in graph order, and workers choose their own research directions.
See the [selection rationale](../../docs/research/PROBLEM_TOURNAMENT_2026_10_GENERAL.md)
and [previous batch review](../../docs/research/BATCH_REVIEW_2026_10_06.md).

This directory prepares executable plans. It does not rent compute, install
sign-ins, start research, or claim a future host is already qualified.
The [October 6 local qualification](QUALIFICATION.md) records both successful
Astra/xhigh lifecycle checks, earlier failed canaries and the remaining host gates.

## Historical default comparison

| Setting | Control | Adaptive |
| --- | --- | --- |
| Research | One continuing checkpointed researcher | Four concurrent researchers, adaptive successors and shared checked evidence |
| Model | `gpt-6-astra`, `xhigh` | Same, including accumulators/editor |
| Allocation | 24 hours, including final-hour synthesis | Same |
| Local resource ceiling | 48 GiB and one CPU partition | Same aggregate; 12 GiB per concurrent node |
| Research internet/tools | Open; Python, C/C++, Lean, SAT | Same |
| Node/depth ceiling | None | None |
| Per-node time cap | 90 minutes, including finalization reserve | Same |
| Retained evidence / scratch | 32 GiB / 64 GiB | Same |

The control is **not raw Codex**. Inference is measured, not equalized. This is
a wall-clock systems comparison, not an equal-token test of coordination alone.
Run one problem's pair at a time. Reuse compute only after collecting both arms
and clearing their processes; start each problem with fresh research directories.
Tuza has prior project-family exposure, which the protocol records. Neither arm
receives previous ProofGraph findings.

### October 8 Vultr systems comparison

The selected deployment uses **30 hours per arm** (including final-hour synthesis),
four adaptive researchers and one continuing control researcher. On the inspected
32-vCPU host, control uses CPUs **0–7**, adaptive **8–27**, and **28–31** are reserved
for the host. The VM exposes adjacent SMT siblings, so these masks keep whole
cores together. Each arm retains the same **48-GiB aggregate RAM** and storage caps;
tool-thread defaults are eight for control and five per adaptive worker.

This is explicitly a **systems comparison with unequal CPU ceilings**, not the
equal-local-resource default above. It cannot isolate the effect of collaboration
from additional CPU or model inference. Record measured CPU, memory, model usage,
failures and mathematical findings alongside wall time. Do not change allocations
or extend either arm after seeing its results.

Pass `--comparison systems --wall-hours 30 --baseline-cpus 0-7
--adaptive-cpus 8-27` to preparation. Both worker text and wall/aggregate worker
budgets are updated; changing only the wall cap would otherwise truncate adaptive
at its old aggregate worker-time budget. The default equal-CPU 24-hour plan remains
available. Unequal masks without an explicit systems comparison are rejected.

`prepare_run.py` embeds the same root, source links and witness instructions in
both arms' actual problem input. These are not just side files that workers
cannot see. The October 6 literature assessment is in the selection report;
refresh openness before the actual freeze. Do not switch targets because an arm
performed poorly on a scored trial.

## Eight-worker convergence condition (October 13)

The preparer now also accepts `--adaptive-workers 8 --model-profile gpt-6.1-sol-xhigh`.
Both arms and their synthesis workers use the selected model. Aggregate
worker-time scales with the adaptive worker count; a 24-hour allocation remains
24 elapsed hours, not 12. Historical defaults above are unchanged.

On the 32-vCPU / approximately 121-GiB host, use explicit systems-comparison
ceilings: control CPUs `0-7` / 24 GiB, adaptive CPUs `8-27` / 80 GiB, with
16 GiB and CPUs `28-31` reserved for the host. Pass `--baseline-memory-gib 24
--adaptive-memory-gib 80 --host-reserve-gib 16 --comparison systems` and the CPU
flags above, and configure the parent systemd slices to match. The adaptive
pool needs eight independent login grants; the simultaneous control needs its
own grant. Report the asymmetry and actual usage in benchmark results.

Run the [30-minute convergence qualification](../../docs/RUNNING_PROOFGRAPH.md#convergence-qualification)
before freezing a new scored condition. This preparer's control remains a
checkpointed single-stream researcher, **not vanilla Codex**; pin the separately
selected control protocol when the experiment calls for vanilla Codex.

## Prepare the historical default on the intended Linux host

Use Python 3.14, the qualified native Codex **0.160.0** package, the repository's
Linux toolchain provisioning and five **independent** Codex sign-ins: control
`slot-00`, adaptive `slot-00` through `slot-03`. Keep pools outside source,
plans and public artifacts. Never copy a rotating login into multiple slots.
The native Codex executable must be in an exposed runtime location; the normal
`/usr/local/lib` installation is qualified, while an arbitrary `/tmp` or `/opt`
installation is not interchangeable with it under the nested sandbox.

The prior 32-vCPU / approximately 128-GiB host class fits this allocation. Reserve
whole physical cores for the host and give each arm an equal number of the
remaining whole cores, keeping SMT siblings together. CPU IDs below are an
**example**, not a topology detector. Verify `lscpu -e=CPU,CORE,SOCKET` first.
Both systemd slices must enforce the declared CPU mask, 48-GiB aggregate memory
ceiling and no swap. Merely applying `taskset` to the coordinator does not pin
its separately launched worker scopes. Keep at least the declared host RAM
reserve available; the planner does not allocate that reserve as another cgroup.

Provision **at least 336 GiB free space** before starting a pair under these
caps. A fresh 500-GiB disk leaves room for the OS and collection; previous runs,
extra archives and replays require additional space. The runner checks both
arms' scratch plus live/export/checker evidence copies before starting either.
The old 250-GiB recommendation cannot satisfy the new default retention budget.

Example preparation, replacing executable/pool paths and CPU masks with the
verified host values:

```sh
PYTHONPATH=src python3 -B benchmarks/general_discovery_2026_10_06/prepare_run.py \
  /srv/proofgraph/plans/fan-raspaud \
  --problem fan_raspaud --source-root /srv/proofgraph/source/src \
  --baseline-auth-pool /srv/proofgraph-private/control \
  --adaptive-auth-pool /srv/proofgraph-private/adaptive \
  --baseline-cpus 0-6,16-22 --adaptive-cpus 7-13,23-29 \
  --python /usr/local/bin/python3.14 \
  --codex /absolute/native/codex --bubblewrap /absolute/bundled/bwrap \
  --shell /usr/bin/bash --lean /absolute/pinned/lean --cadical /usr/bin/cadical
```

The destination must be new. Output: identical public inputs, `spec.json`,
`protocol.json`, and a source/runtime inventory. Pool credentials are neither
read nor copied by preparation. Linux admission later validates slots while idle.
Use `linear_arboricity` or `tuza` and a different destination for subsequent pairs.
The model is pinned by the suite, not inherited from an operator's CLI default.

## Qualify, freeze, then start

First run the offline regressions:

```sh
PYTHONPATH=src python3 -B -m unittest \
  tests.test_general_discovery_benchmark tests.test_research_benchmark_reliability \
  tests.test_research_single_stream tests.test_research_deadline_campaign
make check-local
```

As root, `check-local` covers the native Linux lane; the portable lane must also
be run as an ordinary user. See [development checks](../../docs/DEVELOPMENT_CHECKS.md).

Before the scored trial, run `tools/run_campaign_qualification.py` once for
each arm on that host with those sign-ins and exact model. It accepts the normal
local launcher tool/resource arguments, supplies a fixed known-answer problem,
and defaults to a 30-minute cap with an enlarged synthesis window. Use
`--research-mode single-stream --workers 1 --max-concurrent 1` for control;
`--workers 4 --max-concurrent 4 --max-nodes 5` for the **qualification only**.
Pass the intended `--systemd-slice`, `--codex`, `--codex-home` (a pool slot) and
`--codex-auth-pool`. Use new private `--run-root` paths. Do not put an open target
into a qualification run. This uses live model allowance; a passed model ping
does not replace it.

Inspect the adjacent `*-qualification.json`, the final accepted report and
source snapshot. Require research, continuation/branch handoff, accumulation,
accepted editorial output, the known-answer artifact and clean process exit.
Check all five independent slots and tools/network on the actual host. A small
canary is not a 24-hour soak test or a guarantee of future provider capacity.
Confirm no worker scopes remain after qualification. Arrange an independent
host cost/time backstop without shortening either scored allocation.

Freeze the **final committed source** only after qualification. Do not edit
bound source, runtime or inputs during a trial:

```sh
PYTHONPATH=src python3 -B -m proofgraph_research.experiment_cli freeze \
  /srv/proofgraph/plans/fan-raspaud/spec.json /srv/proofgraph/experiments/fan-raspaud
PYTHONPATH=src python3 -u -B tools/run_concurrent_proof_experiment.py \
  /srv/proofgraph/experiments/fan-raspaud
```

Run the second command under a persistent supervisor, not a fragile SSH shell.
Allow bounded collection/checking after the research deadline; do not extend
research to compensate for an unsuccessful arm. Keep a source commit, exact
plan digest, host qualification, start/end times and interventions with results.

## What the grader does—and does not do

`general_graph_witness.py` checks optional JSON witnesses without executing
researcher-supplied programs:

- Fan–Raspaud: simple bridgeless cubic input, three perfect matchings, empty
  **triple** intersection. Pairwise disjointness is not required.
- Linear arboricity: complete disjoint edge partition, the conjectured forest
  count bound, degree at most two in each forest and no cycles.
- Tuza: edge-disjoint triangles and an edge cover hitting every triangle, with
  cover size at most twice this packing size. Optimality of the packing is not
  needed for this sufficient witness, and is not certified.

The automatic checker bound is 256 vertices and 1 MiB per certificate, not a
bound on the root statement. Unsupported/larger evidence requires separate
review. A failed witness is not a refutation of the conjecture. The harness
leaves `root_theorem` and `general_progress` **unproved automatically**, even
when finite evidence checks. Its boolean `success` is therefore not the metric
for comparing open research. Review general proofs and novelty independently.

Use a deduplicated, preferably arm-blind claim ledger: exact statement, scope,
proof/evidence, dependencies, gaps, literature provenance, correctness and
novelty. Evaluate useful reductions and informative counterexamples to proposed
lemmas without confusing them with root solutions. Include failed attempts,
actual time/model usage and missing synthesis in the published comparison.
