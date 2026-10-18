# Comparative proof experiments

For a new **eight-worker adaptive versus vanilla Codex** comparison, use the
[current benchmark runbook](BENCHMARKS.md). It pins mainline and provides
configuration-only launch instructions for both arms. The matrix harness and
dated protocols below are different conditions, not required private setup.

The October 14 Leech condition used [Leech trees](../benchmarks/leech_trees_2026_10_14/problem.txt):
eight adaptive Sol/xhigh workers versus one ordinary Codex conversation, twelve
hours each including final reporting. Its [protocol](../benchmarks/leech_trees_2026_10_14/protocol.json)
records the asymmetric CPU/RAM allocation, updated order-18 literature and
separate construction/partial-progress metrics. The standalone control uses
[a clock/logger](../tools/run_vanilla_codex_control.py), native `exec resume`,
and fixed reminders; it does not import ProofGraph or create research nodes.
The independent [witness checker](../benchmarks/leech_trees_2026_10_14/check_submission.py)
is not Epoch's official verifier. Run receipts, not this description, establish
whether a particular prepared pair was actually launched or completed.

The earlier general-problem suite uses the
[October 6 general-problem selection](research/PROBLEM_TOURNAMENT_2026_10_GENERAL.md#2026-10-06-follow-up-the-next-discovery-benchmarks):
Fan–Raspaud, linear arboricity, then general Tuza. Their
[paired-plan builder and witness checkers](../benchmarks/general_discovery_2026_10_06/README.md)
pin Astra/xhigh for both methods; actual-host qualification is still required. The
[frozen Stahl benchmark](../benchmarks/stahl_k4_2026_10_03/README.md) remains an
immutable historical protocol, not today's launch recommendation. Its truncated
trials must not be treated as clean 24-hour comparisons or rewritten after fixes.

The [paper experiment protocol](PAPER_EXPERIMENT_PROTOCOL.md) is a separate
proposed multi-family, four-arm, hard-model-budget study. Its complete controlled
execution has not been qualified. The calibration examples below are neither
that study nor scored discovery results.

`proofgraph-experiment` is a separate orchestration/reporting CLI. It freezes an
experiment before executing its trial matrix and wraps existing campaign
executables. Ordinary campaign commands and certification policies are unchanged.
The framework supports repeatable local comparisons, optional offline process
isolation, request admission, and library input treatments. Native model campaigns
still require additional controls for a closed-knowledge or equal-token benchmark.

Earlier total-coloring case studies, their unequal allocations, failures and
corrections remain in the [experiment history](history/README.md#experiments).
They do not define today's benchmark settings and should not be silently pooled
with a new experimental condition.

## Deadline-aware result consolidation

New long native campaigns reserve time *inside* their allocation for worker
handoffs, evidence accumulation and final synthesis. Both adaptive and
single-stream arms use this policy; the latter keeps one serial worker.
The trial pins one clock before input preparation. The gateway and supervisor
share that absolute limit, and the native launcher stops slightly earlier to
leave bounded export headroom. Preparation, restart and synthesis do not reset
or extend the budget. Long native trials now leave 120 seconds of launcher drain
headroom (at most one tenth of a short allocation); the campaign also reserves up
to 120 seconds of its wrap-up window for export. Research nodes of at least two
minutes reserve 20% of their allowance, capped at 15 minutes, for finalization.
None of these reserves extends the original deadline.

Campaign artifacts include `campaign/synthesis/report.md`, `findings.json`, and
`source-snapshot.json`. Use these to review mathematical contributions and
coverage, but do not score an editorial summary as an independently verified
proof. An unfinished synthesis yields an explicit partial evidence inventory.
Compare campaign allocations and charged model/worker use, including the
accumulation and synthesis sessions. Old trials are unchanged; reruns using
this policy are a new experimental condition.

`editorial_complete` and `evidence_inventory_exported` are separate status facts.
A completed phase, producer exit or checker completion is not proof success and
does not imply an accepted editorial report. Trial receipts now include
`native_campaign_outcomes` as well as the original producer status.

## 2026-10-06 long-run reliability changes

Stahl's control hit the Linux 512-task ceiling; its adaptive arm exceeded the old
4 GiB retained-evidence ceiling, largely with real proof chunks. This was not
evidence that the VM ran out of RAM. Wegner exposed a separate failure: an editorial
agent exited normally, but a 2,159,722-byte auxiliary ledger violated the 1 MiB
per-file contract, invalidating its final manifest. Its four accumulator results
survived, but the final export was only a partial evidence inventory. The adaptive
producer also reached the outer deadline while draining. The precise blocking
call at cutoff was not established; more headroom does not prove every possible
shutdown stall is eliminated.

The framework changes apply to native adaptive and single-stream campaigns:

- Linux node task default: 2,048. A rejected fork/thread is still recorded and
  constrained by `TasksMax`, but no longer makes the supervisor kill a live agent
  immediately. CPU-aware `--node-tool-threads` defaults reach tool shells even with
  empty environment inheritance. Prompts request matching Lean/build parallelism.
  Memory limits, deadlines and tool availability are not weakened.
- An unbounded local research campaign can renew a timed-out node once, on
  either arm, within the same original campaign deadline and resource budget.
  A second consecutive timeout stops that chain; authentication, malformed
  packets and other failures are not silently retried. Failed records stay
  failed. Only the last checked direct predecessor checkpoint is restored, not
  unsubmitted scratch from the failed attempt. Same-profile renewal is separately
  pinned in the local coordinator policy; existing network cross-profile retry
  policies do not implicitly acquire this permission. Finite synthesis campaigns
  do not grow extra nodes through this rule.
- Benchmark builders default to 32 GiB retained evidence, configurable up to 64 GiB.
  A runner-owned warning requests existing graceful handoff at 75% retained
  bytes/entries or 90% scratch bytes/entries. Bursts can still exceed a hard limit;
  this is not an atomic filesystem quota.
- Effective per-file, total and entry caps are bound in `control/request.json`
  under `execution_metadata.output_limits`, including runner reservations. The
  packet emitter preflights **all** output files. Invoke it after the last edit;
  split/summarize large reports or use enabled large-evidence transport before
  submitting. The parser independently rechecks outputs and reports the violated
  file/size bound. Ordinary packet/JSON limits have not been inflated.
- The emitter's `--complete-manifest` option generates the complete final JSON,
  including auxiliary files and exact hashes/bindings, with independent runner
  validation unchanged. Consolidation prompts ask for useful deliverables first,
  concise source references and honest gaps, not duplicated inventories or new
  audit programs. This addresses the bookkeeping overhead observed in the first
  Astra qualification, whose short editorial windows timed out.
- After producer/scope cleanup, create a detached evidence export. Checkpoint only
  launcher-owned SQLite databases in that private copy into standalone DELETE-mode
  files before sealing; retain the raw producer tree privately. Read-only analysis
  no longer needs to change sealed WAL/SHM files. This prevents that failure class;
  it does not establish which process changed Stahl's original seal. Integrity
  failures remain fatal and now name changed paths.

Qualification before the next 24-hour launch:

1. Pass affected native/deadline/transport tests and the reliability regressions:
   output preflight, >4 GiB logical evidence, storage-pressure handoff, task-limit
   telemetry and stable SQLite export, without paid model calls.
2. Run a short live canary for **both** arms on the actual execution host, with the
   chosen model/toolchain/sign-ins: research -> handoff -> accumulators -> accepted
   synthesis -> clean exit. Verify no scopes remain and repeated report/replay
   reads preserve the evidence inventory. A model ping alone is insufficient.
3. Check disk capacity for both arms before either starts, model availability and
   usable account quota. Freeze the new source, instructions, actual allocations,
   literature and grader together. Do not resume old trials under new conditions.

Offline tests are not actual-host or macOS qualification. Provider failures, new
model mistakes and unexpected resource growth remain possible; report these
honestly rather than claiming a failure-proof benchmark.

## Run the offline calibration

From a source checkout with Python 3.14:

```sh
PYTHONPATH=src python3 -B tools/run_proof_experiment_demo.py runtime/proof-experiment-demo
PYTHONPATH=src python3 -B -m proofgraph_research.experiment_cli report runtime/proof-experiment-demo/experiment
PYTHONPATH=src python3 -B -m proofgraph_research.experiment_cli replay runtime/proof-experiment-demo/experiment spider--000--finite-dfs
```

The demo performs two bounded searches for the finite S(2,2,2,2,2,2) instance,
retains the discovered certificates, and invokes the existing primary and
independent graceful-labeling checkers in another process. No model calls, Lean
installation, fleet provisioning, or credentials are needed. This is an execution
calibration, not a frontier result, an agent baseline, or a universal theorem.
Its generated `spec.json` is a complete editable example.
The [retained calibration report and replay](evidence/proof-experiments-calibration-2026-09-11.json)
record two checked certificates and an agreeing independent replay.

Installed usage:

```sh
proofgraph-experiment freeze /absolute/spec.json /absolute/new-experiment
proofgraph-experiment run /absolute/new-experiment > report.json
proofgraph-experiment report /absolute/new-experiment > report.json
proofgraph-experiment replay /absolute/new-experiment TASK--000--ARM
```

`freeze` requires a new destination and publishes `experiment.json` last. It
snapshots input bytes into a content-addressed store, pins executable/script and
declared dependency bindings, and hashes the experiment implementation. Changing
the plan or implementation requires a new experiment. Keep the experiment digest
and source revision with any published results; local hashes are not signatures
or protection against an operator who rewrites the entire archive.

## Specification and trial policy

The schema rejects unknown fields, duplicate JSON keys, nonfinite numbers,
unsafe paths, symlinks, and special files. Paths naming commands, input roots,
and implementation bindings are absolute. File bindings can be up to 2 GiB;
directory bindings and each input inventory are limited to 64 MiB and 8,192
files. The input inventory limit includes any generated task bundle. Retained
evidence has the same default maximum; the native storage control below permits
explicitly frozen larger aggregate, entry-count, and individual-file allowances.

| Field | Meaning |
| --- | --- |
| `schema_version`, `name` | Version 1, or version 2 with explicit `controls`, and a stable lowercase identifier. |
| `comparison` | `controlled` requires one declared model across arms; `systems` permits different backends/models. Neither label attests identical prompts or remote runtime state. |
| `repetitions`, `order_seed` | Fixed repetition count and deterministic hash-shuffled execution order. The seed controls ordering, not model randomness. |
| `budget` | Shared per-trial `wall_time_ms`, reserved `worker_time_ms`, separate `checker_time_ms`, and aggregate monitored `output_bytes`. |
| `knowledge` | Declared `network` (`open` or `disabled`), operator-supplied `runtime_fingerprint` SHA-256, and a description of the environment/available information. |
| `tasks` | IDs, input directories, relative problem paths, fixed obligation IDs, pinned checker commands, and optional relative `lean_project` / `lean_statement` paths (otherwise null). |
| `arms` | IDs, adapters, pinned commands, declared models, workers, node limits, and adapter-specific options. |

A command has exactly `argv`, `bindings`, `env`, and `inherit_env`. Use absolute
executables and bind the source/package files and dependencies they execute;
`python -m ...` alone pins Python, not the imported package. Absolute existing
file arguments are automatically bound, as are explicitly supplied native tool
executables. A declared runtime fingerprint is a recorded identity, not an
automatic scan or attestation of the host. Bindings are rechecked around producer
and checker execution. The harness does not snapshot executables for relocation.

Environment inheritance is opt-in by name. Put credentials in `inherit_env`,
not literal `env` values; inherited values are not written into the plan.
Temporary HOME/TMPDIR defaults are private per invocation. Runtime directories,
model training data, remote endpoint contents, and the contents of inherited
credentials remain outside the frozen input guarantee.

Each task/repetition/arm has one attempt. A process lock prevents concurrent
runners from spending the same plan. Re-running the command executes only trials
that have never started. A crash/interruption consumes the started trial; it does
not purchase a replacement budget. Reports keep missing and interrupted trials
in the planned denominator. `complete` means no missing/interrupted slots remain,
not that every trial succeeded or is scientifically comparable. Trial records
are published atomically without overwriting earlier records.

## Adapters

| Adapter | Execution |
| --- | --- |
| `adaptive-single` | Direct single-node ProofGraph: one worker and root, depth zero, instructed to solve and verify internally without successor delegation. |
| `adaptive-stream` | Persistent single-worker research chain: no branching, one fixed continuation after each checked packet, preserving workspace/checkpoint context until the campaign deadline. Requires `node_limit: null`. |
| `adaptive-independent` | N concurrent private direct-solving one-node campaigns on the same task, with no exchange through this harness. |
| `adaptive` | Existing adaptive DAG with up to N workers and the specified total node ceiling, or `node_limit: null` for deadline-governed growth. The local launcher currently supports at most four workers. |
| `openprover` | External OpenProver CLI in its own environment, with planner/worker concurrency and a private copy of the initial Lean project. Systems comparisons only. |
| `command` | An external protocol wrapper; it receives one standalone `{request}` argument. Its declared internal concurrency must be enforced by that wrapper/backend. |

For first-party arms use a command prefix such as
`["/absolute/python", "-B", "-m", "proofgraph_research.adaptive_local"]`.
Pin the package/runtime closure in `bindings`. The default adaptive profile is
`gpt-6.1-sol` with extra-high reasoning; arms that follow the paper protocol select
`gpt-6-astra-high` explicitly. To select the earlier `gpt-5.6-sol` with
maximum reasoning, set the arm's `model` to `"gpt-5.6-sol"` and include
`["--model-profile", "gpt-5.6-sol-max"]` in its options. The declared model must
match the selected profile; both settings are frozen, and changing the profile
changes the worker identity. All comparison arms should use the same profile.
A `claude-*` profile (for example `"model": "claude-opus-5-5"` with
`["--model-profile", "claude-opus-5-5-xhigh"]`) drives Claude Code through the
same boundary; see [Claude Code as a research client](CLAUDE_CODE_WORKER.md).
The native model gateway supports Codex profiles only.
This configures the client; account/provider availability still requires a live
check. `knowledge.network` selects
open research or the restricted profile described below. On Linux this uses
bubblewrap/root-systemd. On macOS it uses the native ARM64 or Intel campaign
backend, without a VM, fleet host, or root access. See
[native macOS campaigns](platforms/NATIVE_MACOS_CAMPAIGNS.md) for prerequisites, preflight,
and the explicitly different resource-limit semantics. Freeze
`--worker-platform darwin-arm64` or `darwin-x86_64` in an arm's options when
pinning a Mac comparison; `auto` follows the current host.

The adaptive launcher receives a root problem file rather than an input directory.
When any adaptive arm is present, freezing therefore creates a common derived
problem containing the original task plus a deterministic base64 ZIP of **all**
initial files. Every arm receives this same derived problem. Models can extract
the supporting files in their own workspaces. The bundle must fit the existing
8 MiB root-question limit; use a curated target-specific input set for large
campaign archives. Checker commands and implementation bindings are not included
in that ZIP. Plain per-instance input copies are also retained for checking.

The preset controls are direct single-node ProofGraph agents, including that
runner's packet format, checkpoint handling, full model, and tools. They are
not vanilla Codex or implementations of an unrelated published agent. A frozen
exploration with `max_nodes: 1` or `max_depth: 0` tells the root to persist,
revise, and check the exact target itself and return empty successor intents;
the common instructions do not ask it to defer work to unavailable nodes.
Single and independent arms require `node_limit: 1`. Native nodes retain their
90-minute and 4 MiB output ceilings. Use per-instance allocations of at most
90 minutes when comparing a single node's ability to consume its full allowance.
For longer investigations use `adaptive-stream`, whose successive sessions
retain the same 90-minute per-node maximum and one enclosing deadline. This is
a persistent native ProofGraph control, not a single uninterrupted model
conversation or a vanilla Codex baseline. Its deterministic continuation policy
does not choose mathematical subproblems or launch competing agents. It does
not treat an agent's own completion claim as independently verified success.

For N independent workers, each receives
`min(wall_time_ms, floor(worker_time_ms / N))`. A full adaptive arm uses the same
deadline with N reserved slots. OpenProver reserves N+1 slots to account for its
planner. A single worker receives the entire allowance subject to the common
wall ceiling. Reservations, observed invocation durations, and usage are separate
fields. Reservation does not mean productive CPU/GPU use.
The wall allowance covers producer process execution. Input preparation, binding
verification and independent checking are outside that search allowance and are
included in whole-trial elapsed time.

Native options are an allowlist of explicit flag/value pairs for tool paths,
runtime setup, named model/reasoning profiles and per-node resource limits. Task,
arbitrary model overrides, worker count, run budget,
and resume flags are managed by the harness and cannot be supplied as options.
The optional `--node-wall-time-ms` cap is consumed by the adapter, clamped to
both the per-instance trial allocation and the native 90-minute ceiling, and
emitted exactly once. It cannot extend the enclosing run. Omitting it gives each
node the per-instance allocation, capped at 90 minutes. For a one-hour-capacity
pilot, for example, adaptive arms can use `900000` (15 minutes per node) while
direct arms omit it and receive their full allocation. A one-worker `adaptive`
arm still supports an adaptive DAG; it is distinct from `adaptive-single`.

### Separate native scratch and retained evidence

A schema-2 plan containing only native adaptive arms may opt into:

```json
"native_storage": {
  "scratch_bytes": 34359738368,
  "scratch_entries": 2000000,
  "retained_bytes": 536870912
}
```

This optional `controls` member gives the whole trial 32 GiB of native scratch
and 512 MiB of retained evidence, aggregated across instances. It leaves
`budget.output_bytes` as the checker-output allowance and the input to the
native node-output cap (still at most 4 MiB). Without this member the previous
layout and output limit are unchanged. The retained aggregate can be explicitly
configured up to 64 GiB. Long-run benchmark builders default to 32 GiB.
Optional `retained_entries` and `retained_file_bytes`
controls raise their default limits of 8,192 entries and 64 MiB per file, up to
100,000 entries (including directories) and 512 MiB per evidence file. These
allowances are frozen with the experiment; they do not enlarge the task-input,
JSON, checkpoint, or per-node output limits.
`scratch_entries` is a separate per-instance traversal allowance, counting files,
directories, and symlinks without following the latter. If omitted, it retains
the earlier 100,000-entry setting; large dependencies such as Mathlib require a
larger explicit allowance. The example uses two million, not an evidence-file
limit. An adaptive campaign's workers share one native instance.

Before a native-storage trial starts, preflight free disk for scratch, three
retained-evidence copies (raw producer, detached export and checker inputs), and
a host reserve. The concurrent runner checks both arms together first. Default
64 GiB scratch + 32 GiB retained caps need **336 GiB free** for two arms, including
a 16 GiB reserve. A 250 GiB volume cannot satisfy that worst-case plan; use more
disk or explicitly freeze smaller limits. Collection archives, extra replays and
unrelated workloads need additional space. This check is not a disk reservation.

The runner places native scratch outside `artifacts/`, passes its path as an
owned `--scratch-root`, and monitors scratch separately. The native manifest
pins that optional path and rejects a different path on resume. Logical file
sizes are sampled, not enforced by a filesystem quota; scratch symlinks are
never followed. Scratch is measured approximately every five seconds, separately
from deadline/process supervision, and again after cleanup. A storage breach
remains `output_limit`, with producer `limit_kind: "scratch"`, `"scratch_entries"`,
or `"retained"`, and cannot earn checked success. Entry overruns retain their
measurements and cleanup receipts rather than becoming unexplained invalid trials.

After stopping producers and verifying their native scopes are empty, the
runner may harvest remaining regular files from native `outputs/` and `work/`
into `cutoff-candidates/`. Outputs have priority, then work, with lexical paths
and explicit skipped-file counts under the remaining evidence budget. It never
follows symlinks or copies `tmp/`, `raw/`, inputs, credentials, or model state.
If bounded candidate traversal is exhausted, its receipt records truncation;
this does not invalidate evidence already retained.
This is an independently checkable cutoff snapshot, **not** an accepted packet
or causal checkpoint. Completed nodes still retain their declared outputs and
checked checkpoints through the normal content-addressed store. Scratch is not
part of the replay inventory and must not be published wholesale.

### OpenProver compatibility

The adapter was checked against [OpenProver](https://github.com/Kripner/openprover)
1.0.1, commit `e200251b34349ab6c34548d30319abde86cb6bc6`. Supply its executable
or Python/module prefix, package bindings, environment and one of its model IDs.
Each task must supply a frozen initial Lean project and theorem file. The adapter
sets `--theorem`, `--lean-project`, `--lean-theorem`, `--model`, `--max-workers`,
`--max-time`, `--autonomous`, and `--headless`; optional overrides are limited to
`--provider-url`, `--effort`, and `--repl-dir`.

OpenProver's `--isolation` disables its literature-search action; it is not a
network or filesystem sandbox. Its native token budget counts output tokens;
this release uses the common elapsed-time supervisor instead. Existing run
directories are never passed for resume. A common pinned Lean checker must check
the exact frozen theorem and allowed axioms; OpenProver's self-reported success
is never accepted by the harness. The finite-spider demo checker is not suitable
for Lean trials. No live OpenProver model/Lean trial is claimed by this increment.

LeanAgent or other baselines can use the same command protocol in their own
environments. They do not need to become proofGraph workers. New native adapters
and graph ablations can be added without changing existing campaign semantics.

## Producer and checker contracts

A protocol producer receives the path to a version-1 JSON request with task and
experiment identities, repetition/instance indices, `inputs`, relative `problem`,
`artifacts`, fixed `obligations`, declared model/network policy, allocation, output
cap and a `usage` output path. Write candidates under `artifacts`; leave the
request and initial files unchanged. Use a private writable copy for builds.
Shell interpolation is never used. A zero exit code is not a proof verdict.

Optional `usage.json` has exactly:

```json
{"schema_version":1,"measurements":{"input_tokens":100,"cached_input_tokens":40,"output_tokens":20,"reasoning_output_tokens":null,"tool_calls":null,"model_requests":null,"cpu_time_ms":null,"gpu_time_ms":null,"cost_usd":null,"human_interventions":null}}
```

Input includes cached input; output includes reasoning output. Do not add these
subsets again. Missing fields are represented by null, never invented zeros.
Malformed telemetry invalidates the trial. Producers interrupted at the cutoff
retain their reported measurements as partial instance evidence, but these are
not counted as complete invocation totals. Native Codex observations and
OpenProver step metadata are extracted separately with
`coverage: retained_records_only`; absent observations or unfinished calls make
complete coverage impossible to infer. OpenProver can itself default missing
usage fields to zero, which the report explicitly discloses.

After stopping producers, the checker receives fresh frozen inputs and a copy
of the exact retained candidate inventory, plus a separate output path. Its
version-1 response contains `request_digest` (SHA-256 of canonical request JSON)
and **exactly** the frozen obligation IDs:

```json
{"schema_version":1,"request_digest":"sha256:...","obligations":{"root":{"status":"proved","artifacts":["000/root.json"]}}}
```

Use `unproved` with an empty artifact list when no proof is found. Proved
obligations must cite retained files. The checker is trusted to validate the
mathematics, exact theorem/scope and dependency/axiom policy; the protocol merely
binds its decision to the task and evidence. Root success requires all fixed
obligations to be proved. Generated subgoal/packet counts never enlarge this
denominator. Input/evidence changes during checking invalidate the trial.

Budget expiry is a normal stopping condition: candidates retained at the cutoff
are checked, while a producer output-cap violation disqualifies its output.
Checker time has its own equal allowance across arms. `replay` reruns only the
pinned checker on new copies and reports whether the obligation verdict agrees;
it never reruns proof search or promotes production authority.

## Measurements and limits of the first increment

Reports expose checked root success, fixed-obligation completion, planned versus
completed trials, same-task/repetition wins/losses/ties, descriptive Wilson
intervals, input/cached/output/reasoning tokens, calls, reported CPU/GPU time,
reported dollars and human interventions, elapsed producer/checker/whole-trial
time, cost per success, and per-trial completion/cost points. Missing data remain
null with coverage counts and known subtotals. Whole-trial timestamps are upper
bounds on proof discovery time because checking happens after search ends.
Evidence reference and unique-payload counts describe exact byte reuse only.

The following require further instrumentation before making their corresponding
paper claims: semantic duplicate work and novelty, useful lemma transfer into
later independently checked proofs, recovery cost, productive concurrency,
time-to-first-proof during an active run, shared hard token/dollar/GPU budgets,
closed-knowledge isolation for native model campaigns, and remote fault recovery. This release retains
native evidence needed for later analyses instead of substituting packet counts
or proxy measurements for those facts. Pooled confidence intervals do not account
for correlations between tasks/repetitions; use a prespecified analysis for a
paper-sized dataset.

Local process groups are killed on deadline and normal children are cleaned up.
Native systemd scopes now receive manager-owned execution deadlines as described
below. On Linux/systemd, the experiment supervisor also terminates scopes in the
exact stopped native launcher's PID namespace and verifies their cgroups empty
before copying evidence or starting the next trial. Cleanup failures invalidate
the trial. This closes ordinary detached-worker cutoff overlap; it is not remote
job cancellation or a proof against every scope-registration startup race.
Remote jobs and remote model requests still require backend containment
and cancellation; the experiment supervisor does not attest those boundaries.
Output bytes are monitored every 20 ms, not constrained by a filesystem quota.
In the default `declared` mode, private directories, input hashes and environment
allowlists do not prevent a same-user process from accessing ambient files or other trials. The report
contains these enforcement limits, so this calibration cannot be mistaken for a
fully enforced compute/knowledge experiment.

## Verification

```sh
PYTHONPATH=src python3 -B -m unittest -v tests.test_research_experiment
PROOFGRAPH_OPENPROVER_CHECKOUT=/absolute/pinned/openprover PYTHONPATH=src \
  python3 -B -m unittest -v tests.test_research_experiment
umask 022
make check-portable
make check-package-entry-points
```

The optional upstream check exercises OpenProver's actual argument parser without
starting a model or Lean process. Native adaptive preset tests use the actual CLI
and launch-configuration validators with deterministic process fixtures. They do
not claim a live sandboxed model run. Experiment tests are included in the
portable check target; the new CLI is included in the installed-wheel check.

The existing verifier tests additionally require the historical Git objects, a
checkout whose parent directories are not group/world writable, and the Makefile's
private temporary-directory setup. A file-only copy with an empty Git repository,
fleet's group-writable default umask, or a direct rerun using `/tmp` can fail those
checks independently of experiment behavior. Keep these requirements when testing
in an isolated remote checkout.


## Incremental controls (schema version 2)

Version 1 remains accepted. Version 2 adds a required `controls` object:

```json
{"isolation":"declared", "read_paths":[], "admission_budget":null, "faults":[]}
```

`offline-seatbelt` is an opt-in macOS profile for single-process `command`
producers with network `disabled`. It denies network, fork, IPC, external
signals, and reads/writes outside the declared paths. System runtime files,
command bindings, private instance inputs and outputs remain readable; only
output is writable. Additional canonical `read_paths` are snapshotted using
implementation binding rules. Supply a minimal runtime closure; broad runtime
installations containing symlinks or exceeding the snapshot bounds are rejected.
A missing platform sandbox fails the trial; there is no unconfined fallback.
This mode cannot run the current native adaptive or OpenProver launchers.
The trusted checker still executes outside this producer sandbox.

`admission_budget` may instead contain integer limits `input_tokens`,
`output_tokens`, `cost_microusd`, and `model_requests`. Command requests then
receive one shared `model_budget` SQLite path. A **trusted invocation adapter**
uses `ModelBudget.reserve(call_id, role, upper_bound)` before each dispatch and
`settle(call_id, actual)` once after complete provider usage is available.
Each reservation must cover provider-enforced input/output and price bounds.
Input includes cached tokens; output includes reasoning. Cost uses millionths
of a dollar, avoiding floating-point admission errors. Every dispatch, including
critics and retries, reserves one request. Unknown usage and crashes retain the
full reservation. IDs cannot be reused; reopening a ledger never resets it.

This ledger enforces admission among participating adapters, **not arbitrary
model traffic**. It does not intercept credentials or native backend calls, and
reports `admitted_calls_only`. Native adapters require the additional
`model_gateway` control below to intercept every native model request. Offline tools cannot dispatch models,
so these two modes deliberately cannot be combined.

`faults` is a frozen array of `{ "instance": 0, "after_ms": 300 }` entries.
The supervisor kills the chosen local process group at that elapsed offset,
retains its candidate output for independent checking, and records monotonic
start/exit/stop/fault events. A job that already exited is recorded as a missed
fault. No automatic replacement trial or extra budget is purchased. These are
local process faults; remote/systemd failover needs backend instrumentation.


## Existing campaign checker integration

`proofgraph_research.experiment_cubic_checker` consumes frozen
`cubic-obligations.json` (obligation ID to `SimpleGraph` wire value). It requires
both existing cubic 3-decomposition checkers to accept an exact graph-bound
certificate. As with the Spider adapter, campaign packet acceptance and
self-reported proof status are insufficient. Candidate files can live inside
native campaign CAS trees; all retained files are examined.

Prepare the collaborator's exact order-44 campaign statements with:

```sh
PYTHONPATH=src python3 -B tools/prepare_cubic_experiment_inputs.py \
  problems/hoffmann_ostenhof_3dc_exact44_batch2/instances.json runtime/cubic-inputs
```

Use the printed obligation IDs in the task and pin the checker module plus
`proofgraph_cubic3dc`, `proofgraph_graphs`, and canonical serialization code in
its command bindings. Existing solved campaign targets are development cases;
select fresh targets before freezing a comparative study. This integration
checks finite certificates. The structured Lean adapter below provides an
additional exact-statement boundary for expressible Lean obligations; converting
campaign Lean leaves and conditional Hajós claims into that protocol is separate work.


## Spider guidance deduplication

The exact-batch adapter now rejects a refinement that differs only by permuting
whole equal-length arms or complementing all labels. The prior entered-prefix
check remains in force. This comparison runs at scheduling, acceptance, and
reconstruction, before another DFS allocation. Arm orientation is preserved;
unequal-length arms are never exchanged. A new hint is still guidance, not a
proof. Historical runs require their original pinned adapter implementation.


## Checked libraries and input ablations

```sh
proofgraph-experiment export-library ROOT TASK--000--ARM NEW_LIBRARY_DIRECTORY
```

The exporter replays the source checker and then applies the existing domain's
independent certificate checks again. It exports only proved finite Spider or
Cubic facts with exact wire statements, empty assumptions/dependencies (these
certificates are self-contained), certificate hashes, and source provenance.
It records discovery usage across **all planned source trials**, including
failures and missing usage, rather than charging only the winning attempt.
The same export command also supports the structured Lean certificates described
below, rechecking statements and axiom surfaces before exporting helper terms.
Arbitrary Lean source extraction and kernel dependency minimization remain pending.

To compare access within one version-2 experiment, optionally add:

```json
"library": {"inputs":"/absolute/exported/library", "arms":["library-on"]}
```

to `controls`. At least one other arm must remain library-off. Both receive the
same task and fixed obligations; selected arms additionally receive a frozen
`inputs/proofgraph-library/` directory. Native adaptive arms receive those
same bytes in a derived root ZIP, since that launcher accepts only a root
problem file. Choose otherwise identical arms to isolate the library effect.
This controls supplied files; use a qualified sandbox to exclude ambient reads.
OpenProver rejects this treatment until its project-import adapter is provided.

Reports identify treatment arms, retain the discovery manifest, and add the
full discovery dollar cost once to each treatment arm's aggregate downstream
cost. Unknown cost remains null. Compare downstream-only and discovery-inclusive
results; any further amortization must state the number of downstream tasks.
Providing a library is not evidence that a solver used a fact. Semantic usage
and general Lean dependency extraction remain separate instrumentation work.
Use fresh evaluation targets; re-solving the exact exported facts measures
answer availability, not transfer to new obligations.


## Observed events and current limits

Each retained trial includes supervisor-owned process start/exit/stop events,
fault injection outcomes, and checker start/finish times on the trial's
monotonic clock. `process_metrics` reports observed launcher process time,
overlap and peak count. `first_observed_checked_result_ms` is the first positive
result observed by the end-of-trial checker, not the time a solver first found
a candidate. Reports also include per-task/arm success strata for analysis.

A candidate surviving an injected fault may predate that fault; it is not
reported as recovery latency. Useful-work overlap, verified semantic lemma use,
remote recovery/repeated compute, arbitrary Lean source integration, minimal
kernel dependency extraction, and the live external baseline trial remain follow-ups. Current native APIs expose end-of-invocation
telemetry; the admission ledger alone cannot turn that into a hard token cap.


## Verification of the follow-up increments

The [retained follow-up evidence](evidence/proof-experiments-increments-2026-09-11.json)
records the source revision, final calibration, replay, exported finite library,
and platform test results. The Linux portable selection excludes the optional
Lean test lane. A broader exploratory invocation reached three tests in
`test_spider_exact_batch_component_execution` that require `lake` in the pinned
verifier PATH; those were blocked by the missing toolchain. No system provisioning
or live model campaign was performed. The separate Spider campaign adapter
regressions passed on macOS and Linux.


## Restricted native research and scope deadlines

Set `knowledge.network` to `"disabled"` for an adaptive experiment arm. The
launcher maps this to `--research-network disabled`: zero search events, no
hosted web-search tool, and network-disabled research commands. The selected
profile is bound into worker policies and execution identities, so an open
campaign cannot silently resume under the restricted profile. Existing open
research remains the default. This changes research access only: the trusted
model client still reaches its model service, whose training data and server
state are not frozen. It does not establish complete closed-knowledge isolation.

On the existing qualified Linux systemd path, each model invocation gets
`RuntimeMaxSec` equal to its remaining execution allowance, zero randomized
extension, and control-group SIGKILL at expiry. The manager can therefore stop
an expired scope even after the launcher disappears. The limit starts when the
scope activates; it is not a claim of zero scheduling overhead or confirmed
provider cancellation. See the [systemd scope specification](https://raw.githubusercontent.com/systemd/systemd/main/man/systemd.scope.xml).
No root/systemd provisioning or physical failover qualification was performed.
Native hard token/money admission uses the optional gateway below; restricted
research and scope deadlines alone do not turn retrospective usage into hard caps.

## Structured Lean proof terms and helper libraries

A checker command may use
`["/absolute/python", "-B", "-m", "proofgraph_research.experiment_lean_checker", "{request}"]`.
Bind the checker and its `proofgraph_spider_research.end_to_end_lean`,
`end_to_end_wire`, executor, storage, and serialization implementation closure.
Freeze `lean-obligations.json`, mapping each obligation ID to:

```json
{"type":{"const":"True"},"allowed_axioms":[],"toolchain_digest":"sha256:<qualified-runtime-digest>"}
```

Also freeze a self-contained `lean-project/` compatible with the existing pinned
`lake build ProofGraphSpiderUniversal` command and `leanprover/lean4:v4.32.2`
runtime. Its `lean/ProofGraphSpiderUniversal.lean` must contain exactly
`import ProofGraphSpiderUniversal.ExperimentAudit` followed by a newline.
Provide trusted imports in `lean/ProofGraphSpiderUniversal/ExperimentBase.lean`
and a Lake library named `ProofGraphSpiderUniversal` with `srcDir = "lean"`.
All dependencies must be locally available to the qualified verifier. Obtain
`toolchain_digest` from the existing `resolved_lean_toolchain_digest` for the
pinned command; a label or version string is insufficient.

A producer retains JSON certificates such as:

```json
{
  "profile":"proofgraph.research.lean-term-certificate/1",
  "obligation":"root",
  "lemmas":[{"id":"helper","type":{"const":"True"},"proof":{"const":"True.intro"}}],
  "proof":{"lemma":0}
}
```

The bounded term language supports `const`, `var` (zero is the nearest binder),
`lemma` (an earlier helper index), `sort`, `nat`, `app`, `lam`, and `forall`.
Applications supply explicit arguments; binders contain `domain` and `body`.
The checker renders all syntax and audits each helper and the exact frozen root
type through the existing independent Lean worker/checker pair. It retains
actual axiom surfaces, proof/type ASTs, certificate hashes, explicit helper
references, and content-addressed submissions with raw output streams and telemetry. Failed helpers prevent acceptance of their certificate. Missing
runtime qualification produces no success evidence.

`export-library` rechecks these certificates, retains their frozen project and
scopes, and exports their checked terms and discovery costs. Freezing a Lean
library treatment rechecks them again. A downstream solver must include the
helper terms it uses in its own self-contained certificate. The recorded
references describe explicit terms; they do not establish minimized kernel
dependencies, semantic novelty, or transfer by themselves. Raw Lean commands,
tactics and existing baseline output are not accepted by this protocol.

The original September 11 increment used deterministic adapter fixtures only.
September 12 qualification added real pinned Lean kernel checks as described below.
No live model run or live baseline comparison has been performed.


The [restricted-profile and Lean-adapter verification record](evidence/proof-experiments-restricted-2026-09-11.json)
identifies the implementation revision, platform test selections, retained log
hashes and remaining qualification work. The Linux executor-bridge test uses a
fake executable through the real sandboxed worker/checker pair; it verifies
receipt storage and routing, not Lean kernel validity.


## Native request admission

Version-2 native experiments may add `controls.model_gateway` alongside
`admission_budget`. It contains these required fields:

| Field | Meaning |
| --- | --- |
| `endpoint` | HTTPS Responses API base URL, such as `https://api.openai.com/v1`. |
| `api_key_env` | Environment variable read only by the experiment runner for the provider credential. |
| `max_input_tokens` | Positive per-request input reservation and preflight ceiling. |
| `max_output_tokens` | Positive per-request output ceiling, including reasoning tokens. |
| `input_microusd_per_million` | Frozen upper-bound input price, in millionths of a dollar per million tokens. |
| `output_microusd_per_million` | Corresponding frozen output price. |

Choose rates covering the selected model's entire allowed context range. These
are operator-supplied pricing bounds, not dynamically fetched prices. Cached
input is charged at the full input rate. Complete gateway usage fills normalized
input/output/request counts and `cost_usd`; the latter is an upper-bound charge
at the frozen rates, not an invoice. Incomplete usage remains unknown, while
`model_budget` retains the full reservation.

All arms must be native adaptive presets with disabled research networking,
no inherited environment, and no caller-selected `--codex-home`. The runner
provides an empty auth file and a dedicated loopback provider route. Real provider
credentials and the ledger stay outside the worker namespace. Provider routing
is runner-owned and included in the worker identity. Each native node, including
restarted work, uses the same trial ledger.

Before dispatch, the gateway reserves the complete per-request ceiling against
all four shared limits, calls the provider's input-token counter, and rejects
oversized input. It then submits the unchanged counted input with an enforced
output ceiling. A full request reservation must fit even if the eventual prompt
is shorter. Completed usage releases the unused reservation; lost usage,
preflight failures, crashes and disconnections retain it. Provider usage beyond
a reserved bound permanently invalidates the ledger. Admission correctness
therefore depends on the provider honoring its input count and output limit.
See the official [input-token counter](https://developers.openai.com/api/reference/typescript/resources/responses/subresources/input_tokens/methods/count)
and [Codex provider configuration](https://learn.chatgpt.com/docs/config-file/config-reference).

The gateway supports self-contained text and local function/custom tools on
the frozen model, over HTTP Responses streaming or JSON. It rejects hosted
tools, remote files/images, hidden prior-response state, background responses,
compaction endpoints, model changes, redirects and WebSocket routes. Automatic
provider retries are disabled; every subsequent admitted request spends budget.
This first implementation requires an API credential and a compatible token
count endpoint; it does not proxy ChatGPT subscription authentication. Actual
provider compatibility is not established by subscription-authenticated case
studies; qualify this gateway separately before a hard-budget evaluation.

The gateway closes admission at the trial deadline. It does not claim provider
cancellation after a disconnected stream. The bounded outstanding reservation
stays charged, so cancellation is not required to refund an unknown request.
Linux workers require bubblewrap/systemd provisioning. Native macOS workers
use the trusted client's command sandbox with dedicated private authentication
state. Both can use the gateway; neither certifies the host against another
malicious process running as the same user.

## Pinned Lean runtime qualification

A private installation can be selected with the explicit
`PROOFGRAPH_LEAN_TOOLCHAIN_ROOT` checker environment setting. It must be a
canonical absolute directory. The verifier binds the complete bounded runtime
tree and selected executable paths into the goal identity, adds that exact tree
to its sealed read roots, and retains the fixed production command. The original
root Elan layout remains the default. Freeze the selected path in the checker
command environment; changing its contents or location requires new identities.

```sh
PYTHONPATH=src python3 -B tools/qualify_experiment_lean.py \
  --toolchain-root /absolute/lean-4.32.2-linux NEW_QUALIFICATION_DIRECTORY
```

The qualification uses the actual Lean worker and independent checker, checking
positive proofs, an exact wrong statement, an allowed premise and a disallowed
premise. It exports and rechecks a helper library and repeats the original checks.
The frozen project includes `lake-manifest.json` so Lake need not write outside
its permitted build directory. It also sets
`moreLeanArgs = ["-j1", "-s65536"]` in the Lean library declaration: the released
runtime's default thread-stack reservations exhausted the verifier's 8 GiB
virtual-memory ceiling. The existing environment variable alone did not constrain
those compiler invocations. The qualification does not loosen sandbox isolation
or increase the memory allowance.

On fleet-catalyst, the downloaded [Lean 4.32.2 release](https://github.com/leanprover/lean4/releases/tag/v4.32.2)
matched its published archive SHA-256 and all four expected verdicts passed,
including independent replay and library validation. No root changes were needed.
A second deterministic frozen experiment can qualify transfer reporting:

```sh
PYTHONPATH=src python3 -B tools/qualify_experiment_lean.py \
  --toolchain-root /absolute/lean-4.32.2-linux \
  --transfer-from EXISTING_QUALIFICATION_DIRECTORY NEW_TRANSFER_DIRECTORY
```

## Checked transfer and planned recovery observations

For structured Lean checks, trial receipts now bind the checked helper metadata.
`transfer_metrics` compares checked type/proof AST identities, actual axiom
surfaces, transitive explicit helper references, and the frozen Lean environment
against the supplied discovery library. It reports reachable library helpers,
unused copies, duplicate helper terms, and roots whose statements are absent
from the library but whose checked terms reference its helpers. Merely copying
an unused helper or re-proving a library statement does not count as transfer.
The comparison is also applied to library-off arms: independently rediscovering
the same term must not be misrepresented as a causal benefit of access.
These are structural dependencies, not proof minimization or worldwide novelty.

Optionally freeze `controls.candidate_files` as up to 32 relative artifact paths
per instance. The supervisor records hashes and monotonic times when it observes
stable bytes at those paths. `recovery_metrics` matches observations to the exact
bytes ultimately accepted by the checker. It reports the earliest observation
of a later-checked candidate, coverage, proof retention across a fault, and newly
observed checked artifacts after a restart. These sampled times are relative to producer supervision start;
checking still runs at trial end, and unobserved files remain unknown.

A native fault may additionally set `"restart": true`, for example:

```json
{"instance":0,"after_ms":30000,"restart":true}
```

This performs one planned kill and launches the same adaptive campaign with
`--resume`, preserving its files, original campaign deadline and shared ledger.
It does not create a replacement trial or reset a budget. Launcher intervals,
restart delay and first post-restart observation are retained separately.
Checkpoint consumption, lost/repeated compute and physical distributed failover
are not inferred from these events. The deterministic resume test verifies saved
state and deadline preservation; physical native recovery remains unqualified.


The [September 12 verification record](evidence/proof-experiments-enforcement-2026-09-12.json)
retains the source revision, runtime release identity, kernel verdicts, frozen
transfer calibration and replay, package checks, test counts and log hashes.
That verification fixed two integration defects: Lean implicit-argument insertion
in parenthesized applications, and temporary-directory deletion during the live
output walk. Those calibration records did not establish a live model/baseline
advantage or physical distributed failover; structural transfer measurements are
not a paper result.
