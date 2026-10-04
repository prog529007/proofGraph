# Adaptive ProofGraph v1

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: implemented adaptive-research contract on the current main branch.
The fixed/static Total Coloring A/B/C design remains a separate
single-VM distributed path; it is not the adaptive launcher described here.

## Objective

Adaptive ProofGraph must generate new research work from checked intermediate
states. A worker should be able to deepen a promising route, open a genuinely
different route, attack an assumption, search for a counterexample, repair a
criticized argument, formalize a lemma, or synthesize several completed nodes.
Those choices must become durable graph structure rather than an invisible
conversation inside one model process.

The existing `ResearchJournal` remains the execution journal for one node. It
is deliberately linear and has one open decision. Branching is implemented by
a new immutable exploration DAG above those journals, with one small child
campaign for each substantial research node. Independent child campaigns can
then be leased concurrently without weakening the tested CAS, checker, broker,
fence, or single-writer boundaries.

## Durable transition

```text
checked node result
  -> successor proposal
  -> coordinator expansion decision
  -> logical node specification
  -> wait for exact parent/dependency terminals
  -> node activation bound to a child campaign
  -> checked node terminal
  -> more successor proposals
```

Logical materialization and runnable activation are separate. This is required
for a synthesis or join node: its dependency nodes can be named before their
result digests exist, but it cannot become runnable until their exact terminal
and result identities are durable.

Models propose research; they do not select worker identities, checker
identities, campaign authority, budgets, or broker state. The coordinator
computes semantic deduplication keys, applies hard exploration limits, records
every materialize/deduplicate/reject/exhaust decision, and activates only nodes
whose prerequisites replay exactly.

## Replay and crash behavior

Adaptive records are immutable and authority-inert. Replay must reject:

- an ordinal fork or gap;
- more than one decision for a proposal;
- a proposal not bound to a checked source node terminal;
- cross-exploration references, missing nodes, self-dependencies, or cycles;
- a wrong depth or root lineage;
- node, depth, child, concurrency, or aggregate allocation overrun;
- activation before all parent and dependency terminals exist;
- a campaign, activation, or terminal bound to another node; and
- a second terminal for the same node.

Component records and child campaign seeds may be persisted before the record
that makes them live. A crash may therefore leave harmless orphan components,
but it may not leave an invalid runnable node. Resume first resolves any
pending proposal, reconstructs terminals from already-closed child journals,
then activates newly ready nodes. Exact semantic duplicates point to their
canonical existing node and never consume another execution allocation.

## Full research-node capability

The adaptive worker profile is intentionally capable rather than a shortened
chat completion:

- a pinned frontier Codex model with explicitly maximum reasoning effort;
- live hosted search and command network access;
- shell, Python, repository-independent mathematical tooling, Lean/Lake,
  CaDiCaL, and standard C/C++ compilation through the identity-bound host GCC
  runtime;
- a typed context index containing the theorem, lineage, dependency results,
  critiques, reusable artifacts, and exact payload digests;
- one canonical research packet plus bounded auxiliary artifacts;
- a content-addressed workspace checkpoint that a continuation or repair child
  can reconstruct in a fresh isolated workspace; and
- enough wall time, tool calls, search events, output, and memory for serious
  work, bounded by the node and exploration budgets.

`--ephemeral` may still isolate one invocation. Intellectual continuity comes
from durable graph context, research packets, and workspace checkpoints rather
than ambient host state. The worker still does not receive credentials,
unchecked graph-write authority, checker bypass, the ambient host filesystem,
or an invisible nested-agent scheduler. Parallel delegation is represented as
ordinary child nodes so it remains inspectable and reusable.

The V6 C/C++ runtime is a direct Linux POC boundary. Startup captures the
selected `cc`/`c++` drivers, front ends, assembler/linker inputs, standard
headers, runtime dependencies, and symlink choices into the worker identity,
then compiles and runs C17 and C++17 canaries through both sandbox layers. The
canary also verifies that `/proc` remains unreadable. Compiled programs are
authority-inert research aids: they can produce evidence for a checked packet,
but successful compilation or execution is never itself a proof claim.
The POC rechecks the complete content identity at process launch, resume,
immediately before every adaptive Codex node, and again before that node's
attempt can be submitted. A mismatch in GCC, libc, alternatives, system
headers, or the captured dependency closure propagates outside the ordinary
worker-result boundary and stops the local runtime. Existing drift prevents
Codex from launching; drift that remains observable at the postflight check
prevents that node's attempt from being bound or spooled under the old
identity. Neither case creates a misleading failed-node terminal. The checks
cannot detect a transient host change that is completely restored between
them, and the startup canary is not repeated per node. A frozen runtime image
is required for that stronger guarantee and remains the preferred longer-term
deployment boundary for unattended multi-host operation.

## v1 scheduling policy

The first policy is deliberately small and explicit:

1. process checked source terminals in stable node order;
2. process each packet's proposals in declared order;
3. normalize the kind, objective, exact dependency results, context, and route
   policy into a coordinator-owned semantic key;
4. deduplicate exact keys and reject malformed or disallowed requests;
5. maintain one work-conserving causal lane, then rank remaining ready nodes
   by the model priority hint, creation ordinal, and node digest;
6. run at most the exploration concurrency limit; and
7. stop honestly on the immutable campaign deadline, an exhausted frontier,
   an operator request, or an unrecoverable integrity error.

Semantic-similarity deduplication, learned scheduling, and UI steering are
later policy layers. They must not become v1 correctness assumptions.

### Deadline-governed causal scheduling

The live default omits `max_nodes`, `max_depth`, and all four aggregate
requested-resource ceilings from the canonical exploration budget. Discovery
can therefore keep materializing checked successors to arbitrary practical
depth until the immutable run deadline. The remaining structural bounds
(schema decoding, eight successor intents per packet, one concurrent live
nodes, each node's own envelope, and a 100,000-entry historical control-registry
safety guard) prevent one malformed record or packet from exploding the
process. A serious 24-hour Codex campaign is compute-limited far before that
registry guard; there is no configured theorem-search node or depth quota.

The coordinator pins
`proofgraph.research.adaptive.scheduling.causal-lane/1`. A node is causal when
its coordinator-verified depth is at least two, or it is an explicit
`continue_research` at depth one. If causal work is ready and no causal node is
active, the next free slot goes to the best causal candidate. Every remaining
slot uses the global ready queue. Both queues are deterministic and
work-conserving, so no worker is statically pinned and unused causal capacity
immediately becomes ordinary exploration capacity. Control registrations put
ordinary and causal work into disjoint priority bands and use a bounded
quantization of the model's `0..1000` hint within each band. Equal effective
priorities are broken deterministically by campaign digest. The 32 GiB
single-host profile has one worker and one active slot. The registered
priority remains available to controlled-claim distributed transport and to
future profiles with more independently contained capacity.

Legacy finite journals remain replayable and inspectable with their exact
canonical bytes. A live launcher resume must repeat `--max-nodes`, optional
`--max-depth`, `--handoff-reserve-nodes` when used, and any nondefault
`--max-children` or `--max-concurrent`, in addition to core-node and
containment values. Their aggregate ceilings are still derived exactly as
before. Worker count and the host reserve are operational admission choices
made again on each process launch; they do not alter retained mathematics or
worker behavior.
Existing finite exploration digests, reserve decisions, and policy identities
are unchanged. This record compatibility does not override the launcher's
separate source-closure identity check: a campaign created by older live worker
code can remain intentionally non-executable under newer source even though
its journal replays exactly.

### Lease liveness under growing-DAG reconciliation

The coordinator's adaptive mutation guard may cover a nontrivial replay and
policy pass as the graph grows. Already-issued lease traffic therefore uses a
separate fence lifetime guard for input retrieval, heartbeat, completion, and
disposable activity reporting. Fence closure waits for both guards, while the
broker's SQLite transaction lock serializes lease state changes. A healthy
worker lease cannot expire merely because mathematical reconciliation is
holding the scheduler guard; new claims remain scheduler-serialized.

Each coordinator process performs one full historical outcome replay before
switching to incremental projection of newly recorded terminals. The full
pass repairs a crash between terminal recording and successor creation. A
fresh process arms that repair again, and an exception during record/project/
ensure rearms it for a same-process retry. Deadline drain uses the same rule.
This preserves the durable crash seam without re-projecting the complete
history on every 200 ms polling tick.

## Acceptance gate

The retained fake-boundary acceptance run demonstrates all of the following
end to end, and the corresponding suite runs with and without Python
assertions:

1. one root node produces at least two independent checked successors;
2. the siblings are simultaneously runnable and can hold concurrent leases;
3. one critic result generates and executes a repair successor;
4. an exact duplicate is recorded but not executed;
5. a join waits, then activates with the exact sibling terminal/result digests;
6. a continuation receives its predecessor packet and reconstructed workspace
   checkpoint;
7. coordinator restart between each durable seam reproduces the same DAG;
8. archive/restore replays the adaptive records and every child campaign;
9. the web UI displays creation, dependency, join, duplicate, phase, budget,
   worker, and result relationships from durable records; and
10. normal and optimized tests plus the existing distributed regressions pass.

The first live problem should be new to the adaptive run but small enough that
we can inspect why branches were created and reused. Its purpose is to measure
mathematical exploration quality, not merely transport throughput.

## Current implementation and local launch

The retained fake-boundary acceptance run now exercises the complete dynamic
path: root branching, simultaneous siblings, exact deduplication,
critic-to-repair handoff, continuation checkpoint restoration, a waiting join,
coordinator restart, archive projection, distributed campaign registration,
and the adaptive UI. The same suite runs with and without Python assertions.

The live Hajós campaign series then exercised this boundary with the actual
full-strength worker. V8 reached its immutable deadline with a replayable
141-node exploration and 35 checker-accepted packets rather than theorem
closure. The target-specific V9 builder starts a new campaign from those exact
accepted packets and separately labeled unaccepted recovery workspaces; it
does not extend V8's deadline or reuse its leases. This is continuation and
research evidence, not a certified Hajós result. See the worked package in
[`problems/adaptive_hajos_delta6_v9_2026_09_03/README.md`](../../../problems/adaptive_hajos_delta6_v9_2026_09_03/README.md).

The concise operator sequence, including installation, preflight, UI access,
status interpretation, stop/resume, and continuation semantics, is in
[`RUNNING_PROOFGRAPH.md`](../../RUNNING_PROOFGRAPH.md).

The live single-host POC uses one worker slot by default on the 32 GiB
eight-vCPU host. The slot runs the pinned `gpt-5.6-sol` profile at maximum
reasoning with live web search and the declared shell, Python, Lean, CaDiCaL,
and standard C/C++ toolchain.
Every child receives a digest-bound packet contract and standalone emitter so
mathematical work is not lost to hand-authored packet boilerplate.

```sh
PYTHONPATH=src python3 -m proofgraph_research.adaptive_local \
  --run-root /absolute/path/to/run \
  --problem /absolute/path/to/problem.txt \
  --workers 1 \
  --max-concurrent 1 \
  --node-wall-time-ms 5400000 \
  --node-tool-calls 512 \
  --node-search-events 128 \
  --node-output-bytes 4194304 \
  --node-memory-high-bytes 21474836480 \
  --node-memory-bytes 25769803776 \
  --node-swap-bytes 8589934592 \
  --node-processes 512 \
  --host-memory-reserve-bytes 4294967296 \
  --run-wall-time-ms 86400000
```

Resume retains the exact problem, execution identities, node/exploration
budgets, and original absolute run deadline:

```sh
PYTHONPATH=src python3 -m proofgraph_research.adaptive_local \
  --run-root /absolute/path/to/run \
  --resume \
  --workers 1 \
  --max-concurrent 1 \
  --node-wall-time-ms 5400000 \
  --node-tool-calls 512 \
  --node-search-events 128 \
  --node-output-bytes 4194304 \
  --node-memory-high-bytes 21474836480 \
  --node-memory-bytes 25769803776 \
  --node-swap-bytes 8589934592 \
  --node-processes 512 \
  --host-memory-reserve-bytes 4294967296 \
  --run-wall-time-ms 86400000
```

This profile gives each maximum-reasoning node 90 minutes, 512 tool calls,
128 search/network events, and 4 MiB of output, inside the original 24-hour
run window. Node wall time must be `1..5400000` ms, tool calls and search events
must each be `1..100000`, and node output must be `1..4194304` bytes. These
local hard bounds keep the frozen envelope consistent with the worker watchdog
and core output boundary instead of accepting an allocation the live process
cannot honor. The four core node flags determine the frozen node envelope,
while the run window becomes the manifest's absolute deadline. At each Codex
process launch the
watchdog clamps the node timeout to the campaign time remaining. Capacity
retry delays consume that same allowance. Admission stops at the deadline;
bounded cleanup and submission may follow, after which a reconciliation-only
pass imports results and checked successor proposals without activating new
work. The absolute Unix deadline and process-local monotonic deadline are both
checked, so VM suspend cannot extend the window. Coordinator admission,
server-side lease mutation, child decision publication, and every capacity
retry process launch recheck the same deadline. Resume deliberately does not
adopt new defaults, so repeat all core-node, containment, and finite
exploration values shown above. The host reserve is rechecked from the current
launch value and may be raised conservatively without changing worker
identity.

Long actions (at least two minutes of available time) reserve ten percent of
their existing allowance, capped at five minutes, for handoff finalization.
For a 90-minute node, research has up to 85 minutes. If it reaches that soft
cutoff, one fresh invocation of the same full-strength model receives the
original context, the preserved workspace, and a bounded tail of the interrupted
events. Its sole task is to consolidate findings into the normal packet and
final manifest, with useful continuation intents when justified. The original
node and campaign deadlines still bound both invocations together; tool, search,
and output checks remain aggregate. There is no finalization retry loop. Input
tampering, exhausted tool/search budgets, and channel failures prevent this pass.

Nodes are instructed to keep `work/progress.md` and a packet draft current so
the handoff can preserve incomplete calculations without inventing results.
The finalizer's packet goes through the ordinary static packet checker before
the coordinator can create successors. The first timeout, exact finalization
prompt, and combined elapsed time remain in retained observations. If
finalization also fails, its workspace is retained only as unaccepted recovery
material. This fixes the observed Tuza root failure mode: a 90-minute action
used its entire allowance before writing a packet, leaving no adaptive frontier
despite useful partial work.

This POC profile runs on root-owned Linux through the system systemd manager;
startup rejects non-root launchers rather than allowing every node scope to
fail later. User-manager and non-systemd containment are deliberately not
implemented here. Every live Codex invocation starts in its own transient
systemd cgroup-v2 scope before Codex or bubblewrap can fork. `MemoryHigh=20 GiB`,
`MemoryMax=24 GiB`, `MemorySwapMax=8 GiB`, and `TasksMax=512` apply to the
aggregate Codex/bubblewrap/Lean descendant tree, rather than independently to
each Lean process. `OOMPolicy=continue` deliberately lets the kernel kill the
allocating child: Codex can observe a failed Lean invocation and retry a less
memory-intensive strategy inside the same mathematical node. A wall-time,
output-channel, event, or process-count breach kills every process in the
scope. Aggregate memory and swap peaks and local cgroup OOM/process events are
retained as telemetry. The coordinator and UI remain outside node scopes.

Startup refuses new claims unless cgroup-v2 memory and pids controllers are
available and current `MemAvailable` can cover every admitted `MemoryMax` plus
the 4 GiB host reserve. Both total and currently free swap must cover every
admitted `MemorySwapMax`. On this host that intentionally means one 24 GiB
node, not two smaller nodes that would prevent a theorem-scale formalization
from adapting after a large Lean child fails. Do not put an additional tight
memory limit around the launcher service; per-node scopes are the containment
boundary.

`--run-wall-time-ms` must be `1..2592000000` and cannot reset or extend the
retained deadline; the same value is shown above only to make the operator
command explicit. In particular, an otherwise identity-compatible retained
run made with the former 256-tool default must pass `--node-tool-calls 256`
when resumed. Earlier V6 runs whose live-worker identity predates
`proofgraph.research.adaptive-compiler-runtime-attempt-guard/1` cannot resume
under the guarded identity. Runs whose worker, checker, runtime, or policy
identity predates V6 likewise require their matching source/runtime and remain
deliberately non-resumable under V6.
The systemd controller executable bytes and all containment values are also
bound into the live-worker identity. Consequently a run made before descendant
containment cannot be exactly resumed with this source, and changing a
containment value requires a fresh run (or the exact older source, executable
identities, absolute worktree, and values).

`Ctrl-C` stops new claims and enters a durable drain. An already running node
is allowed to submit or reach its finite node timeout while the broker, fence,
journals, and ledger remain live; shutdown does not orphan its Codex process.
The campaign deadline is stricter: every live Codex process is bounded by the
remaining campaign window rather than receiving an extra post-deadline node
window.
The UI URL is printed at launch and exposes both exploration-DAG and evidence
views. Its resource panel reports elapsed and remaining campaign time and the
unbounded materialized node count. Legacy finite campaigns retain their node
and handoff-reserve meters.

The adaptive boundary treats only the exact structured Codex
`Selected model is at capacity` terminal event as transient. It retries the
same pinned model twice, after 5 and 20 seconds, inside the same isolated node
workspace and original wall deadline. Every retry receives the exact original
digest-bound prompt; partial `work/`, `tmp/`, and `outputs/` state remains, a
stale final-message leaf is cleared, and protected inputs are reverified first.
Prior attempt streams and cumulative event/tool/network telemetry are retained.
No other process failure is retried and there is no automatic model downgrade.

## Deliberately deferred

The adaptive local runtime already composes its dynamic child campaigns through
the distributed fleet, broker, fence, and durable control abstractions. Its
worker agents still connect over loopback and share one managed host and one
SQLite/filesystem-CAS failure domain.

Physical multi-host deployment, concrete network database/object-store
backends, an operator-ready external worker and elastic-join flow, coordinator
failover, immutable node-level UI steering, learned value estimates,
embedding-based semantic reuse, a generic continuation/book importer, and a
cross-theorem public node pool remain planned extensions. Fleet-level
pause/priority/drain controls do not constitute node-prompt steering.
