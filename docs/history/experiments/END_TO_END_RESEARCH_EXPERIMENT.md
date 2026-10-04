# End-to-end research experiment

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: implementation contract for the authority-inert ProofGraph research
POC.  This document grants no proof status, activation, closure, originality,
or certification authority.

## Outcome

The first full experiment is one durable heterogeneous campaign, not a set of
offline scripts whose outputs are imported afterward.  Its mathematical state
and execution history must both show the complete feedback loop:

```text
bounded exploration
  -> checked observations
  -> corpus and pattern synthesis
  -> proof-architecture selection
  -> construction and falsification
  -> model exploration
  -> formalization
  -> independent Lean feedback
  -> repair, next obligation, or honest stop
```

Every box above is represented by one or more selected
`ProposedResearchAction` records and a committed step terminal.  The existing
research journal, CAS, claim/artifact/edge identities, per-node envelopes, and
aggregate budgets remain the source of truth.  An accepted research output is
still authority-inert.

## Two run modes

The runner exposes the same semantics in two explicitly labelled modes.

`systems-rehearsal` may receive the repository's retained exact-16 through
exact-20 corpus and known FourTwos context.  It exists to exercise every
backend, transition, failure path, resume path, and UI projection cheaply.  It
is non-blind and cannot support a novelty or rediscovery claim.

`knowledge-controlled` runs model workers in a digest-bound scratch snapshot.
The outer process filesystem exposes only that snapshot, required system/tool
roots, a fresh in-memory Codex state directory, and the exact host
`auth.json` overlaid read-only into that state.  The host Codex-home directory,
checkout,
other worktrees, and retained answer files are not readable.  Codex's own
named permission profile remains enabled inside that boundary: `/workspace`
is writable, `/proofgraph-state` and `/proc` are denied to model-launched
commands.  Research nodes do have internet access: hosted live web search and
networked workspace commands are allowed under an explicit, digest-bound
policy.  Account apps, plugins, MCP servers, and agent delegation remain out
of scope because they introduce unrelated identity and authority surfaces.
This mode controls access to our local answer-bearing development material;
it is not an offline or closed-book experiment.  It is still not an untouched
prospective evaluation: the target has shaped development.

Changing the mode, context manifest, source snapshot, model, prompt profile,
tool policy, or budgets changes the experiment identity.

## Campaign stages

| Stage and action kind | Executor | Checked output and transition |
| --- | --- | --- |
| `bounded-instance-search` | Existing deterministic spider search | One canonical observation per exact target; found witnesses pass both retained checkers, while exhaustion and node limits remain inconclusive. |
| `synthesize-patterns` | Deterministic in-process component | A corpus and `SpiderPatternSynthesis`, recomputed byte-for-byte from the exact retained and newly checked source records. |
| `map-proof-architecture` | Deterministic in-process component | The existing reuse-first architecture, including its ordinary claims and dependency edges, recomputed from the checked synthesis. |
| `reconstruct-four-twos` | Deterministic in-process component | The retained formula reconstruction bound to the selected task and checked finite instances. |
| `falsify-four-twos` | Deterministic bounded component | A canonical test observation over declared parity, boundary, and large-value samples.  No finite pass is interpreted as a quantified theorem. |
| `explore-four-twos` | Isolated Codex role portfolio | Constructor/falsifier/skeptic artifacts with an exact structured manifest.  A schema checker accepts the bytes, not their mathematical truth. |
| `formalize-four-twos` | Isolated Codex formalizer | One candidate Lean source, path-checked and retained in quarantine; ProofGraph supplies the exact trusted audit module. |
| `lean-check-four-twos` | Isolated deterministic Lean tool | Canonical exit/diagnostic/axiom observation bound to the exact candidate and base project snapshot. |
| `repair-four-twos` | Isolated Codex formalizer | A new candidate informed by exact prior source and Lean diagnostics; bounded by the frozen repair-round budget. |
| `audit-four-twos` | Deterministic source and Lean audit | Rejects escape hatches and unexpected theorem surfaces, reruns the selected kernel targets, and may mark the result only `ready_for_certification`. |

The first selected exploration layer is exact-21 because exact-20 is already a
retained development result.  The experiment spec may cap that layer for a
cheap rehearsal, but a run called "full" must either attempt the frozen full
layer or terminate at an explicit campaign budget.  Later stages consume the
actual observations present at the transition; they do not assume search
success.

The FourTwos route is selected only if the recomputed architecture selects it.
Otherwise the adapter follows the architecture's selected task or stops with
an explicit unsupported-task observation.  Lean failure feeds another repair
node while rounds remain.  Exhausted rounds, missing actions, resource limits,
and unresolved mathematics are valid terminal outcomes.

## Model-worker boundary

The worker request is a canonical task bundle whose entries bind safe relative
paths to exact context digests and roles.  The worker materializes those exact
bytes under bounded names; for the canonical USTAR source snapshot, the prompt
requires extraction only beneath the isolated scratch workspace and inspection
of its digest inventory first.  The worker prompt is supplied on standard
input.  The supported noninteractive Codex interface uses:

- `codex exec --ephemeral --json`;
- `--output-schema` and `--output-last-message` for the final manifest;
- an explicit model and isolated working directory;
- ignored ambient user configuration/rules for controlled runs;
- strict runner-owned configuration selecting the named permission profile
  and enabling live web research while disabling unrelated account apps,
  plugins, MCP servers, agent delegation, and injected skills;
- a bounded read-only native runtime closure inside an outer Bubblewrap mount
  namespace, with Codex's system Bubblewrap available for the inner command
  sandbox;
- an outer wall-clock deadline with process-group termination;
- bounded JSONL, stderr, final-message, and attachment capture.

The protected request retains the complete canonical execution metadata.  The
model-facing final manifest copies only its runner-computed SHA-256 binding,
which the worker matches exactly before accepting any declared output.  This
preserves the full boundary identity without requiring the model to reproduce
a large nested runtime inventory.

The worker never uses `danger-full-access` or the sandbox-bypass flag.  Invalid
JSONL, schema drift, unsafe paths, missing attachments, output-limit excess,
timeout, or launch failure is retained as a failed or inconclusive attempt and
cannot add evidence-bearing graph material.

Provider access used by the Codex host process is distinct from network access
available to model-generated tools.  Both hosted live search and command-side
internet are enabled for the full research experiment.  Search/tool calls
reported by Codex are retained in attempt telemetry and checked against the
declared node budgets; external material remains research context, never proof
authority.  Filesystem withholding of the repository, CAS, ledger, and
credentials is unchanged.

The Lean checker likewise runs from a clean source archive.  Its production
command is fixed to `lake build ProofGraphSpiderUniversal`, rewritten to the
direct executable in the pinned Lean 4.32.2 toolchain, and bound to the full
toolchain-tree identity.  Candidate source is audited against the exact goal
type and the selected theorem's reported axiom surface before a result can be
labelled `ready_for_certification`.

Formalizer and repair roles receive a disposable copy of that exact prebuilt
project, the deterministic audit source, and role-only read access to the same
digest-bound Lean toolchain.  They can therefore run the checker build while
developing a candidate, but their local result remains untrusted and the
deterministic boundary independently replays every submitted source archive.
A separate immutable launcher at
`/root/.local/share/proofgraph/lean-role-runtime-v1` shadows only `lake` and
`lean` in those two roles.  Its wrapper-only preload answers Lean's own
`/proc/<pid>/exe` lookup from `AT_EXECFN`; `/proc` itself remains denied and
the constructor sees neither launcher nor toolchain.  The launcher source,
canonical compiler command and executable identity, wrapper bytes, shared
object, environment, and pinned toolchain are all digest-bound in the live
boundary manifest.  A no-model prelaunch probe requires the constructor to
lack both commands and requires the formalizer to run the literal
`lake build ProofGraphSpiderUniversal` against the exact prepared project
archive.
A single exact Lean runtime thread-launch failure is retained and retried as a
new charged graph action; a repeated identical crash stops honestly, while
ordinary compiler diagnostics continue into the bounded mathematical repair
route.

## Observation and UI boundary

The research observer folds only immutable journal records and CAS bytes.  It
exports:

- a deterministic campaign snapshot;
- an append-ordered, cursor-based change feed;
- stage/action/check/terminal and resource summaries;
- the mathematical claim/artifact/dependency projection;
- the active open decision, candidate frontier, and honest blockers;
- a terminal research dossier.

The web UI consumes the observer API and never interprets SQLite rows or grants
status itself.  It shows the mathematical graph, the chronological execution
lane, selected and unselected frontier nodes, the active node, checker
outcomes, resource use, artifact previews, and terminal blockers.  An open
decision is visible while a long worker is running; the retained Codex event
transcript becomes available when the attempt terminal is committed.

Launch the local explorer directly against one prepared or running campaign:

```sh
PYTHONPATH=src python3 -m proofgraph_research.web_ui \
  --ledger /absolute/path/to/research.sqlite3 \
  --store /absolute/path/to/cas \
  --campaign sha256:<campaign-digest> \
  --observation-index /absolute/path/to/research-observation.sqlite3
```

It binds to `127.0.0.1:8765` by default and accepts only `GET` and `HEAD`.
The graph supports cursor-anchored wheel zoom from `0.04x` through `20x`,
pointer-captured panning from nodes or empty canvas, and fit-to-graph through
the `Fit` control, `F`, `0`, or a double-click on empty canvas.
The JSON API exposes a snapshot, cursor-paged events, health metadata, and
bounded previews of payloads referenced by the selected campaign.  It is not
a general CAS browser: arbitrary digests are rejected, preview bodies are
capped, and quarantine is consulted only for outputs of committed attempts.
The server never executes workers, checkers, adapters, or proof-state
transitions.

## Readiness gates

Backend readiness requires all of the following:

1. A deterministic fake-worker campaign traverses every stage through a
   successful audit.
2. A second fixture traverses invalid model output, Lean failure, repair, and
   an honest unresolved terminal.
3. Killing the process after a decision and after a completed heterogeneous
   step reopens without changing committed identities or rerunning completed
   work.
4. Node and aggregate wall-time/output/tool limits are enforced in failure
   tests.
5. A controlled one-node live Codex smoke run produces a schema-checked,
   journaled constructor attempt without repository visibility.  Its separate
   31-step campaign must first reproduce the exact 30 deterministic steps of
   the frozen full launch.  An already-open live decision is never retried in
   place because external model invocation is not exactly once.
6. The exact no-model Lean-role probe passes against the prepared base-project
   archive with `/proc`, credentials, and state still unreadable, and the
   formalizer and repair runtime configurations match exactly.
7. Snapshot, cursor feed, dossier, and CLI output replay after close/reopen.

UI readiness then requires browser-level checks against a fixed completed
campaign and a live open-decision fixture.  Only after both sets of gates pass
do we freeze the full experiment spec, start the UI, and launch the complete
campaign.  Promotion into the certification runtime remains a separate future
operation and is not a POC launch gate.

## First live full-campaign result

The first internet-enabled full campaign ran to a durable terminal on
2026-08-21 UTC.  This section is a sanitized identity and outcome record, not
the campaign database or CAS and not a mathematical result.

| Identity | Digest |
| --- | --- |
| Campaign | `sha256:e6db4da256b1e151938707a12f2fb8a3148af9b060965c3fbd47a106b3e2e871` |
| Exact-21 plan | `sha256:01ca9423c2746c9761761ffff5a90ab9abd2e95e86f38744035d5888cac23e44` |
| Source snapshot | `sha256:9130bac07cef8525950cf81846b0d4bf5a33ac7d712553af1ba162761a9f8bda` |
| Campaign terminal | `sha256:833ca98df48f632e29a233dd15d4b103b077b10c3576cd573f03a6f701c5eab4` |
| Terminal dossier | `sha256:46220c461f55fb739e0fd035c74fb9286d94cfd4e4a4b0dc039caead57fae683` |

The campaign committed 40 actions: the 26-target bounded search, synthesis,
architecture mapping, deterministic reconstruction and falsification, a live
constructor, a live falsifier, one live formalizer, three live repair roles,
and four independent Lean checks.  Thirty-six checks accepted their exact
output contracts and four Lean checks were inconclusive.  There were no
failed worker outcomes, invalid candidates, unchecked attempts, open
decisions, uncommitted components, or infrastructure failures at terminal.

Every live model action had `network_mode=unrestricted`, command-side network
access, and hosted live search enabled.  The retained telemetry reports zero
network requests because the digest-bound paper review and source snapshot
already contained the material those roles chose to use; this was not an
offline worker configuration.

The constructor recovered the explicit Shan--Zhong `S(2,2,2,2,L)` route.  The
falsifier found an actual defect in the proposed proof decomposition: parity
alone does not determine the direction of every short-arm natural
subtraction, with the sharp issue already visible at `L=2`.  The formalizer
and every repair invoked the pinned `lake build ProofGraphSpiderUniversal`
inside their role boundary.  They fixed the elementary list-length subgoal
but repeatedly left the two quantified vertex-label and edge-difference
`ExactRange` obligations open.

The final semantic cursor is therefore `phase=stopped`, `outcome=stopped`,
with blocker `lean-repair-rounds-exhausted`.  The terminal dossier correctly
reports `mathematical_status=not_determined` and
`certification_status=not_certified`; no closure, universal claim, or
authoritative status was created.  The scheduler did not run the final audit
because there was no compiling candidate to audit.

Close/reopen produced byte-identical snapshots, invoking the executable runner
again was a terminal no-op, every retained CAS object matched its content
address, and an exact credential-byte scan was clean.  The displayed aggregate
wall time conservatively charges the full one-hour envelope for each
unmeasured external model import; it is budget accounting, not elapsed VM
time.  Campaign databases, CAS objects, scratch files, and credentials remain
outside Git.

## Immediate successor: decomposed v5 proof graph

The next campaign should preserve the v4 execution boundary and replace the
monolithic formalization/repair loop with compiler-checked proof obligations.
The existing `FourTwosFamily.lean` handoff already proves the concrete
graph/list alignment and `ExactRange` transport through
`fiveBlockCertificate_hubZero`, leaving `labelsPerm` and `differencesPerm` as
the mathematical boundary.  It also kernel-checks `L=2,3,4,5`.

The next frozen source snapshot should include that handoff and split the root
as follows:

```text
FourTwos universal target
|-- finite L = 2,3,4,5                    already kernel-checked
`-- stable L >= 6
    |-- even-label permutation            L = 2k,   k >= 3
    |-- odd-label permutation             L = 2k+1, k >= 3
    |-- even-difference permutation
    `-- odd-difference permutation
             |
             v
    existing fourTwos_hubZero_of_permutations
             |
             v
    exact frozen Statement
```

The `L>=6` boundary is substantive: all short-arm directed signs stabilize
there, while the four exceptional lengths are already proved.  Label and
difference obligations should each receive constructor and falsifier nodes.
The label branch must derive an explicit parity-specific partition of the
eight short labels and the long-arm residue subsequences.  The difference
branch must retain `absDiff`, prove the short-arm table with explicit
inequalities, derive adjacent long-arm values by residue class, and handle the
first and final partial cycles.

Each of the four leaf statements must have an exact runner-owned signature,
its own audit module, and immediate deterministic Lean replay.  Every checked
module becomes an immutable, digest-bound source input to later leaf
formalizers, while the four stable leaves remain the module inputs to the
assembly formalizer.  Repairs remain local to one leaf: after one or two
attempts with the same normalized goals, the adapter must decompose further or
switch representation instead of adding more whole-theorem retries.  Useful
subordinate leaves include the long-label
residue partition, short-label complement, short-arm `absDiff` table, adjacent
long-arm formulas, and final difference-range partition.

Before a v5 full launch, require:

1. fake success and honest-unresolved campaigns over the branched graph;
2. resume tests at both an open branch decision and a committed leaf check;
3. CAS-only reconstruction of a multi-module candidate archive;
4. one live leaf-formalizer smoke followed by independent Lean replay;
5. fixed and live UI fixtures that distinguish every leaf by theorem summary
   and expose its latest Lean verdict and diagnostic; and
6. a newly frozen action/wall-time budget sized from the branched DAG rather
   than the v4 55-step bound.

The v5 full run should still reproduce exact-21 search, synthesis,
architecture selection, reconstruction, and falsification in one durable
campaign before entering the decomposed proof graph.  Success requires all
four leaves, assembly, skeptic, and final audit to compile and pass.  Honest
partial success retains any compiled leaves and names the exact remaining
obligation; a successor campaign then resumes from that leaf instead of
restarting the whole theorem.
