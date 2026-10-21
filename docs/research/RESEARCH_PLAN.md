# ProofGraph working research document

Updated October 21, 2026. This is the working direction for the paper,
based on the repository audit and research discussion through this date. The
thesis, contributions and mechanism experiments remain open to revision. The
submission planning target is MLSys, with October 30 as the deadline supplied
in the discussion.

This document brings together the system description, thesis, proposed
experiments, open mechanism ideas and research progress. Candidate ideas remain
separate from selected work through their section descriptions. Earlier
experiment protocols remain references, but their run counts and scope are not
commitments for this study.

- [Research direction and provisional thesis](#research-direction-and-provisional-thesis)
- [Upcoming chordless-graph reconstruction study](#upcoming-chordless-graph-reconstruction-study)
- [System description](#system-description)
- [The two main experiments](#the-two-main-experiments)
- [Mathematical outcomes and progress within a run](#mathematical-outcomes-and-progress-within-a-run)
- [What to capture and compare](#what-to-capture-and-compare)
- [Selecting problems and sizing the study](#selecting-problems-and-sizing-the-study)
- [Mechanism experiments and open ideas](#mechanism-experiments-and-open-ideas)
- [Paper organization](#paper-organization)
- [Research progress](#research-progress)

## Upcoming chordless-graph reconstruction study

October 18 proposal, retained for context: the October 21 requested launch is
instead the [24-hour large-Steiner-systems open-research pilot](../../benchmarks/steiner_systems_2026_10_21/README.md)
on UpCloud, with eight adaptive researchers and a four-session shared-notebook
control. The six-hour/two-repetition layout below is not a launch commitment.

Previously proposed layout: two Vultr VX1 instances, plan
`vx1-g-32c-128g-1920s`, at the user's quoted $1.22 per instance-hour. Each
instance hosts one fresh paired repetition, with both approaches running
concurrently for at most six hours. This gives two repetitions per method,
four campaigns total. It supersedes the earlier sequential-run proposal.

| Allocation on each VM | vCPUs | Researchers |
| --- | --- | --- |
| ProofGraph researcher pool | 20 | 8 concurrent slots |
| Continuing serial control | 8 | 1 researcher, with parallel mathematical tools allowed |
| Host, coordinators and observation | 4 | Infrastructure |

Both methods use `gpt-6.1-sol` with `xhigh` reasoning. The CPU allocation is
intentionally asymmetric, so this is a comparison of the stated deployed
configurations at a common deadline, not the equal-resource Experiment A above.
Record coordination overhead separately from the researcher pools. Proposed RAM
allocation, pending host inspection and user refinement: equal 48 GiB limits
for the two research arms, with remaining guest RAM reserved for the host.
Enforce aggregate worker and descendant limits through separate Linux cgroups
and disjoint CPU sets, respecting the guest's SMT topology where exposed.
Researcher scopes must inherit their arm's limit; constraining only the
coordinator does not constrain the adaptive fleet.

At the quoted rate, the six-hour experimental window costs $14.64 for both VMs.
Setup, validation, model usage and other provider charges are additional.

The shared target is a constructive proof that every connected finite simple
chordless graph of maximum degree Delta >= 3 has a proper Delta-edge-colouring
without a bichromatic cycle. This is a known theorem from
[Basavaraju, Hegde and Kulamarva (2023)](https://arxiv.org/abs/2302.01638).
The study concerns proof reconstruction. Closed information access does not
eliminate knowledge of the result from model training.

Both arms receive identical frozen definitions, background facts, installed
mathematical tools and permitted local documentation. Shell, Python, compilers,
SAT and Lean remain available. Published solutions and live research browsing
are inaccessible. Disable hosted search and enforce blocked networking for
research commands and their descendants, while preserving trusted model-service
and necessary framework communication. Keep reference solutions, evaluator
notes, other campaigns and unrestricted credentials outside researcher access.

After examining the reference's dependencies, the proposed background packet
should be stronger than the earlier elementary-facts-only outline:

- Include ordinary graph definitions and generic missing-colour / alternating-
  path criteria for extending a partial acyclic edge-colouring.
- Define 2-sparse graphs, proper 2-cutsets and their marker blocks.
- Supply the older structural results restated as Lemmas 3 and 4 in
  [Section 3 of the reference](https://arxiv.org/html/2302.01638v1#S3): a
  2-connected chordless graph is 2-sparse or has a proper 2-cutset; a minimum-side
  split in the non-2-sparse case has a 2-sparse marker block and both separator
  vertices have at least two neighbours on that side.
  These are Theorems 2 and 3 of the earlier
  [Machado, de Figueiredo and Trotignon paper](https://arxiv.org/abs/1309.1842).
- Leave the reference's stronger new structural refinement (Lemma 5), its
  specialised recolouring extension (Lemma 6), and the final acyclic-colouring
  proof to the researchers. Supply exact statements and permitted supporting
  proofs/references for background facts without mounting the solution paper.

This background choice is a recommendation to freeze before launch. It makes
the task construction of the acyclic-colouring argument from established
structural facts. Reading the reference verifies these dependencies but does
not establish that either method can solve the task in six hours.

Required order before scored campaigns:

1. Prepare the first planned VM, SSH access and matching pinned tools.
2. Implement the standalone control's explicit closed-research setting on
   `feat/closed-proof-reconstruction`, which includes the checkpoint branch.
   Keep checkpointing and access-control changes separately reviewable.
3. Test both features together on that one VM before merging either into main.
   Use short unrelated tasks and accelerated checkpoint intervals. Check exact
   saved bytes, final capture, failure isolation and resource overhead. Verify
   that hosted search and command-line networking fail while model requests,
   native continuation, Python, compilation, SAT and Lean succeed. Test the
   concurrent CPU/RAM layout. Merge only after this combined Linux validation.
4. Freeze the merged source, shared background packet, correctness procedure,
   comparable partial outcomes and common checking/writeup reserve inside the
   six-hour horizon. Verify provider capacity for up to 18 researcher sessions
   across both VMs and record throttling and native usage coverage.
5. Start fresh isolated campaign state on both VMs, retain hourly evidence and
   operational records for both arms, and validate exact retained versions
   afterward. Scored six-hour runs begin only after both implementation gates.

## Research direction and provisional thesis

The motivating problem is how a research system builds on earlier work as a
mathematical investigation grows. Additional agents can explore more approaches,
but useful collaboration also requires preserving assumptions and evidence,
revisiting claims after criticism, combining compatible results, and allocating
time to unfinished lines of reasoning.

**Working thesis:** ProofGraph improves long-horizon mathematical research by
preserving usable dependencies between findings and directing further effort
toward their unresolved consequences. Together, these mechanisms can increase
checked mathematical progress at a fixed inference allowance and reduce the
time required to reach comparable results.

This is the hypothesis to investigate. Existing runs do not establish it.
The specific contribution under consideration is the coupling of persistent
research state with the allocation of further work. Whether dependency-aware
context, follow-up scheduling, or their interaction provides the strongest
explanation remains an empirical question.

The paper should connect three pieces of evidence:

1. **Mathematical effectiveness:** what checked results the complete system
   reaches under a common time and local resource allocation.
2. **Inference efficiency:** whether an advantage persists when ProofGraph and
   a continuing serial researcher receive the same inference allowance.
3. **Mechanism:** which treatment of accumulated evidence and unfinished work
   changes downstream mathematical outcomes.

Operational cost is measured throughout these experiments. It is not a separate
score for research quality. Cross-problem reuse could extend the central claim
if the same organization makes a discovered result useful for a different task.
Distributed execution could establish that this research state survives changes
of worker and machine. Neither extension is required to define the initial thesis.

### October 16 novelty check

The broad description of persistent graph-based mathematical research is
already occupied. The mechanisms discussed here are useful hypotheses, but
listing them does not establish framework novelty. This check used the primary
papers and public project documentation below, not live comparative runs.

| Related system | Relevant overlap |
| --- | --- |
| [OpenProver, July 2026](https://arxiv.org/html/2607.09217v1) | A planner maintains a whiteboard and repository, delegates parallel work, obtains separate verifier feedback, and supports Lean-checked intermediate results |
| [MATEK public implementation](https://github.com/PhillipKerger/matek-theorem-agent) | Persistent typed mathematical notes and dependencies, adversarial review, resumable research, scheduling in response to findings, and Lean formalization |
| [Ansatz, October 2, 2026](https://arxiv.org/html/2610.02945v1) | Typed exploration memory, dependency-aware retrieval, evidence-based frontier curation, revocation through declared dependencies, and scoped reuse of prior mathematical research |
| [LeanMarathon, June 2026](https://arxiv.org/abs/2606.05400) | Long-horizon formalization with a proof DAG discharged in parallel CI-gated rounds |

Ansatz is a particularly close comparison. Its fact acceptance uses a model
verifier, rather than a proof assistant. Its reported flat-fact-notebook
ablation retains completion on all seven tested tasks. That is evidence about
its reported experiment, not a general conclusion about graphs. The public
[repository evidence notes](https://github.com/uclanlp/continual-graph-memory)
also flag differences between paper versions and archived outcomes, and
answer-route exposure in some component runs. Mathematical claims and reported
component effects have not been independently reproduced in this discussion.

The strongest candidate distinction in the audited ProofGraph implementation
is the execution model: workers propose successor tasks, a deterministic
coordinator admits and schedules them, and those tasks receive explicit
predecessor artifacts and eligible executable checkpoints. Planning therefore
need not pass through one model-based global planner on every step. Durable
distributed execution and the protected follow-up lane support this design.
This is a candidate systems contribution, not an established claim that no
prior framework implements a similar runtime.

A focused contribution would establish when this execution model improves
verified mathematical outcomes, time or inference expenditure, and identify
which interaction between handoffs, joins and scheduling causes the gain.
General distributed-workflow machinery and checkpointing are established
systems ideas. Their integration needs an explicit research-workload benefit.
The current depth-based scheduling rule alone is not yet a strong algorithmic
novelty argument. The research task graph also must not be described as a
machine-checked logical dependency graph.

The planned baselines isolate parallelism and sharing. Establishing a strong
position relative to prior frameworks additionally calls for a direct comparison
with a close system, or its defining coordination policy under a common backend.
A small matched subset can address that question without multiplying the entire
campaign grid. The exact comparison remains to be selected. No mechanism or
experimental allocation is committed by this novelty check.

**External-baseline feasibility:** all three systems above can start from a
mathematical question, explore partial results and seek a proof. Their workflow
differences do not exclude them as baselines. The current recommendation is to
qualify MATEK first: its configurable Codex research loop, graph persistence and
Lean stage align closely with the intended workload. Disable manuscript
generation through configuration while retaining any required formalization.
Its `--research-only` option also disables Lean, so that flag alone does not
implement the proposed Lean-verified comparison.

Ansatz is especially important if graph memory becomes the central contribution.
Its [deployment documentation](https://github.com/uclanlp/continual-graph-memory)
uses Claude Code for the main agent and curator, Codex for workers/verifiers,
and a separately configured strategy consultation. A common-model experiment
needs adaptation across those roles. Its internal model acceptance cannot
substitute for the study's common correctness criterion. Any model work needed
to turn an output into an accepted Lean proof must fit within the same allocation.

OpenProver is a useful planner-led comparison, especially for a claim about
distributed task generation. ProofGraph already has a wrapper pinned to an
earlier OpenProver release, but it is classified as a systems comparison and
is not yet a qualified controlled baseline with identical models and tools.
The existing wrapper therefore reduces integration work without establishing
that every condition already matches.

Keep the four controlled arms for attribution. Add at least one close external
system on a matched problem subset, choosing further comparisons according to
the final thesis and integration cost. Start with fresh project memory, match
starting material and internet policy, include all planning, verification and
nested-agent usage, and apply the same mathematical progress metric. Setup
checks above are documentation/code inspection, not completed live qualification.

## System description

### Research graph and execution

A problem brief starts an adaptive graph of research tasks. Workers propose
successors in response to findings. Supported task kinds include proof
exploration, alternatives, counterexample search, verification, repair,
assumption analysis, literature search, formalization, generalization,
continuation and synthesis. Joins consume results from multiple predecessors.

Each activated node runs a separately leased research campaign through a native
model client. It receives the original problem, its objective, relevant graph
context, predecessor evidence, tool access and remaining allocation. Ordinary
research can use web search, scripts, compilers, Lean and SAT tools. Successor
selection is adaptive rather than a predetermined decomposition of the proof.

The coordinator checks task identities, declared dependencies, duplicate
proposals, admission limits and execution state. Node outputs include structured
research packets, declared artifacts and eligible workspace checkpoints.
Successors can continue an argument or computation from retained evidence and
files. A join receives multiple predecessor results, but this does not imply an
automatic merge of every predecessor filesystem.

**A research dependency is not automatically a logical dependency in a proof.**
The current graph records proposed work and evidence handoffs. Assessing whether
a lemma actually supports a downstream theorem requires checking its statement,
hypotheses and use. Packet acceptance checks structure and provenance. It does
not certify the mathematical assertion inside the packet.

### Scheduling and persistence

The local deadline-driven scheduler maintains a causal lane when eligible
follow-up work is ready. The current classification is a node at depth at least
two or a continuation node. If no such task is active, the scheduler selects
one before returning remaining capacity to ordinary priority order. This is a
concrete heuristic for protecting follow-up work. It is not a learned estimate
of mathematical value or an optimizer of task-specific inference budgets.

Durable journals, content-addressed artifacts and checkpoints preserve research
state. Local campaigns can explore without a fixed node or depth limit within
their allocation. They reserve a terminal phase for consolidation and synthesis.
The current default reserves the last 10 percent of time, capped at one hour.
Resume preserves the original configuration and absolute deadline.

Network campaigns use shared PostgreSQL state, authenticated workers, leases,
completion outboxes and coordinator fencing. They support approved Linux and
macOS worker profiles with explicit checkpoint portability contracts. At the
audited revision, the network scheduler has separate limits of 100 nodes, four
active nodes, eight approved profiles and 24 hours. Local and network execution
should therefore be described with their actual boundaries.

### Validation and present limits

Formal proofs, computational certificates and mathematical arguments require
different checks. A Lean proof can establish its exact formal statement. A SAT
certificate establishes a finite encoding result, with the mathematical
reduction and coverage argument checked separately. General informal claims
need an explicit argument audit. Model critics can help find errors, but model
agreement is not a proof checker.

For results submitted as complete Lean proofs, Lean supplies the correctness
check. Selecting another checker is not a separate research-design question.
The existing deadline agent consolidates evidence, but its current output
explicitly does not certify mathematical correctness. Successful Lean replay
must be attached to a formal result before treating it as verified. See
[deadline consolidation](../../src/proofgraph_research/deadline_synthesis.py)
and the [existing Lean checker](../../src/proofgraph_research/experiment_lean_checker.py).

The current system has continuing serial and adaptive research paths. The
controlled shared-notebook baseline, continuing independent portfolio, complete
usage accounting for the intended experiment, and arbitrary archive branching
are not all ready as qualified experiment presets. The prepared discovery
grader deliberately leaves general mathematical progress unproved automatically.
It cannot supply the paper's mathematical outcome measure by itself.

Source anchors: [architecture](../ARCHITECTURE.md),
[local operation](../RUNNING_PROOFGRAPH.md),
[scheduler](../../src/proofgraph_research/adaptive_runtime.py),
[node execution](../../src/proofgraph_research/adaptive_node_campaign.py), and
[network worker profiles](../platforms/NETWORK_RUNTIME_WORKER_PROFILES.md).

## The two main experiments

Both experiments use the same outcome definitions and retain the same evidence.
They answer different questions about the complete system.

| Experiment | Methods | Fixed allocation | Main comparison |
| --- | --- | --- | --- |
| A | ProofGraph, shared notebook, eight independent researchers, continuing serial researcher | Time horizon T and aggregate local resource ceilings | Checked results reached by T, and time and expenditure to common results |
| B | ProofGraph and continuing serial researcher | Aggregate inference allowance B and the same local resource ceilings | Checked results reached by B, and time required to reach them |

### Common conditions and baseline behavior

Fix the model and reasoning level, starting mathematical material, available
tools, internet policy, aggregate CPU and RAM ceilings, and storage limits.
Keep provider service conditions comparable and record throttling and outages.
The serial researcher can use the full local CPU allowance for its tools. CPU
allocation is aggregate across a method, not multiplied by its worker count.

Use eight researcher slots per parallel method and one for the serial method.
Closed-problem runs have no internet access. Supply the same permitted reference
material locally and keep evaluator solutions and screening certificates out of
researcher workspaces. Open-problem runs allow internet access for every method.

The four methods have the following intended behavior:

| Method | Research behavior | Persistent state |
| --- | --- | --- |
| ProofGraph | Up to eight active researchers with adaptive successors and follow-up scheduling | Dependency-bound packets, artifacts and eligible checkpoints |
| Shared notebook | Eight continuing researchers can read, search, write and coordinate through common notes | Searchable notes and the same supported artifact types, without ProofGraph's automatic dependency selection and causal-lane scheduler |
| Eight independent researchers | Eight continuing researchers explore the same starting problem without sharing discoveries during research | Each retains its own notes, artifacts and continuation state |
| Serial researcher | One continuing researcher can change approach and revisit previous work | Its own persistent notes, artifacts and continuation state |

The notebook baseline should support ordinary explicit planning and task claims
in notes. Preventing it from coordinating would weaken the comparison. Private
scratch space can coexist with a shared artifact store so filesystem races do
not become the treatment.

Eight independent researchers are the direct control for parallel exploration
without communication. A serial researcher has a different search trajectory
and cannot substitute for that control. Comparing ProofGraph with the notebook
then asks whether its organization helps beyond access to shared information.
These full-system comparisons motivate the narrower mechanism tests.

Do not impose an experimental tool-call quota. Record tool usage and charge its
actual resource consumption. Include research, coordination, retries and any
model synthesis within each method's total allowance. A reporting stage cannot
add free mathematical search after cutoff. Post-run validation is accounted for
separately and checks the artifacts that existed at cutoff.

### Proposed baseline implementation

Reuse the same continuing researcher implementation for all three baselines.
These are implementation recommendations, not newly implemented runtime modes.

**Serial:** use the existing `adaptive-stream` adapter with `workers: 1` and
`node_limit: null`. The launcher runs one non-branching session at a time,
restoring its bounded workspace checkpoint and retained outputs on continuation.
It already includes deadline consolidation. This is persistent research across
sessions, not one uninterrupted model conversation. The research loop does not
need replacing. Give its tools access to the full arm CPU allowance and verify
that the selected task's notes and source survive the checkpoint limits.

**Independent researchers:** add a continuing-stream portfolio adapter with a
configurable worker count, initially eight. Reuse the experiment runner's
per-instance launches, but launch `single-stream` with unlimited serial
continuations in each instance. The existing `adaptive-independent` adapter
already accepts N workers but caps each instance at one node, whose duration
is at most 90 minutes. Preserve that adapter for old experiments. Give every
new stream the same starting information and separate session state, workspace,
artifacts and worker identity. Keep discoveries private throughout research and
each stream's shutdown. Collect the verified outputs together for scoring,
without adding a researcher that combines their arguments into a new proof.

**Shared scratch space:** use those same N continuing streams with an additional
persistent read/write directory visible to all workers. Keep each worker's
private `work/` and temporary build files. Put shared notes, code, evidence and
task claims in the common directory. Provide stable worker IDs, ordinary search,
atomic file publication and a small lock/claim helper for shared updates.
Workers can divide tasks, request checks and build on each other's findings.
Their prompt must permit collaboration, replacing the current single-stream
instruction that no other researcher is available. The runner still schedules
one continuation per stream, without selecting graph dependencies or scheduling
adaptive successor nodes.

The common directory needs explicit support in the worker filesystem boundary,
including the Linux mount and command policies or the macOS access policies.
Pointing multiple instances at `--scratch-root` is insufficient: that path holds
separate disposable session directories. Keep the shared directory outside
session cleanup and private checkpoint restore. Retain its history and final
snapshot once per arm so restarts cannot overwrite newer contributions with an
older worker checkpoint.

Common integration work:

- Apply one aggregate CPU/RAM envelope to the whole arm. On Linux, use a parent
  resource slice for all its worker/tool scopes. Per-worker limits alone can
  multiply the method's available resources. Set thread defaults using the
  arm's actual worker count, since eight one-worker launchers otherwise each
  infer that they have the host's full tool capacity.
- For Experiment A, give every arm horizon T. The existing allocation helper
  uses `min(T, worker_time_ms / reserved_slots)`. Make that worker-time ceiling
  nonbinding, or add an explicit fixed-time allocation mode, so eight workers
  do not receive T/8. Worker-slot time is not inference expenditure.
- Reuse the deadline, usage recording and shutdown machinery. All model work
  counts toward the arm's ledger. Experiment B needs enforced aggregate B. The
  native gateway currently requires research networking to be disabled and
  supports Codex profiles only, so open-problem fixed-inference runs need gateway
  integration changes even for the existing serial baseline.
- Qualify the full system at eight workers too. Both the local launcher and
  experiment spec currently reject adaptive worker counts above four. Separate
  one-worker baseline instances do not remove that full-system restriction.

Source anchors: [serial continuation](../../src/proofgraph_research/single_stream.py),
[adapter allocation and commands](../../src/proofgraph_research/experiment_adapters.py),
[instance supervisor](../../src/proofgraph_research/experiment_runner.py),
[worker filesystem boundary](../../src/proofgraph_research/codex_worker.py), and
[experiment constraints](../../src/proofgraph_research/experiment_spec.py).
The October 13 baseline audit ran 13 existing tests across
`test_research_single_stream` and `test_research_experiment_baselines`, all passing.
These check current continuation and allocation behavior, not a live eight-worker
or shared-workspace campaign. Qualification of the proposed additions should
check independent-worker isolation, shared-write visibility and collision handling,
persistence across renewal, and aggregate deadline/resource/budget enforcement.

### Experiment A with fixed time and local resources

Give every method the same horizon T and resource envelope. Inference usage is
measured and allowed to differ. This measures what each method delivers in a
given time on the available local resources, including the benefit of concurrent
model calls. Equal local CPU and RAM do not imply equal provider inference compute.

Compare checked mathematical outcomes at T and trajectories throughout the run.
For an exact result reached by multiple methods, compare its earliest retained
valid argument, wall time, inference expenditure and tool compute. Preserve
failed and interrupted runs with their actual expenditure and cause.

### Experiment B with fixed inference allowance

Give ProofGraph and serial the same total inference allowance B, aggregated
across every model call in the method. Keep the common conditions above and
let elapsed time differ. A generous common operational timeout can stop stuck
runs, but a run stopped by it is a timeout, not one that consumed B.

The proposed accounting unit is model expenditure at a frozen rate schedule,
with raw token categories retained. For the current usage contract:

```text
expenditure = input_rate * (input_tokens - cached_input_tokens)
            + cached_input_rate * cached_input_tokens
            + output_rate * output_tokens
```

Here output tokens already include reasoning output. Cached input and reasoning
output must not be counted twice. Rates and units must be fixed before running,
and any provider-specific billing categories must be represented explicitly.
This measures inference allowance, not hidden provider GPU time. Subscription
quota or a count of model calls is not an equivalent measure.

All calls, including failed attempts and synthesis, need accounting. Missing
usage remains missing. Hard admission must reserve outstanding request ceilings
so concurrent calls cannot spend past the cap. The repository has a gateway
path, but its current disabled-network restriction requires resolving before an
equal-allowance experiment with ordinary research internet access.

This experiment retains speed as an outcome. Equalizing inference does not
discard a faster handoff, more effective tool use or better synchronization.
Report time and tool compute alongside the results at B. Across both experiments,
T always denotes the time horizon and B the inference cap.

## Mathematical outcomes and progress within a run

The comparison unit is an exact mathematical result with its assumptions and
evidence. Useful outcomes can include an improved bound, a proved subcase,
a valid counterexample to a proposed lemma, or a reduction whose remaining
obligations are stated exactly. Their role in the original problem matters.
Generating many small claims does not automatically constitute more progress.

The unresolved measurement question is how much closer these verified results
bring a run to its root target. Lean checks a submitted formal statement but
does not assign a distance to completing another theorem. Remaining proof-goal
counts are not such a distance, since a single remaining goal can contain the
whole hard part. Prefer problem-specific graded outcomes, such as the strongest
proved bound or the largest parameter range covered by a theorem. These compare
mathematical consequences across approaches. A gap in a bound measures the
remaining mathematical gap, not the inference or time still needed to close it.
For targets without a natural graded outcome, identifying meaningful common
intermediate consequences remains part of problem qualification.

For each problem, define a common outcome sheet before scored runs. Prefer a
natural measure such as the strongest proved bound for a fixed statement and
scope. Where appropriate, specify a small set of meaningful mathematical
obligations, with exact acceptance conditions. This defines what would count as
success without assuming the target is reachable within T or B. Agents retain
freedom to discover different approaches and additional results.

Use the following record for each distinct claim produced by any method:

| Field | What to retain |
| --- | --- |
| Statement and scope | Exact quantifiers, assumptions, parameter range and relation to the root problem |
| Evidence | Immutable argument, code, certificate and required predecessor artifacts |
| Validation | Accepted, rejected or unresolved, with the checker or argument audit and remaining gaps |
| Timing and expenditure | First retained version that passes later validation, its timestamp and cumulative usage |
| Mathematical role | Bound improvement, covered case, discharged obligation, refutation, reduction or different result |
| Novelty | Known reproduction, new relative to the starting material, or literature-supported novelty |

Validation can occur later, but it must judge the artifact as it existed at the
recorded time. A proof repaired after cutoff is a later result. Remove method
labels from argument review where practical. Record whether checking was by a
formal kernel, independent executable, or a named mathematical reviewer. Review
by the authors is available only to the extent they can substantiate the proof.
External reviewers are not assumed to be available.

When methods find different lemmas, establish a common mathematical consequence
if possible. Check whether one proves a stronger bound, covers the other's
scope, or discharges more of a specified downstream obligation. If direct
comparison is unavailable, use both as inputs to the same downstream task with
the same continuation procedure and allocation. This compares their usefulness
for that task. It does not produce a universal ranking of lemmas.

Unexpected claims belong in a union of findings reviewed by the same procedure
across methods. Keep these descriptive outcomes separate from the fixed target
denominator. Root resolution and predefined mathematical outcomes support
direct comparison. Short mechanism tasks supply additional common downstream
outcomes when the open root remains unresolved. If every continuation fails,
completion alone has not distinguished the saved states. Use an already defined
intermediate obligation or redesign the task in pilot work.

## What to capture and compare

| Capture during every run | Comparison it enables |
| --- | --- |
| Timestamped versions of claims and evidence | Checked outcomes over the entire run, rather than only half and full checkpoints |
| Complete per-call inference ledger and coverage | Outcomes at B and expenditure to the same result |
| Process CPU time, memory peak, storage and tool activity | Operational cost of producing that result |
| Task proposals, ready times, activation and completion | Follow-up delay, scheduling choices and critical-path analysis |
| Handoff inputs, retrieved artifacts, checkpoints and provenance | Evidence of reuse, missed information and redundant derivation |
| Failures, retries, throttling and human interventions | Separation of mathematical and operational causes |
| Final candidate inventory and validation decisions | Reproducible outcome comparison and corrected historical trajectories |

Plot time and inference expenditure to common checked outcomes. For repeated
tasks, show the observed fraction completed by each checkpoint with its actual
denominator. For small campaign sets, retain individual problem trajectories
and outcomes. A cost comparison is strongest when methods reach the same exact
result or improve the same mathematical quantity.

Packet counts, graph size, search calls and bytes are explanatory diagnostics.
The outcome is the mathematical result or the controlled downstream completion.
There is no proposed scalar research-quality score.

Hourly evidence retention from `feat/hourly-research-checkpoints` is integrated
into mainline. The local runner starts
a passive background exporter, with a configurable one-hour default and an
asynchronous final capture. It retains exact submitted-evidence references and
small saved draft versions, without asking researchers to summarize or stopping
their work. Storage, reads, CPU and capture duration are bounded, with omissions
and skipped captures made explicit. See the
[operational instructions](../RUNNING_PROOFGRAPH.md#passive-hourly-research-checkpoints).
These records support retrospective validation at hourly resolution. Native
retained usage is still incomplete for active or unretained model requests, and
automatic remote-worker snapshot transport remains separate work.

Validation on October 18 used small fixtures and simulated research workers,
without model calls, GPUs or long campaigns. The related runner, proof-package,
deadline and checkpoint suite passed 90 tests with two platform-specific skips.
Additional retention and pacing checks cover draft storage reservations and
reuse of unchanged evidence. A small eight-worker fixture took 0.019 CPU seconds
and roughly 53 KiB of allocated checkpoint storage for its first snapshot. Its
unchanged second snapshot took 0.002 CPU seconds and copied no evidence bytes.
These measurements cover a small fixture, not full-campaign overhead.

## Selecting problems and sizing the study

Select problems with a credible route to completion by ProofGraph within a
practical run allocation, while retaining enough difficulty for the component
ladder to distinguish methods. Root completion makes the comparison clearer.
The desired range lies between a routine task that every method immediately
finishes and a speculative open problem on which every method stalls.
Completion is an empirical expectation to investigate, not a guarantee.
Also retain checkable intermediate results for comparing unfinished runs.

The full mechanism ladder needs relatively hard problems that require sustained
mathematical work from a capable researcher with the available tools. A short
standard argument or a routine solver invocation is a calibration task. Merely
having two proof ingredients does not establish that a problem meaningfully
exercises collaboration, persistent research state or adaptive follow-up.

Before selecting a problem, document the strongest straightforward approach,
the actual mathematical or computational bottleneck, the evidence for difficulty,
and the checkable outcomes available if the root remains unresolved. Use literature,
tool screening and development pilots to establish these facts. Difficulty alone
is insufficient if almost all expenditure would go into one opaque solver call.
The problem should allow reasoning, computation and accumulated findings to
change how subsequent work proceeds. Selection must not depend on observing a
ProofGraph win over the baselines.

Separate execution time for a completed solver from the research needed to
discover its encoding, reductions and correctness argument. Cheap verification
is desirable. A short solver run alone does not establish that the research
task is easy. Candidate recommendations should include minimal mathematical or
computational testing before proposing costly agent comparisons. See the
[October 13 screening results](#october-13-candidate-screening).

Small archived repairs can still isolate a local behavior. The full ladder needs
enough unfinished research to exercise the composition of techniques. Every rung
starts independently from the same problem and state with the same allocation.
Output from one rung is not input to the next.

The prepared Fan–Raspaud, linear arboricity and Tuza briefs are candidates, not
an obligation to run all three. Stahl and Wegner offer historical episodes for
mechanism development. Check each candidate's current literature status before
freezing its starting brief. Prior project exposure must be recorded.

Use short development runs to establish that a task produces usable evidence
and that its checks work. Freeze problem selection and stopping conditions before
the scored comparisons. Select mechanism episodes using stated structural
criteria, such as the first eligible correction followed by unfinished dependent
work, rather than selecting only episodes where ProofGraph later succeeded.

No campaign duration, number of problems or repetition count is committed here.
Choose these after measuring actual model expenditure and episode variability
against the available budget. For planning, one problem in Experiment A requires
four method runs, and one in Experiment B requires two. A crossed mechanism
episode requires four short continuations per repetition. Experiment A's traces
can inform B's cap, but reading A at a token checkpoint is not a replacement for
running methods that know they are operating under B.

## Mechanism experiments and open ideas

The central question is how composing ProofGraph's techniques improves research
and what each addition contributes. A component ladder is the working direction,
with its components and order still to be selected. Dependency-aware context and
follow-up scheduling are candidates within that broader question. The crossed
experiment below is an earlier option for isolating their interaction, rather
than a settled description of the whole mechanism study.

The six additions discussed so far are dependency-aware context, workspace
continuation, adaptive task creation, specialized critique and repair, joins,
and follow-up prioritization. This is an inventory of proposed treatments, not
a ranking of expected improvement. Some overlap and may need to be grouped.
A ladder measures each addition given the preceding components. Removing a
component from the full system answers a different question and is an optional
targeted test, not an automatic second experiment grid.

### What the mechanism section should establish

The main experiments compare complete systems. A mechanism experiment should
change one aspect of how existing work is presented or pursued while keeping
the mathematical starting evidence and available resources comparable. The
outcome should be a checked downstream result, with time and expenditure.
Trace statistics explain that outcome but cannot replace it.

Three candidate explanations fit the thesis:

- Relevant evidence reaches the next researcher with its assumptions intact.
- Corrections and complementary results change what downstream work can finish.
- The scheduler gives that downstream work enough opportunity to run.

The most useful mechanism tests will show where these explanations interact.
For example, prioritizing a repair only helps if the researcher receives the
counterexample and understands which assumption failed.

### Earlier candidate with two crossed treatments

Start from an archived state with usable findings and competing unfinished
work. Run four fresh continuations:

| Variant | Research context | Scheduling |
| --- | --- | --- |
| Flat ordinary | Searchable notes and artifacts | Ordinary ready-task priority |
| Graph ordinary | Dependency-aware context and the same artifacts | Ordinary ready-task priority |
| Flat follow-up | Searchable notes and artifacts | Follow-up lane |
| Graph follow-up | Dependency-aware context and the same artifacts | Follow-up lane |

All variants start with the same mathematical corpus, original brief, pending
tasks, model, tools, aggregate resources and inference allowance. Each also has
the same opportunity to propose later work. Their trajectories can diverge after
the starting point. That divergence is part of the treatment effect.

Flat notes retain statements, assumptions, timestamps, correction text, source
references and files. They have a usable search interface and can infer or write
their own relationships. The graph treatment additionally uses the system's
dependency selection and navigation. It must not receive an extra human-curated
proof outline or hidden mathematical facts.

Execution prerequisites remain enforced in every variant. A coordinator can
retain the scheduling metadata needed for both policies while changing what
workers see. This isolates the context interface from the follow-up policy.
It does not test removal of every graph data structure from the runtime.

Holding scheduling fixed, compare graph versus flat context. Holding context
fixed, compare follow-up versus ordinary scheduling. With enough repeated
episodes, compare whether the effect of follow-up scheduling changes under graph
context. A positive interaction would support the joint mechanism. Independent
benefits would support an additive explanation. A single four-run episode
is a case comparison, not a reliable estimate of interaction under model noise.

**Primary outcome:** completion of the same checked downstream objective within
the allocation. **Cost outcomes:** inference expenditure and elapsed time to its
first retained valid solution. **Explanatory measurements:** ready-to-active
delay, use of relevant evidence, rederivation of existing results, and reliance
on invalidated assumptions.

The current scheduling heuristic uses depth and continuation type, not a
mathematically validated estimate of useful follow-up. The experiment must
record that actual policy. Disabling it for a deadline-driven campaign requires
a separately identified experimental scheduler because the current runtime
binds deadline mode to the causal-lane profile.

### Candidate episodes for the crossed experiment

| Episode | State at the branch point | Common checked outcome | Why it is informative |
| --- | --- | --- | --- |
| Correction and repair | A flawed claim, an available counterexample or criticism, and dependent unfinished work | A valid repaired statement and its correct use in the specified next argument | Tests whether accumulated criticism improves subsequent reasoning |
| Combining branches | Two or more complementary findings with explicit hypotheses and an unfinished join | A common consequence derived with compatible assumptions | Tests whether sharing results becomes mathematical composition |
| Competing follow-up | A useful partial argument and its next task compete with ready exploratory tasks | The downstream obligation completed within the allocation | Tests whether the scheduling rule turns existing work into an outcome |

Choose the objective from the archived mathematical situation before running
the variants. The final global conjecture need not be the episode objective.
A pilot should establish that the task requires substantial work, allows
checkable intermediate results, and exposes the mechanisms being compared.
Success within the allocation is not assumed. Keep pilot episodes separate from
any held-out mechanism evaluation. A short local episode does not by itself
qualify its source problem for evaluating the entire component ladder.

### Additional ideas worth developing

#### Correction propagation through a chain

**Question:** does explicit organization prevent an outdated assumption from
surviving after the correction is available?

Use a claim that was criticized or narrowed, together with later tasks that
could depend on it. Give both graph and notebook variants the original claim,
the same correction, and all supporting artifacts. Ask for the same downstream
result. Vary the number of intervening handoffs or the distance between the
original claim and the task that must use its correction.

Measure valid downstream completion and expenditure, then inspect whether an
invalidated assumption appears in the resulting argument. Count an error only
when a checked dependency violation can be identified. A worker need not follow
the anticipated proof route to succeed.

This tests preservation of meaning across research sessions more directly than
counting graph edges. It is a strong candidate for the core mechanism section.
The current runtime does not establish automatic semantic invalidation of every
descendant claim. A test of an added invalidation feature would be a separate
system change. Initially test whether existing handoffs and repair tasks make
the correction usable.

The retained Wegner criticism and repair history is a development candidate.
Its reported correction of a neighborhood-counting identity offers a concrete
error to check. The exact archived inputs and downstream task still need recovery
and audit before it becomes an experimental episode.

#### Composition of complementary results

**Question:** can the system convert findings from separate branches into a
result that neither branch supplies alone?

Select a join whose inputs address distinct parts of one argument. Compare graph
context with searchable notes containing exactly the same results and files.
Use the same downstream target and scheduling. Check the final argument and
which assumptions are needed to combine the inputs.

Measure completion, time and inference expenditure. A diagnostic comparison
using only one predecessor can test whether access to both improves completion.
That comparison changes the available information, so the causal
test of organization remains graph versus flat with both predecessors present.

This is potentially the clearest connection between parallel discovery and
mathematical collaboration. Feasibility depends on finding a real join with
checkable complementary inputs. Inventing a long artificial proof chain may
exercise the software while saying little about the observed research workload.

#### Growing research history

**Question:** does dependency-aware access remain useful as the archive becomes
larger than a researcher can conveniently read?

Keep the relevant findings and target fixed. Add the same unrelated archived
material to both graph and notebook variants in documented increments. Give
both a realistic retrieval interface. Measure completion, inference spent
reading or reconstructing context, and total expenditure to the valid result.
Record bytes made available and actually retrieved.

This extends a successful repair or join episode without requiring another
long discovery campaign. It tests a scaling explanation for long-horizon value.
Use naturally accumulated history where possible. Synthetic additions should
be labeled as a stress test, and known future answers must never enter the
background corpus.

#### Reuse for a different mathematical problem

**Question:** does the organization of a useful result help a new problem use it?

Choose an audited source lemma and a different mathematical target for which it
may help. Compare the same continuation procedure with original starting
material, with the lemma and its support in flat notes, and with the same content
organized through dependencies. The no-lemma arm measures the value of saved
mathematics. Graph versus flat measures the value of its organization.

Measure target completion and additional expenditure. Record actual mathematical
use in the checked solution, not just a citation or a matching artifact digest.
Report source discovery cost separately, then total cost for the stated number
of target uses. A related formulation of the same target is not automatically
evidence of broad transfer.

This is a useful extension if the main runs yield a suitable lemma. It requires
more mathematical curation than within-run episodes and should not be a required
headline result before such a lemma exists. The current limited library adapters
do not establish a general importer for arbitrary mathematical research state.

#### Worker replacement and transfer across machines

**Question:** can another worker continue useful research from committed state
without reconstructing the work from scratch?

Use a checked predecessor artifact followed by a real continuation. Compare a
healthy run with a run that loses a worker after the predecessor commits, under
the same aggregate worker, CPU and memory limits. Transfer the successor to a
second qualified host. Both graph and shared-notebook systems need durable
storage and recovery support if comparing their relative robustness.

Measure lost work, transfer and recovery delay, recomputation, and time to the
same checked next result. Deterministic replay can isolate transport correctness
before a live mathematical continuation. Without a notebook comparison, this
establishes ProofGraph's operational capability, not a unique graph advantage.
It belongs in the core only if portable accumulated research becomes central
to the thesis. Mixed operating systems introduce additional qualification work.

#### Task specialization and adaptive budgets

Specialized critic, repair and formalization instructions are worth testing if
traces show a specific bottleneck they address. A meaningful ablation changes
the work instructions or available actions while holding context and allocation
fixed. Renaming a node type does not isolate a mechanism.

Adaptive per-task budgets would need a concrete policy and a competing fixed
allocation policy. The current presence of budget hints does not establish such
a system. Protecting follow-up scheduling is the implemented mechanism closest
to this idea. Neither feature is currently a preferred standalone paper claim.

### Branching from the main experiments

The main experiments can provide archived states for mechanism tests. These are
new, short experiments with their own identities and allocations, rather than
extensions that change the original campaign results.

1. Preserve the original archive and choose a branch point using a stated
   eligibility rule. Record its source run and timestamp.
2. Export only information committed by that point: the brief, packets,
   artifacts, eligible checkpoints, task state and prerequisite metadata.
3. Define the common downstream objective and its checker. An eventual archived
   solution may help the evaluator validate the task, but it is not branch input.
4. Build the graph and flat presentations from the same source corpus. Keep a
   manifest mapping source artifacts to each treatment and account for any
   automatic context-construction work.
5. Start fresh continuation identities with the selected policies and equal
   additional allocation. Collect the same event and usage records as in the
   main experiments.
6. Validate candidates from each branch at cutoff. Charge all branch work,
   including rebuilding context or structure, to its allocation.

Fork only after in-flight work has a defined disposition. For a first version,
prefer a point at which the needed predecessors are committed and the compared
tasks are pending. Copying a live database with unfinished leases is not a clean
experimental starting state.

The current resume command preserves configuration and deadline. It cannot
serve as an arbitrary policy-changing fork. A fresh episode exporter and runner
are needed. A context-only episode can start from an exported input bundle.
The crossed scheduling test also needs pending-queue reconstruction and support
for the alternate scheduling profile.

Archive origin affects interpretation. An episode from ProofGraph tests behavior
conditional on a state ProofGraph produced. Include eligible notebook or serial
states where comparable material exists, or state that narrower scope. The main
experiments remain responsible for testing which systems reach useful states
from the original problem.

### What to decide next

First identify hard problems and document their bottlenecks and outcome checks.
Existing repair and join archives are one source, but selection also includes
new problems. The small examples discussed so far are not a qualified shortlist
for the full ladder. In particular, the exact 22-word length-12 coding problem
belongs in calibration. The Ramsey and length-17 code examples need evidence
of suitable research difficulty before being considered for the main study.

For the ladder, select its starting baseline, component order and exact behavior
changed at each rung. Decide whether the ladder starts from the original problem
or a common archived state. Starting from the problem measures discovery and
completion together. An archived state isolates how methods use accumulated work
and needs a common downstream objective. The ladder's allocation remains open:
fixed time compares outcomes by a deadline, while fixed inference allowance
compares outcomes at equal model expenditure. Either can use original-problem
starts or archived continuations. Focused repair, composition or interaction tests remain
optional additions when a specific result needs explaining.

Open questions for the next discussion:

- When flat shared notes fail, is the cause finding evidence, interpreting its
  current assumptions, or allocating work after finding it?
- Do real joins require mathematical composition, or mostly produce summaries?
- Does the current depth-based causal lane identify the follow-ups that matter?
- Which useful properties come from a graph, and which come from any competent
  persistent notebook with retrieval and explicit task tracking?
- Which episodes yield a comparable mathematical outcome without requiring a
  solution to the entire open conjecture?

## Paper organization

The working paper sequence is:

1. The difficulty of accumulating mathematical work across many agent sessions.
2. ProofGraph's research state, task lifecycle and scheduling design.
3. Shared mathematical outcome definitions and resource accounting.
4. Experiment A's practical outcomes and Experiment B's inference efficiency.
5. Controlled mechanisms explaining the observed behavior.
6. A mathematical case study and, if supported, transfer or distributed execution.

Candidate contributions are the system design, the comparative evidence, and
an explanation of when accumulated research becomes useful for later work.
These contributions and their ordering should change as the mechanism design
and results become clearer. Novelty relative to prior systems needs its own
related-work analysis.

## Research progress

Current evidence, decisions and implementation status are recorded below. Add
short dated entries as the research develops, and update the relevant sections
above so this remains one working account of the plan.

### Current evidence and repository state

The repository audit used main at
`59fb13679e1f84cb74ed2918e9d5fa60148ee80d`, dated October 8. It was fast-forwarded
from `f44fd64` during this discussion. The most recent inspected local Claude
and Codex sessions extended through October 3. Later collaborator work is
represented by the repository changes and dated reports.

| Evidence | What it establishes | What remains open |
| --- | --- | --- |
| [October 6 Stahl and Wegner review](BATCH_REVIEW_2026_10_06.md) | Substantive partial arguments, finite evidence and criticism/repair episodes, alongside operational failures | Neither root was certified. Unequal effective runs do not establish adaptive superiority |
| [October 6 qualification](../../benchmarks/general_discovery_2026_10_06/QUALIFICATION.md) | Successful bounded Astra/xhigh serial and adaptive lifecycles on elementary known-answer tasks | Long discovery performance and qualification on the eventual execution host |
| [Prepared discovery suite](../../benchmarks/general_discovery_2026_10_06/README.md) | Executable candidate plans for Fan–Raspaud, linear arboricity and Tuza | Current mathematical outcomes from the proposed 30-hour deployment |
| Targeted local tests in this discussion | 49 tests executed, 48 passed and one skipped across discovery, reliability, serial continuation, deadline and process handling | Full-suite validation and live experiment qualification were outside this check |

The prepared October 8 Vultr comparison gives control eight vCPUs and adaptive
twenty, with 48 GiB aggregate RAM per arm. It is an explicitly unequal-CPU
systems comparison. It is not Experiment A's equal-resource four-method design.
The latest 30-hour raw archives were not located during the audit, so their
completion and mathematical results remain unconfirmed in these notes.

Existing evidence does not yet support the working superiority thesis. The
Stahl comparison reached roughly comparable candidate conclusions through
different reductions. Wegner showed broader adaptive exploration and a more
focused serial argument. The retained report documents substantial differences
in duration and failure modes. These runs can supply development episodes and
engineering lessons without being treated as clean main-experiment results.

### Decisions carried forward from the discussion

| Decision | Current position |
| --- | --- |
| Main experiments | Keep both fixed time/resources across four methods and fixed inference allowance for ProofGraph versus serial |
| Workers | Eight researcher slots per parallel method, one continuing researcher for serial, with equal aggregate local resource ceilings |
| Closed problems | No internet access. Provide common local starting material and exclude evaluator solutions from researcher workspaces |
| Open problems | Internet access allowed for every method |
| Mathematical outcome | Exact checked results and common downstream consequences, with statement, scope and evidence |
| Cost | Measure wall time, all model expenditure and tool resources. No experimental cap on tool-call count |
| Progress over time | Retain every committed candidate version and its expenditure, rather than only half and full checkpoints |
| Mechanism direction | Evaluate composition and the contribution of components through a ladder. Components, order and targeted interaction tests remain open |
| Problem difficulty | Seek likely completion by ProofGraph within a practical allocation, with enough research difficulty for informative ladder comparisons. Measure discovery work separately from solver execution |
| Thesis status | Provisional. Mechanism selection, paper organization and contributions remain open |
| Study size | No fixed duration, problem count or mandatory repetition count has been accepted |
| Supporting features | Reuse, distributed execution, specialization and budget adaptation need a specific causal role before becoming paper claims |

### Remaining experiment decisions

The current primary decisions are problem selection and count, time horizon T,
inference allowance B, mathematical metrics, and the ladder's problem,
components and allocation. Beyond those, settle:

- **Total study budget and repetitions:** the money and elapsed time available
  for pilots, main experiments and the ladder, then how to divide runs between
  distinct problems and repeated starts. Use pilot variability to inform that
  split. No mandatory repetition count has been chosen.
- **Ladder construction:** its initial baseline, component order and precise
  change at each rung, plus original-problem starts versus archived continuations.
  Every rung starts independently from the same selected input.
- **Baseline implementation:** how notebook workers coordinate, how independent
  streams continue, and how each method produces a final answer within its
  allowance. The four comparison methods themselves are already selected.
- **Pilot boundary:** what evidence qualifies a candidate for the scored study,
  and when its brief, input material and acceptance conditions are frozen.
  Discovery difficulty must be measured with the intended agents, rather than
  inferred from the runtime of a solver developed during screening.

Choose the actual model/version, reasoning setting and tool environment when
preparing the run configuration. Matching these across methods is already part
of the design. For Lean-verified outcomes, correctness checking is already
specified. The outstanding research decision is the problem-specific metric
for progress toward the full solution, included in mathematical metrics above.

### Implementation needed before scored experiments

| Work | Why it is needed | Current status |
| --- | --- | --- |
| Shared-notebook arm | Strong comparison against collaborative agents sharing searchable notes and artifacts | Baseline behavior specified in the plan, qualified preset still needed |
| Continuing independent portfolio | Isolate parallel exploration without communication | Eight continuing streams and aggregation need qualification beyond the existing one-node adapters |
| Eight-worker execution | Run the selected parallel arms at the agreed concurrency | The local launcher and experiment spec reject adaptive worker counts above four, and the audited network configuration has four active slots. Configure and qualify eight-worker execution before scored runs |
| Complete usage ledger and admission | Enforce B across calls, retries, workers and synthesis | Retained native observations are partial. Gateway restrictions need resolution for the intended tool/network policy |
| Mathematical outcome records | Compare exact results and their first valid retained versions | Requires claim inventory, evidence audit and timestamp/usage binding |
| Episode exporter and fresh runner | Reuse archived states under different experimental treatments | General policy-changing fork is not provided by resume |
| Alternate scheduling profile | Cross follow-up policy with graph versus flat context | Current deadline mode requires the causal lane |
| Archive inventory | Identify actual completed campaigns and viable mechanism episodes | Latest 30-hour raw archives still need locating |

The existing metrics schema includes token categories, model calls, tools,
CPU/GPU time, cost and human interventions. Presence of a field is not evidence
that every run populates it completely. See
[metrics implementation](../../src/proofgraph_research/experiment_metrics.py)
and [experiment harness](../PROOF_EXPERIMENTS.md).

### Next work

1. Identify hard candidate problems, including new problems, and assess their
   actual bottlenecks, checkable outcomes and likely tool-only shortcuts.
2. Locate and inventory the recent campaign archives. Record source revisions,
   actual allocations, termination causes and retained mathematical outputs.
3. Audit candidate repair and join episodes. Identify a specific downstream
   objective, its checker, the pre-objective archive state and required files.
4. Select the ladder components and order, then decide whether any targeted
   interaction or removal tests are needed.
5. Choose problems and allocations for the two main experiments using the
   outcome checks and measured pilot costs.
6. Implement and qualify only the baseline, instrumentation and branching work
   needed for the selected design.

### October 12 research notes established

Established the research notes from the discussion and audited repository,
then consolidated them into this single working document. The starting thesis
links preservation of useful research dependencies with the allocation of
follow-up effort. Both main experiments are retained. Correction propagation
and composition of complementary results are candidate mechanism tests.

No new scored campaigns or mechanism experiments were run for this update.
Keep this document in Git so research updates can be shared with collaborators.
Revise the relevant sections as decisions change and add short dated entries
here for new evidence or changes of direction. A brainstormed option becomes
part of the intended study when the discussion selects it.

### October 12 difficulty requirement clarified

The full ladder should use relatively hard mathematical problems. The previously
suggested small tasks do not yet establish the required difficulty or opportunity
for useful composition. Calibration and focused local tests remain useful for
checking the machinery. Problem selection now explicitly requires evidence of
a substantive research bottleneck, a meaningful outcome comparison, and scope
for accumulated work to affect later reasoning. No flagship problem has been
selected or qualified yet.

### October 13 candidate screening

The user clarified that the target should be likely solvable by ProofGraph,
while leaving enough work for component additions to affect completion time,
inference expenditure or completion within the allocation. This investigation
implemented computational screens for the three proposed candidates. It did
not launch paid campaigns or compare research agents. CPU times below exclude
the assistant's research and implementation work.

Evidence, witnesses and hashes are in
[the screening artifacts](../../benchmarks/research_screen_2026_10_13/manifest.json).
Scripts are in [tools/research_screen](../../tools/research_screen).
Runs used Python 3.14.7 on an Apple M2 Ultra, with Z3 4.15.4 for the finite
linear-arboricity instances. These are executable mathematical checks, not
proof-assistant formalizations.

| Candidate | Observed result | Decision under the clarified objective |
| --- | --- | --- |
| Tuza with an eight-vertex clique and at most three active neighborhood types | A complete finite certificate was generated and independently checked. A truncation argument covers arbitrary multiplicities | Best candidate for a short development comparison because reachability is established. Agent discovery difficulty and the useful time horizon remain unmeasured |
| Degree-seven linear arboricity at lenient treewidth three | All sampled graphs and a complete dense-leaf boundary screen were easy to solve. No full-class proof was obtained | Retain as a research direction. The full theorem is not qualified as a likely-completing ladder task |
| A four-regular graph of girth nine with fewer than 270 vertices | Published witnesses were checked. Tiny excisions and nearby cyclic lifts produced no improvement | Deprioritize for the ladder. The screen supplies neither a successful improvement route nor a useful scale of comparable outcomes short of a construction |

#### Tuza: complete certificate for the proposed extension

The [August preprint](https://www.preprints.org/manuscript/202608.1304)
provides the two-type result and multiplicity reduction. Its certificate archive
was not located. The screen generated new witnesses rather than claiming to
reproduce that archive.

The initial screen considered every canonical triple of distinct neighborhoods
of size at least two on eight clique vertices, using sixteen selected
multiplicity triples. All 13,952 cases passed on the first randomized greedy
packing attempt, in 10.39 CPU seconds. Covers came from elementary cut
constructions, including the option to take all 28 clique edges.

The stronger screen covered every multiplicity from zero through 28. Zero
multiplicities include fewer than three active types. It produced 26,415
certified boxes across 872 neighborhood families, covering 21,267,208
family/multiplicity triples. The count includes symmetry and zero-multiplicity
redundancies. Generation took 35.64 CPU seconds. A separate verifier accepted
the certificate in 8.39 wall seconds.

The finite proof has three parts:

1. Each clique vertex has one of eight membership signatures in the three
   neighborhoods. Enumerating their cell counts and identifying permutations
   of the three types gives the 872 families. Fewer types can be padded with
   unused distinct types of multiplicity zero.
2. Each box contains a packing checked at its lower corner and a cover checked
   at its upper corner. If `cover(high) <= 2 * packing(low)`, monotonicity under
   adding independent-side vertices proves the desired inequality throughout
   the box. The verifier checks triangle coverage, packing disjointness, box
   bounds, nonoverlap, total volume and completeness of neighborhood families.
   It independently enumerates membership-signature multisets instead of
   importing the generator's enumeration.
3. Multiplicities above 28 can be truncated. Every packed triangle consumes a
   clique edge, so no packing uses more than 28 copies of any type. Deleting
   all clique edges gives a cover of size 28. A cheaper cover of the truncated
   graph must cover every clique edge inside a saturated neighborhood.
   Otherwise each of its 28 copies would require a distinct spoke in the
   cover. That cheaper cover therefore extends to further copies. If the
   minimum is 28, the clique-edge cover applies at every multiplicity.
   Both optimum quantities are therefore preserved by truncation.

Together these establish the specified extension within the executable trust
base. Literature novelty has not been established. The unrestricted
split-graph conjecture is a different target. Empty-cover, overlapping-box and
missing-family corruptions were tested and rejected by the verifier. See the
[verification report](../../benchmarks/research_screen_2026_10_13/tuza_verification.json).

The proposed development objective can now be the entire three-type theorem.
The work includes a complete case description, reusable cover/packing
constructions, multiplicity-space reduction and a checked final argument.
Those steps make composition plausible. This screen does not establish that
they require multiple researchers or that ProofGraph helps. Fast certificate
execution rules out treating enumeration time as the research bottleneck.
It does not measure how quickly an agent discovers the approach.

Give methods the same starting paper and tools. Keep this investigation's
solution outside their research checkouts and available to validation. A
serial development run followed by a full-system run would measure whether
there is enough discovery work for a useful ladder. No run duration or
campaign expenditure has been committed. Do not select or tune the task on
whether ProofGraph happens to win that comparison.

#### Linear arboricity: reachable subcases, unresolved full target

The [2026 paper](https://doi.org/10.1016/j.dam.2026.02.025) explicitly leaves
degree seven at lenient treewidth three unresolved. Its accessible
introduction, proof excerpt and conclusion were inspected. A complete public
copy of the proof was not obtained. These screens test independently specified
approaches, not an identified missing lemma from that paper.

The first screen generated 18 graphs on 12, 24 and 48 vertices using paths of
disjoint three-vertex bags. Random edge deletions varied their structure while
preserving a K6 and a degree-seven vertex. Their lenient width is at most three
by construction. The K6 puts them outside ordinary treewidth four. This is a
restricted family, not a representative sample of the whole conjectured class.

A SAT encoding enforces four colors and degree at most two in each color,
adding cycle exclusions as needed. A separate union-find check accepted every
returned coloring. Full coloring took 0.014 to 0.087 seconds per instance.
For previously colored graphs with one missing edge, eleven extended without
changing an old edge, six needed one change and one needed two. The lower
bounds on changes are Z3 UNSAT reports, not external proof certificates.
These local repairs are too small to stand in for the full research problem.

The second screen tested a universal extension rule: attach a new triangle
and join each of its vertices to all three boundary vertices while preserving
the existing four linear forests. Each boundary vertex starts with total color
degree four. There are 80 degree patterns modulo color and boundary
permutations, giving 3,114 compatible monochromatic connectivity states.
Every state had a checked extension, in 0.28 CPU seconds total. None required
backtracking beyond the twelve edge assignments.

Connectivity is included, so the screen detects cycles formed by joining
existing paths. Each existing monochromatic component is represented by its
boundary membership. A component meeting all three boundary vertices must have
an internal boundary vertex of color degree two. Lower total degrees can be
padded to four using colored pendant edges, then restricted back after
extension. This justifies the particular dense-leaf reduction. Other
attachment patterns and overlapping bags remain outside the result.

This supplies a reachable local result and a checker. It does not establish
that the full degree-seven theorem will probably finish within our allocation.
The missing step is a useful structural reduction or harder universal
extension that links these local results to the whole class.

#### Cages: narrow construction routes screened

The [construction study](https://arxiv.org/pdf/2511.07247) reports roughly five
CPU-years across its results, without isolating this case's cost. The screen
downloaded both 270-vertex graphs from
[House of Graphs](https://houseofgraphs.org/data/cages/k4_g9_n270.g6), checked
their 540 edges, degree four and girth nine, and inspected the authors' code.
The source revision and data hashes are retained in the manifest.

Across both graphs, every one-vertex deletion and every adjacent-pair deletion
was tested with every perfect matching that could restore the deficient
vertices to degree four. All 17,820 matchings failed the necessary distance
condition for girth nine. As a positive control, the same checker accepted all
three reconnections after deleting a vertex from the published 320-vertex
girth-ten graph.

The cyclic construction in Figure 4(d) was reconstructed and its degree and
girth reproduced. For cyclic group orders 27 through 44, every one-coordinate
change to its projected seven voltage parameters was tested. Of 4,365 distinct
assignments, 3,619 gave simple four-regular graphs. None had girth at least
nine. Both screens together took 0.86 CPU seconds. They exclude only these
explicitly enumerated construction neighborhoods. They do not estimate the
cost of a broader search or prove nonexistence.

The original target's outcome remains a smaller valid graph. Near-miss counts
would not substitute for that result. With no successful construction route
from these tests, this is a poorer fit than Tuza for a study intended to obtain
completed solutions.

#### Reproduction

From the repository root, use Python with the Z3 4.15.4 bindings for the linear
screens. Tuza and cages require only the standard library. Write fresh results
outside the retained evidence directory:

```bash
python3 tools/research_screen/tuza.py --output /tmp/proofgraph-screen-replay
python3 tools/research_screen/tuza.py --boxes --trials 8 --output /tmp/proofgraph-screen-replay
python3 tools/research_screen/verify_tuza.py /tmp/proofgraph-screen-replay/tuza_boxes.jsonl.gz
python3 tools/research_screen/linear_arboricity.py --output /tmp/proofgraph-screen-replay
python3 tools/research_screen/linear_boundary.py --output /tmp/proofgraph-screen-replay
python3 tools/research_screen/cages.py --source benchmarks/research_screen_2026_10_13 --output /tmp/proofgraph-screen-replay
```

Seeds are fixed. Solver versions and hardware can change times and satisfying
assignments. Certificates can be checked without repeating the search. Gzip
includes a creation timestamp, so the compressed-file hash is not a canonical
content digest for regenerated certificates.

### October 18 FrontierMath Tier 4 access search

A deeper public-source search found no additional authenticated, complete Tier 4
statement beyond the two official samples. The
[current benchmark description](https://epoch.ai/benchmarks/frontiermath-tier-4-v2)
specifies 43 problems including two public samples. The sample page still
describes the older 50-problem version. Search covered author reports and blogs,
evaluation papers, symposium materials, public GitHub repositories and raw
Hugging Face files, plus correction and withdrawal announcements.

- [Bartosz Naskręcki's seven-page report](https://bnaskrecki.faculty.wmi.amu.edu.pl/epoch/summary-anonym.pdf)
  describes eleven attempts at his Tier 4 arithmetic-algebraic-geometry problem.
  It reports one correct answer and identifies seven conceptual solution stages,
  ending in a symmetry-based cancellation. The statement and specific techniques
  are deliberately anonymized, so it cannot supply a runnable research task.
- [The public benchmark package](https://github.com/AnyEvalOrg/eval-frontiermath-public)
  contains twelve statements, exactly two in Tier 4. Its raw data and manifest
  were inspected. The
  [Opus evaluation archive](https://github.com/tadamcz/opus-4-6-frontiermath-public)
  has the ten older public core problems, not additional Tier 4 statements.
- [A third-party FrontierMath-named upload](https://huggingface.co/datasets/allura-forge/mimo-v2.5-pro-distill-frontiermath)
  contains 89 unique user prompts and model responses. Both raw JSONL files were
  downloaded and parsed. There is no dataset card or Tier 4 attribution. Prompts
  include proof/disproof questions and physics questions, with no official
  problem identifiers or tier metadata. Its name does not establish that it
  contains any of the private Tier 4 set.
- The [AI co-mathematician paper, section 6.2](https://arxiv.org/html/2605.06651v1)
  documents a useful access precedent: Epoch ran private Tier 4 problems through
  the system's UI without revealing questions or project workspaces to the
  developers. Asking for an evaluator-operated ProofGraph run is therefore a
  concrete route to investigate. The published contact is `math_evals@epoch.ai`
  on the [benchmark about page](https://epoch.ai/frontiermath/tiers-1-4/about).

The linked official Inspect log could not be retrieved in this session, returning
HTTP 405. No claim about its full contents is made. This search neither acquired
private access nor qualified FrontierMath as the experiment workload.
