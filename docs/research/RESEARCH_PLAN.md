# ProofGraph working research document

Updated October 12, 2026. This is the current working direction for the paper,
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
- [System description](#system-description)
- [The two main experiments](#the-two-main-experiments)
- [Mathematical outcomes and progress within a run](#mathematical-outcomes-and-progress-within-a-run)
- [What to capture and compare](#what-to-capture-and-compare)
- [Selecting problems and sizing the study](#selecting-problems-and-sizing-the-study)
- [Mechanism experiments and open ideas](#mechanism-experiments-and-open-ideas)
- [Paper organization](#paper-organization)
- [Research progress](#research-progress)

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
| A | ProofGraph, shared notebook, four independent researchers, continuing serial researcher | Time horizon T and aggregate local resource ceilings | Checked results reached by T, and time and expenditure to common results |
| B | ProofGraph and continuing serial researcher | Aggregate inference allowance B and the same local resource ceilings | Checked results reached by B, and time required to reach them |

### Common conditions and baseline behavior

Fix the model and reasoning level, starting mathematical material, available
tools, internet policy, aggregate CPU and RAM ceilings, and storage limits.
Keep provider service conditions comparable and record throttling and outages.
The serial researcher can use the full local CPU allowance for its tools. CPU
allocation is aggregate across a method, not multiplied by its worker count.

The four methods have the following intended behavior:

| Method | Research behavior | Persistent state |
| --- | --- | --- |
| ProofGraph | Up to four active researchers with adaptive successors and follow-up scheduling | Dependency-bound packets, artifacts and eligible checkpoints |
| Shared notebook | Four continuing researchers can read, search, write and coordinate through common notes | Searchable notes and the same supported artifact types, without ProofGraph's automatic dependency selection and causal-lane scheduler |
| Four independent researchers | Four continuing researchers explore the same starting problem without sharing discoveries during research | Each retains its own notes, artifacts and continuation state |
| Serial researcher | One continuing researcher can change approach and revisit previous work | Its own persistent notes, artifacts and continuation state |

The notebook baseline should support ordinary explicit planning and task claims
in notes. Preventing it from coordinating would weaken the comparison. Private
scratch space can coexist with a shared artifact store so filesystem races do
not become the treatment.

Four independent researchers are the direct control for parallel exploration
without communication. A serial researcher has a different search trajectory
and cannot substitute for that control. Comparing ProofGraph with the notebook
then asks whether its organization helps beyond access to shared information.
These full-system comparisons motivate the narrower mechanism tests.

Do not impose an experimental tool-call quota. Record tool usage and charge its
actual resource consumption. Include research, coordination, retries and any
model synthesis within each method's total allowance. A reporting stage cannot
add free mathematical search after cutoff. Post-run validation is accounted for
separately and checks the artifacts that existed at cutoff.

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

## Selecting problems and sizing the study

Select problems for meaningful open questions, checkable intermediate results,
plausible computational or deductive access, and opportunities to build on prior
work. Do not require a forecast that the root will be solved within a few hours.
Do require a plan for checking partial results and comparing them across methods.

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

Then decide whether to cross context and scheduling, use focused repair and
composition experiments, or combine these designs. The crossed study is attractive
when queue competition is central and state reconstruction is practical. Focused
episodes may be stronger when semantic correctness is the main observed failure.
A history-size stress test can extend either choice. Cross-problem reuse and
distributed execution remain possible extensions.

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
| Mathematical outcome | Exact checked results and common downstream consequences, with statement, scope and evidence |
| Cost | Measure wall time, all model expenditure and tool resources. No experimental cap on tool-call count |
| Progress over time | Retain every committed candidate version and its expenditure, rather than only half and full checkpoints |
| Mechanism direction | Evaluate composition and the contribution of components through a ladder. Components, order and targeted interaction tests remain open |
| Problem difficulty | Use relatively hard problems requiring sustained research for the full ladder. Small solved examples are calibration candidates |
| Thesis status | Provisional. Mechanism selection, paper organization and contributions remain open |
| Study size | No fixed duration, problem count or mandatory repetition count has been accepted |
| Supporting features | Reuse, distributed execution, specialization and budget adaptation need a specific causal role before becoming paper claims |

### Implementation needed before scored experiments

| Work | Why it is needed | Current status |
| --- | --- | --- |
| Shared-notebook arm | Strong comparison against collaborative agents sharing searchable notes and artifacts | Baseline behavior specified in the plan, qualified preset still needed |
| Continuing independent portfolio | Isolate parallel exploration without communication | Four continuing streams and aggregation need qualification beyond the existing one-node adapters |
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
