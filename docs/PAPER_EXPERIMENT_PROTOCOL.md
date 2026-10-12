# ProofGraph paper experiment protocol

For the current evolving paper direction, use the
[working research document](research/RESEARCH_PLAN.md), including its mechanism
ideas and dated progress. This earlier proposal is retained as a reference.
Its run counts and full scope are not commitments for the current study.

Proposed broader research design, initially drafted 2026-09-14. This is not a
qualified executable protocol or the preregistration for the first
[24-hour Stahl case study](../benchmarks/stahl_k4_2026_10_03/README.md).
The hard-budget, multi-family controlled study below requires separate
qualification before scored evaluation. Earlier solved cubic development
instances are not held-out evidence for its discovery claim.

The [October 6 prospective discovery selection](research/PROBLEM_TOURNAMENT_2026_10_GENERAL.md#2026-10-06-follow-up-the-next-discovery-benchmarks)
specifies the next general conjectures and a smaller wall-clock case-study design.
It does not replace the fixed-model-budget claims below. Truncated Stahl/Wegner
trials are development evidence, not clean successes for this protocol; follow the
[new qualification gate](PROOF_EXPERIMENTS.md#2026-10-06-long-run-reliability-changes)
before freezing their successors.

The primary question is whether structured, checked research memory and adaptive
coordination increase exact proof completion under a fixed total model budget.
A separate prospective case study asks whether the system helps extend a real
mathematical frontier. One new lemma would be valuable evidence of discovery;
it would not by itself establish a general advantage over other agent systems.

## 1. Claims and comparison units

Preregister these claims before held-out evaluation:

1. At equal aggregate model budgets, full ProofGraph completes more frozen proof
   obligations than a strong single agent, independent search, and a shared
   notebook system. The primary contrast is full ProofGraph versus the shared
   notebook; the other contrasts identify the value of parallel search.
2. A verified library from an earlier discovery phase improves success or
   reduces model expenditure on different downstream statements. Report the
   discovery expense as well as the downstream expense.
3. On a prospectively selected live frontier, the system produces at least one
   exact independently checked result that advances the selected campaign.
   Mathematical novelty requires a separate literature and expert assessment.

The statistical unit is a task family from a frozen research snapshot, with
exact obligations nested within it. Agent calls, nodes, generated subgoals, and
multiple executions of the same obligation are not independent test problems.

## 2. Task selection and information boundary

Use two cohorts rather than pretending that one open problem supplies enough
independent evidence for a general systems claim.

* Controlled evaluation: proposed initial matrix of 30 exact obligations from
  at least 10 distinct task families, three stochastic repetitions, four main
  arms, and three model-budget levels. This is 1,080 runs. Treat these numbers
  as a planning matrix, not a guarantee of statistical power. Before finalizing
  it, use separate development tasks and a declared meaningful effect size to
  estimate the needed number of independent families. If fewer families are
  available, narrow the claimed scope and retain the wider uncertainty.
* Prospective frontier study: one or two unresolved obligations selected from
  the collaborator's current run by mathematical relevance and checkability,
  before seeing outcomes from the evaluation methods. Publish successes,
  unsuccessful branches, limitations, and all intervention records.

Previously solved obligations can be used in the controlled cohort when the
starting snapshot predates their solution and their later proofs are withheld.
Label these as retrospective completion tasks. They support an efficiency
comparison but do not count as new mathematical results or establish absence of
model-training contamination. Keep related theorem variants, shared reductions,
and near-duplicate instances in the same family. Use separate development
families for prompts, resource ceilings, and budget calibration.

Freeze the exact statement, allowed assumptions, Lean/tool versions, source
files, literature cut-off, earlier proofs, partial code, and failed approaches
available at the starting point. Check dependency closure: a supplied theorem
must not already entail the target through a hidden import or circular lemma.
All arms receive the same initial mathematical information, including readable
provenance and status facts. Each repetition starts clean; there is no accidental
memory transfer between arms or tasks outside the declared transfer experiment.
Research-command networking is disabled. This fixes supplied information, not
model training data or the provider's remote state.

A candidate is eligible only after an independent reviewer has checked the
formal statement against the intended mathematics and specified executable
acceptance criteria. An unresolved statement may be false. If refutation is an
allowed outcome, preregister and independently verify its certificate format;
otherwise report it separately from proof success. Never weaken hypotheses or
change the target during a scored run.

The latest committed Tuza degree-eight package contains a launch brief, not
its resulting frontier. The live run/archive location is still needed before
selecting the prospective obligation. No claim is made that a particular Tuza
or Hajos lemma is still unresolved in that inaccessible state.

## 3. Main arms

All first-party arms use gpt-6-astra with xhigh reasoning, the same native model
client, search tools, Lean feedback, initial files, and per-call constraints.

| Arm | Capability | Purpose |
| --- | --- | --- |
| Strong single agent | One active model trajectory; durable files, self-critique, summarization, and continuation/restarts within budget | Tests whether orchestration beats spending the allowance on one capable agent |
| Independent portfolio | Up to four agents with private workspaces; common total budget and fixed fair allocation/restart policy; no exchange of newly generated work | Measures parallel search without sharing |
| Shared notebook | Up to four agents and a coordinating role, a shared artifact store and searchable chronological notebook; can write their own summaries/indexes | Controls for coordination, communication, and durable files |
| Full ProofGraph | Up to four agents with adaptive branching, dependency-aware context, checked claim state, and reuse through the research graph | Tests the complete system |

The single-agent baseline must not be the existing one-node preset if that
preset stops at a node ceiling before consuming a comparable useful allowance.
Likewise, an independent agent finishing early may start another private attempt
under its prespecified allocation. All retries are charged.

The shared notebook receives the same initial artifacts and readable provenance.
Use the same role prompts and tools wherever applicable. It may reconstruct useful
relationships itself; do not forbid reasonable baseline behavior merely because
it resembles ProofGraph. Give each baseline the same development-tuning budget.
Full versus notebook measures the specified structured-memory/context-selection
bundle, not a claim that the graph data structure alone causes every gain.

Add a compatible published prover as an external systems comparison after
qualifying its exact output and runtime. A port to Astra must be labeled a port,
not reproduction of its published result. Different models, training, tools, or
preloaded libraries belong in a separate systems table with those differences
reported. The current OpenProver adapter has not passed a live qualification;
LeanAgent has a different lifelong-training setup and is not an interchangeable
same-model control.

## 4. Budgets and concurrency

Replace deadline = worker_budget / reserved_slots for the paper experiment.
Concurrency is a capacity ceiling, not the fairness denominator.

Every arm receives the same aggregate input/output/model-cost admission limits
at each budget tier. Use fixed declared rates and exact token categories, with
input including cached input and output including reasoning output. Do not add
those subsets twice. The current gateway charges cached input at the full input
rate: call that a conservative fixed-rate model-cost proxy, not an invoice or
measured FLOPs. Publish raw categories and actual provider charges when known.
Charge coordinators, critics, retries, summaries, failed calls, and memory
construction. Unknown outstanding usage retains its full reservation. Report
unused allowance and admission failures; large reservations must not silently
make one architecture unable to use most of its budget.

Calibrate the base allowance B on separate development families; then freeze
three tiers B, 4B, and 16B and the common per-request limits. Select 4B as the
primary comparison before evaluation. Run each tier as a separately capped
experiment rather than treating a prefix of an agent told it has 16B as an
agent optimized for B. The final numerical B and total study allocation must be
written into the preregistration before any held-out calls.

Set a common, generous safety deadline for all arms at a given tier. Choose it
from development runtime measurements so it normally does not bind; report any
case where it does. Do not shorten the deadline merely because four workers
are permitted. ProofGraph may spend its budget sequentially and then branch.
Unused worker slots consume no model budget.

Use the same machine/resource pool, at most four simultaneous model calls for
multi-agent arms, equal aggregate local CPU/tool budgets, and equal total
artifact caps. Record local CPU seconds, Lean invocations/time, peak RAM,
active/idle worker time, and scheduler overhead; these are additional resource
axes, not substitutes for model accounting. Native Mac sampled RAM enforcement
is not kernel-atomic. Pin runtime versions and do not run competing experiments
concurrently on the same hardware.

For a separate scaling study, use one, two, and four workers under the same
aggregate model budget and show checked success and elapsed-time curves. An
additional fixed-deadline study is permissible but must display the model
expenditure it purchased. A shorter time obtained with more model expenditure
is a different trade-off from higher proof efficiency.

The $200 ChatGPT plan is useful for development but does not expose a reliable
predeclared per-experiment percentage allowance. The existing hard-budget gateway
requires an API credential and live provider qualification. Do not describe a
subscription run with retrospective logs as a hard token/cost-controlled study.

## 5. Outcomes and analysis

Primary endpoint: exact, independently checked obligation completion at 4B.
Primary comparison: full ProofGraph minus shared notebook completion probability,
paired by task and repeated-run block. Report the effect size and a 95% interval
that resamples whole task families while retaining within-family correlations.
Use the predeclared family weighting; repeated runs reduce stochastic noise,
not the number of independent mathematical problems. Report other contrasts and
budget tiers as secondary, with multiplicity handled if making significance
claims. Publish wide or inconclusive intervals as such.

Report success versus budget, cost to checked success, all-spend cost per
success, end-to-end time to checked success, and local-resource expenditure.
Include all planned failures and interruptions in the declared denominator.
Do not average completion time only over successes and present it as overall
speed. Censor unresolved attempts at their stopping limits and show the full
completion curve. Search-time checker feedback costs count as search; final
independent verification uses the same separate allowance across arms and is
also included in end-to-end cost/time.

For timing, record an immutable candidate snapshot with its observation time and
cumulative spending, then check those exact bytes. Label it 'first observed
candidate later independently verified'; end-of-run checking alone does not
identify when the agent first found a proof. Model tokens are observed usage,
not a measurement of the provider's internal GPU work.

Automated checks bind the exact statement, premise/axiom policy, imports,
compiler/toolchain, and retained proof bytes. Natural-language proof sketches,
accepted research packets, conditional wrappers retaining the original gap,
checker call counts, and self-invented easy lemmas are not primary success.
Have a reviewer blinded to the method where feasible audit statement fidelity
and assess substantive frontier progress.

Randomize method order in task/repetition blocks, interleave blocks to reduce
provider drift, and record served model/version metadata where exposed. Do not
claim reproducible model randomness from an ordering seed. Freeze stop rules,
retry policy, target exclusions, manual assistance, and analysis before results.
Method failures remain failures. Handle demonstrable shared provider outages by
a predeclared block-level rule, retaining the original evidence.

## 6. Mechanism and transfer experiments

Run two predeclared interventions on suitable held-out families:

* Context organization: full ProofGraph versus the shared notebook, with the
  same starting artifact corpus, role policy, retrieval budget, and checker
  access. Retain retrieved contexts to identify what differed.
* Adaptive allocation: full ProofGraph versus a fixed decomposition/schedule
  using the same graph memory and overall budget. Freeze the schedule without
  inspecting held-out solutions. This separates adaptive allocation from memory.

For transfer, freeze a discovery stage before downstream tasks. Export verified
lemmas with their assumptions and proof terms. Run each downstream method with
and without exactly that library on different, independently specified target
statements. Hold downstream budgets constant. Include a notebook baseline with
access to the same library; otherwise a library benefit could be mistaken for
a graph-specific benefit. Report discovery-inclusive and downstream-only costs,
including unsuccessful source trials. Direct dependency links show use; the
randomized library intervention supplies evidence about the benefit of access.
AST identity alone does not establish semantic novelty or minimal dependencies.

These tests can fail to support the proposed mechanism even if the full system
wins. For example, equal full/notebook outcomes would weaken the structured
memory claim; no downstream library benefit would weaken the transfer claim.

Recovery is a separate optional systems experiment with predeclared faults and
budgets, compared against baselines with equivalent checkpoint support. It is
not a prerequisite for testing proof-generation efficacy on one Mac, and a
surviving old proof is not evidence of resumed useful work.

## 7. Implementation gaps before a scored paper run

The current implementation provides frozen inputs/bindings, native Mac execution,
model profiles, independent finite and structured-Lean checking, request-budget
ledger/gateway code, planned local faults, and partial usage/transfer reports.
It does not yet implement this full protocol. Required work is:

1. Separate model budget from reserved-slot deadline allocation; enforce and
   qualify common budgets for every producer, including coordinator traffic.
2. Build the strong continuing single-agent, shared-notebook, and fixed-schedule
   controls; the current single/independent presets are only initial controls.
3. Qualify acceptance for the actual campaign Lean files, statements and imports.
   The current structured term-certificate checker does not accept arbitrary
   Lean tactic/project outputs or establish the mathematical truth of packets.
4. Retain cost-linked candidate snapshots and complete model/local-resource
   accounting; add paired family-level uncertainty and the predeclared analysis.
5. Obtain the collaborator's actual frontier, curate and validate the task split,
   freeze numeric budgets after development calibration, and qualify the chosen
   provider or disclose the weaker accounting guarantees of subscription runs.

A full study is many runs, not a promise that one subscription window covers it.
Use a small development phase to estimate the total token and dollar envelope
before committing to the test matrix. If resources are insufficient, reduce the
claim and report a narrower study; do not call a smoke run a general evaluation.

## Related work informing the design

[LeanAgent](https://arxiv.org/abs/2410.06209) studies lifelong theorem proving with
curriculum, a dynamic database, and retriever training. [CircuitProver](https://arxiv.org/abs/2607.27259)
studies reusable verified libraries and parameterized hardware proofs with
library ablations. These make a generic 'agents reuse lemmas' claim insufficient
to distinguish ProofGraph. The proposed differentiator must be the measured
benefit of its structured research state and adaptive coordination under common
resource constraints. [AISI's compute-aware evaluation discussion](https://www.aisi.gov.uk/blog/more-compute-more-capability-why-ai-agent-evals-need-to-account-for-test-time-compute)
also motivates reporting capability across budgets rather than one unconstrained
success rate. These are design motivations, not evidence of ProofGraph efficacy.
