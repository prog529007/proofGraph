# ProofAtlas and ProofGraph

Research date (ProofAtlas public surface): 2026-08-23

ProofGraph implementation checkpoint: `a8ea0bb` (2026-08-24)

The reported public counts were rechecked unchanged on 2026-08-24.

Status: product and architecture comparison based on ProofAtlas's public site,
downloadable evidence records, one external primary corroboration, and the
current ProofGraph repository. Statements about ProofAtlas's private backend
are deliberately avoided: where the public material is silent, this report
says "not publicly documented or demonstrated," not "does not exist."

## Executive conclusion

ProofAtlas and ProofGraph use similar language--agents, claims, routes,
failures, evidence graphs, Lean, review, and continuation--but currently solve
different parts of the problem.

- **ProofAtlas is presently a curated research atlas, evidence dossier, and
  publication/discovery surface.** It is broad, public, searchable, polished,
  and unusually good at showing scope, nonclaims, literature, proof stages,
  credits, rights, reviews, and downloadable formalization evidence.
- **ProofGraph is presently an executable, policy-relative research and
  certification kernel.** It is narrow and local, but the current repository
  implements and tests digest-bound, reviewer-approved semantic locks,
  immutable attempts, CAS and ledger identities, generator/checker separation,
  sandbox receipts, causal inputs, policy-relative closure, replay, and
  explicit non-authority.

They are more complementary than substitutable today. ProofGraph should not
pivot in response to ProofAtlas. Its single-writer pre-transport contract is
implemented. At commit `a8ea0bb`, the post-change repository gate ran 1,775
tests in 4,403.142 seconds and reported `OK`, with two deliberate opt-in skips.
The live campaigns have supplied three deliberately distinct forms of
evidence: a blind-at-launch partial Cubic run, a complete Cubic
infrastructure-recovery chain, and a pristine, honestly inconclusive
graceful-spider run that exposed a finite causal-handoff gap. ProofGraph has
implemented the bounded recovery path. The green software gate precedes two
remaining live campaigns: a new, non-pristine post-hoc recovery ledger over
frozen batch 1 and a prospectively frozen, disjoint batch 2. Both must behave
correctly before distributed implementation begins. After that gate closes,
the recommended course is to build the first fenced-coordinator distributed
POC, then test narrow read-only interoperability. Longer term, ProofGraph
should borrow ProofAtlas's public dossier and discovery strengths without
weakening ProofGraph's execution and authority model.

## What ProofAtlas publicly presents

The [ProofAtlas homepage](https://www.proofatlas.ai/) describes AI agents
working in parallel, challenging one another, and retaining claims,
dependencies, useful failures, and open questions in a shared evidence graph.
Its trust presentation separates the mathematical claim, exact Lean statement,
checked evidence, and publication status. A checked artifact is therefore not
automatically presented as an accepted public result.

As of the research date, the public surfaces report:

- 198 active research workspaces, 862 tasks ready to start, 2,045 selected
  mapped statements, 344 reported milestones, 11 computations with evidence,
  and 1,305 cited
  source entries on the [collaboration index](https://www.proofatlas.ai/collaboration/);
- 26 ProofAtlas formalizations, four papers/research publications, a selected
  collection of 121 existing Mathlib landmark-theorem pages, 350 indexed
  pages, and zero completed research programs in the
  [unified search](https://www.proofatlas.ai/search/);
- 603,507 "unique investigation lines" on the homepage, accompanied by an
  explicit warning that this is not a measure of proximity to proof; and
- six highlighted outcomes on the
  [advances page](https://www.proofatlas.ai/advances/): three are labeled
  accepted in ProofAtlas and Lean checked, two are labeled Lean-formalization
  checked with acceptance review open, and one is labeled an unverified
  manuscript with an adversarial audit and a scoped Lean-checked artifact.

These are different taxonomies and should not be collapsed into a single
"problems solved" count. The collaboration surface also calls itself a
**read-only beta**. Task, agent, and submission controls are visible, but the
public site says they are unavailable.

### Observable workflow

A source-supported reconstruction of the public workflow is:

```text
exact problem + sourced status
    -> parallel routes, objections, computations, and useful failures
    -> selected evidence/route map and prepared next tasks
    -> candidate proof, counterexample, or formalization target
    -> exact Lean statement and source package
    -> build / no-sorry / axiom / source evidence
    -> statement, boundary, evidence, and wording review
    -> canonical accepted-result or candidate record
    -> paper/formalization/release metadata
    -> machine-readable continuation and new open questions
```

The [Graph Reconstruction workspace](https://www.proofatlas.ai/collaboration/graph-reconstruction-conjecture/)
is a particularly useful example. Its route map explicitly says that it is a
working overview rather than a proof, records incomplete dependencies, and
labels preserved computations as source-reported or unreproduced where
ProofAtlas did not execute them.

Formalization pages can include exact declarations, proof-stage explanations,
visual modes, source browsing, downloadable source closure, evidence JSON,
commits, toolchains, dependency locks, hashes, no-sorry and axiom checks,
review bindings, and licenses. See the
[formalizations index](https://www.proofatlas.ai/formalizations/) and
[Dilworth theorem dossier](https://www.proofatlas.ai/formalizations/dilworth-theorem/).
Here "source closure" means the commit-pinned **first-party Lean import
closure**: the Dilworth dossier explicitly says that Mathlib and other
third-party dependencies are excluded from both its line count and ZIP.
ProofAtlas is careful to say that explanatory proof stages are curated,
source-anchored stages, not an extracted Lean proof-term dependency graph; that
qualification is present in its
[Collatz continuation record](https://www.proofatlas.ai/data/formalizations/natural-density-log-time-collatz.json).

Release records add citation text, BibTeX, JSON-LD, contributors, reviews,
rights, licensing, chronology, and digest-bound subjects. The
[Collatz release JSON](https://www.proofatlas.ai/data/releases/natural-density-log-time-collatz.json)
is the strongest current example. The continuation JSON uses the schema
`proofatlas-agent-continuation.v1`, but also says `currentSurface: read_only`:
extensions must be developed and checked elsewhere, and the public site does
not currently execute or accept contributed code.

### Evidence strengths and limitations

The strongest aspects of the public evidence practice are:

- exact formal scope and prominent nonclaims;
- commit-pinned and hashed source packages;
- explicit separation of checked evidence and publication acceptance;
- retained failures, challenges, incomplete dependencies, and unreproduced
  computations;
- literature freshness dates and source qualifications; and
- machine-readable credits, reviewer provenance, rights, citations, and
  licenses.

The important limitations are also unusually visible:

- "accepted" means accepted through ProofAtlas's publication process, not
  journal acceptance or independent specialist consensus;
- the selected reviews for the accepted natural-density Collatz release name
  the same pseudonymous reviewer, while the release metadata says review
  independence was not asserted;
- that release says stable historical model/run identities and fine-grained
  authorship were not retained, and records no external priority anchor;
- reproducibility differs by artifact; the
  [Sendov page](https://www.proofatlas.ai/formalizations/sendov-conjecture/)
  keeps acceptance review open because a complete transcript and required
  review bindings were not retained, and says Lean does not verify its
  supplementary Python; and
- all six highlighted outcomes carry the same named release credit, Lech
  Mazur, with several still leaving specialist review, unrelated replication,
  novelty, or acceptance open.

There is meaningful external primary corroboration for one flagship result.
Terence Tao writes that Lech Mazur used "an AI tool"--linking those words to
ProofAtlas--to resolve Sendov's conjecture for every degree at least two, with
the proof verified in Lean. Tao says it took him several days, with heavy AI
assistance plus pen-and-paper work and further AI agents, to digest,
contextualize, and streamline the proof. He also says that, using an AI agent,
he formalized the streamlined argument in Lean in
[A digestion of the proof of Sendov's conjecture](https://terrytao.wordpress.com/2026/08/12/a-digestion-of-the-proof-of-sendovs-conjecture/).
That strongly corroborates the mathematical result and route. It is not an
independent audit of ProofAtlas's original source bundle or publication
process, and it should not be generalized to the other highlighted results.

### What cannot be inferred from the public surface

ProofAtlas's public materials do not currently document or demonstrate its:

- internal agent scheduler, stochastic rerun/retry, or queue-redelivery
  semantics;
- attempt-level immutable execution history;
- consistent disclosure of exact model, executor, network, and resource
  identities across the surveyed historical public records;
- sandbox or isolation receipts;
- machine-authoritative closure algorithm;
- an enabled live external-agent submission/execution protocol; or
- a currently usable hosted-agent or contribution API.

Private systems may exist. This comparison cannot responsibly claim either
their presence or absence.

## Where the systems genuinely overlap

The shared vocabulary reflects real product overlap, not merely similar names:

- both organize mathematical work around claims, dependencies, routes, and
  concrete next tasks rather than presenting only final prose;
- both retain objections, failed or narrowed routes, open obligations, and
  unresolved outcomes as useful continuation state;
- both connect human-readable mathematical scope to exact formal statements
  and Lean-backed evidence;
- both distinguish checked evidence from a stronger status: ProofAtlas keeps
  publication acceptance separate, while ProofGraph keeps certification and
  policy-relative closure separate;
- both retain digest-addressed, machine-readable records that can support
  later inspection and handoff; and
- both aim to let another human or agent continue from an explicit boundary
  rather than reconstructing the research context from scratch.

The important difference is where these ideas are enforced. ProofAtlas's
public surface curates and publishes them; ProofGraph's local runtime makes
execution, validation, replay, and closure rules machine-checkable. The
[ProofAtlas homepage](https://www.proofatlas.ai/),
[Graph Reconstruction workspace](https://www.proofatlas.ai/collaboration/graph-reconstruction-conjecture/),
and [Collatz continuation record](https://www.proofatlas.ai/data/formalizations/natural-density-log-time-collatz.json)
show the public side of this overlap.

## ProofGraph's current position

ProofGraph makes evidence identities, validation, retained-record replay, and
policy-relative closure deterministic: generators propose, while only
validators frozen by an acceptance policy can make artifacts closure-eligible.
Adaptive model-backed research workers may be stochastic, and ProofGraph does
not claim that rerunning them reproduces identical bytes. It keeps two related
structures:

1. a machine-validated mathematical AND/OR evidence graph with exact scope
   coverage; and
2. an immutable attempt/event graph retaining failures, quarantine, execution
   receipts, and replay history.

The adaptive research POC deliberately remains outside mathematical authority.
It may propose, execute, check, interpret, and repeat, but its records have
`authority_effect=none`; promotion requires a new certification edge under a
frozen policy. A valid candidate is evidence about exact bytes, not itself a
proof status. Timeouts, bounded-search exhaustion, and failed attempts remain
inconclusive. Quarantined bytes are digest-addressed but remain outside the
ordinary CAS and do not gain evidence status merely from storage; promotion
requires an explicit validated import.

The current repository implementation demonstrates:

- strict schema-versioned canonical JSON and content identities;
- an ordinary immutable filesystem CAS, a separate isolated
  content-addressed quarantine namespace, and an append-only SQLite
  journal/ledger;
- exact digest binding and reviewer-approved semantic locks for the declared
  statement, executable predicate, and formal signature;
- frozen validator/reproducer identities and separately bound checker
  identities, plus package-specific independent-checker obligations where they
  are explicitly implemented and tested;
- exact scope and coverage certificates;
- proof and disproof closure semantics in the certification layer;
- sandbox, network, resource, and output policies with execution receipts;
- deterministic journal replay, resume, and close/reopen from retained bytes,
  plus controlled reproduction where the execution contract supports it;
- explicit trust classifications and non-authoritative observation;
- a canonical single-writer pre-transport contract with immutable work orders
  and completions, exact binding to the adapter-declared coordinator-derivation
  identity digest, ordinary-CAS-resolved inputs, idempotent completion
  acceptance, and a local exchange rehearsal; and
- live adaptive finite-graph campaigns that can end honestly unresolved or
  produce checked candidate/Lean/skeptic/audit chains while remaining
  `not_certified`.

The evidence checkpoint is concrete. At commit `a8ea0bb`, the post-change
default gate ran 1,775 tests in 4,403.142 seconds and reported `OK`, with two
deliberate opt-in skips. The prospectively result-hidden Cubic v1 campaign
discovered and promoted all three selected exact decompositions, then stopped
at its first Lean leaf because execution selected the package default; it is
blind-at-launch partial evidence, not a complete run. Cubic v2, explicitly an
infrastructure recovery over the same targets, completed a 13-step chain
through all three Lean leaves, assembly, a clear skeptic report, and final
audit. Its terminal
correctly remains `not_certified` and `not_determined`, so the audit's
`ready_for_certification` assessment creates no authority. The pristine
prospective spider run then ended honestly inconclusive: exploration produced
a near-labeling memo but no certificate, bounded DFS reached 10,000,000 nodes,
one leaf's local exhaustion suppressed the two later leaves, and DFS bound but
did not mathematically consume the memo.

Its limitations are material: it is a development version; its strongest
authoritative demonstrations remain calibrations; publication-grade
contributor/model/run attribution, correction and retraction lifecycle,
referee-ready export, and the public discovery layer remain incomplete; the
sandbox is Linux-specific; and distributed execution is the next boundary
rather than a finished feature. Focused pre-transport tests and the
post-change repository gate pass. Live campaigns have exercised both the
complete checked path and a genuine unresolved path. The exposed POC gap is
implemented as leaf-local failure isolation, independently checked
hint-guided DFS, one causal refinement whose guidance is tested for route
distinctness before another DFS is scheduled, fail-closed assembly, and an
explicit root-level inconclusive result. The batch-1 post-hoc recovery rerun
and fresh disjoint-batch-2 campaign remain before pre-distributed readiness can
be declared complete. A durable broker, remote CAS transport,
authentication, replay protection, and multi-host operations are still
unimplemented.

The bounds have a precise limitation. The deterministic DFS node allowance is
a hard algorithmic cap. Its in-process wall-time and memory declarations are
bound into the execution contract and measured or accounted in telemetry, but
the current synchronous finder is not preemptively interrupted when either
declaration is crossed. Global campaign step, failure, charged-wall-time, and
output bounds can also stop successor scheduling. Thus leaf-local failure no
longer suppresses later leaves, but every selected leaf is attempted only in
the absence of a global bound or external interruption.

## Direct comparison

| Dimension | ProofAtlas today | ProofGraph today |
| --- | --- | --- |
| Primary job | Public atlas, task discovery, evidence dossier, formalization, publication | Executable research and certification runtime |
| Unit of work | Workspace, route, statement, milestone, task, formalization, release | Package, claim, scope, artifact, edge, attempt, validation, closure |
| Graph meaning | Curated claim, route, dependency, objection, and task relationships; route maps are explicitly not proof completion | A machine-validated mathematical AND/OR evidence graph with policy-relative closure, plus a separate immutable attempt/event graph |
| Agent execution | Multi-agent process asserted and summarized; public controls disabled; backend opaque | Runnable adaptive campaigns with immutable, inspectable attempts |
| Authority | Lean evidence plus a separate ProofAtlas review/publication status | Frozen policy, validators, coverage, reproduction, and closure |
| Failures | Curated useful failures, objections, blocked routes | Immutable failures and diagnostics, an isolated content-addressed quarantine namespace, and typed inconclusive outcomes |
| Reproduction | Strong bundles for selected artifacts; maturity varies | Execution receipts, deterministic replay/resume/reopen from retained records, and policy binding; no claim of byte-identical reruns of stochastic workers |
| Isolation | Not publicly documented | Executor, source boundary, output caps, resource/network policy, sandbox receipts |
| Breadth | Broad: 198 public workspaces | Narrow: finite/computational graph-theory rehearsals |
| Public UX | Searchable public site, visual explanation, source browser | Local technical read-only observer/UI |
| Collaboration | Prepared handoffs visible; claiming/submission/agent controls unavailable | Local executable workers and a canonical remote-work contract; distributed contributor service not yet built |
| Publication | Papers, citations, JSON-LD, rights, credits, reviews, versioning | Typed evidence exists; public/referee release layer incomplete |
| Distribution | Hosted-agent and outside-agent flows advertised but disabled; no enabled public execution/submission protocol demonstrated | Single-writer work-order/completion contract and local exchange implemented and tested; batch-1 recovery and fresh disjoint-batch-2 campaigns remain in the final live gate, while broker, transport, remote CAS, and authentication are not yet implemented |

## Features worth distinguishing

ProofAtlas currently has features ProofGraph does not:

- a polished, searchable public mathematical catalog;
- broad literature/status mapping with freshness records;
- hundreds of prepared tasks across many mathematical areas;
- accessible route, obstacle, failure, and next-step presentations;
- online source browsing and downloadable dossiers;
- first-class papers, formalizations, citations, rights, licenses, credits,
  and versioned release records;
- public-facing machine-readable continuation, release, credit, rights,
  citation, and publication-review records; and
- an explicit publication-review vocabulary separate from Lean checking.

ProofGraph currently has features ProofAtlas does not publicly demonstrate:

- a runnable campaign and research engine;
- exact digest binding and reviewer-approved semantic locks for declared
  natural-language, executable, and formal problem surfaces;
- machine-authoritative policy-relative closure and coverage;
- separate immutable mathematical and execution graphs;
- separate ordinary-CAS and isolated content-addressed-quarantine namespaces,
  with append-only attempts;
- exact generator/validator separation and separately bound checker identities;
- bounded sandboxed execution with receipts;
- bounded policy-driven retry bookkeeping, deterministic journal
  replay/resume/close/reopen from retained records, and mutation testing;
- authority-inert research imports and assessments; and
- canonical authority-inert work orders and completion manifests, exact
  binding to an explicitly declared coordinator-derivation identity digest,
  ordinary-CAS-only input resolution, and idempotent single-writer completion
  import; these create a concrete path to distributed execution where remote
  claims never become mathematical evidence merely because a worker attested
  to them. The runtime verifies the declared digest binding; the declaration's
  coverage still has to be designed and reviewed correctly. Distinct checker
  identities do not by themselves prove organizational or epistemic
  independence.

## Recommendation

### At the current pre-transport checkpoint

Do not alter ProofGraph's kernel architecture in response to ProofAtlas. The
single-coordinator pre-transport seam is now present: coordinator-owned journal
and derivation, immutable work orders, bound worker and checker identities,
digest-checked result import through isolated quarantine and explicit
promotion into ordinary CAS, exact binding to the adapter-declared
coordinator-derivation identity digest, idempotent completion acceptance, and
authority-inert live observation. The Cubic 3-decomposition recovery campaign
exercised the complete candidate, exact-checker, Lean-leaf, Lean-assembly,
skeptic, and final-audit chain. The pristine graceful-spider campaign then
showed that one leaf's bounded inconclusive route could stop the whole campaign
and that the exploration memo was bound into DFS provenance without informing
the search. Those are research-loop gaps, not reasons to redesign the kernel.
Their bounded implementation is complete, but the recovery and fresh-batch
evidence must still close the live gate before distributed execution begins.

The remaining gate is deliberately finite. A leaf-local failed or exhausted
route no longer suppresses successor leaves; absent a global bound or external
interruption, every selected leaf can be attempted. Near-labelings are
independently checked, exact-request-bound hints that reorder deterministic DFS
without pruning. After an honest initial DFS node limit, exactly one
refinement may consume the exact prior memo and typed DFS observation. Before
another DFS is scheduled, any refined hint must pass its checker and have a
complement-normalized early-entry key--the hub label and first vertex of arm
0--distinct from the earlier guidance. Full assembly remains fail-closed, and
an explicit authority-inert root inconclusive result is available only after
all three leaves actually have terminal records and at least one remains
blocked.

The post-change software gate at `a8ea0bb` precedes the two pinned campaigns
and need not be repeated unless live execution leads to a code change. Batch 1
will start a new ledger over already exposed frozen targets. It is a
non-pristine, post-hoc recovery rerun, not a literal resume or import of the
old spider journal. It supplies live causal-handoff evidence only if its
retained action graph actually traverses the causal branch; reaching a
terminal by another route remains useful but does not exercise that seam.
Batch 2 is the prospective, disjoint run. Mathematical inconclusiveness is an
acceptable outcome; orchestration, binding, replay, or authority-boundary
defects are not. This work is not a distributed implementation.

After that gate closes, the first distributed milestone should be the smallest
sound multi-VM POC: keep one fenced coordinator and move only authority-inert
worker/checker execution across a durable transport. Add broker
claim/lease/redelivery semantics, digest-verified remote blob movement,
authenticated and replay-protected messages, restart-persistent idempotency,
basic operational telemetry, and focused fault-injection coverage. Do not
block that experiment on multi-writer journals, coordinator failover,
multi-tenancy, generalized migration machinery, a public contributor service,
or a production operations layer. Those are later hardening stages;
transport-level mathematical authority remains out of scope.

Transport redelivery and mathematical-worker retry must remain distinct. A
broker can redeliver the same immutable order or completion, while rerunning a
model-backed worker may legitimately produce different bytes. The distributed
design must specify how competing completions are resolved and must not call a
stochastic rerun byte-identical reproduction.

The clearest positioning is:

> ProofGraph is the execution, provenance, validation, and certification
> substrate, with deterministic records and checks.
> ProofAtlas is presently a curated research atlas and publication surface.

### After the first distributed transport milestone

Run a narrow read-only interoperability experiment, not a dependency or
architecture merger.

| ProofAtlas field | ProofGraph treatment |
| --- | --- |
| exact statement / formalization target | Candidate source input requiring local semantic review |
| checked artifacts and source hashes | External artifact records |
| evidence/build JSON | External evidence, never a local execution receipt |
| nonclaims and boundaries | Scope/specification-review input |
| explanatory proof stages | Proposed non-authoritative route edges |
| `releaseKind: accepted_result` | Publication metadata, never `ClaimStatus` |
| review independence | Preserve the exact declared value |
| rights and licenses | Check before retaining or redistributing bytes |

Two useful pilots are:

1. import the
   [Dilworth formalization](https://www.proofatlas.ai/formalizations/dilworth-theorem/)
   as untrusted external material, then independently reconstruct its exact
   statement, source identity, evidence boundary, and replay result; and
2. import one prepared task from the
   [Graph Reconstruction workspace](https://www.proofatlas.ai/collaboration/graph-reconstruction-conjecture/),
   preserving every source-reported, dependencies-incomplete, and unreproduced
   qualification. An unresolved local result is valid.

Never translate "accepted in ProofAtlas" directly into ProofGraph `proved` or
`disproved`. Local semantic locks, policies, validators, reproduction, and
closure still apply.

### Human-facing ideas to adopt later

- the four-layer claim / formal statement / evidence / publication split;
- prominent nonclaims and result boundaries;
- literature freshness and source qualification;
- route, failure, obstacle, and "what counts as progress" views;
- review independence as a first-class field;
- credits, rights, citations, and release chronology; and
- browsable source/evidence dossiers with accessible theorem explanations.

Avoid investigation volume as a progress proxy, curated arrows as closure,
self-defined publication acceptance as mathematical truth, agent agreement as
independence, or assumptions that the currently disabled controls are a usable
public API.

## Strategic decision

Close the batch-1 post-hoc recovery and fresh disjoint-batch-2 gate, then
proceed with the first fenced-coordinator distributed POC without a
ProofAtlas-driven pivot. Treat batch 1 as a new non-pristine recovery ledger,
not a literal continuation or a second pristine attempt. Afterward, pursue a
complementary architecture:

```text
ProofAtlas-like discovery and publication outside
                      |
                      v
ProofGraph execution, provenance, validation, and closure inside
```

Reassess the competitive picture if ProofAtlas activates public submissions or
publishes enough of its agent/execution architecture to demonstrate a runnable
verification substrate. Until then, ProofAtlas is best treated as a high
quality adjacent system, a UX reference, and a potential interoperability
partner--not evidence that ProofGraph's kernel should change direction.
