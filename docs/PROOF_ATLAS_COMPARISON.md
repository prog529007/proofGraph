# ProofAtlas and ProofGraph

Research date: 2026-08-23. ProofGraph implementation status updated 2026-08-25.

Status: product and architecture comparison based on ProofAtlas's public site,
downloadable evidence records, one external primary corroboration, and the
ProofGraph repository at that checkpoint, with the later experimental local
broker status called out below. Statements about ProofAtlas's private backend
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
  implements and tests exact semantic locks, immutable attempts, CAS and
  ledger identities,
  generator/checker separation, sandbox receipts, causal inputs,
  policy-relative closure, replay, and explicit non-authority.

They are more complementary than substitutable today. ProofGraph should not
pivot in response to ProofAtlas. Its single-writer pre-transport contract is
implemented, and its focused and repository-wide default suites pass. The
planned fresh end-to-end campaigns remain the final readiness condition. If
they close cleanly, the recommended course is to build the first
fenced-coordinator broker/transport milestone, then test narrow read-only
interoperability. Longer term, ProofGraph should borrow ProofAtlas's public
dossier and discovery strengths without weakening ProofGraph's execution and
authority model.

## What ProofAtlas publicly presents

The [ProofAtlas homepage](https://www.proofatlas.ai/) describes AI agents
working in parallel, challenging one another, and retaining claims,
dependencies, useful failures, and open questions in a shared evidence graph.
Its trust presentation separates the mathematical claim, exact Lean statement,
checked evidence, and publication status. A checked artifact is therefore not
automatically presented as an accepted public result.

As of the research date, the public surfaces report:

- 198 active research workspaces, 862 tasks, 2,045 selected mapped statements,
  344 reported milestones, 11 computations with evidence, and 1,305 cited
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
- all six highlighted outcomes are concentrated under one named release
  author, with several still leaving specialist review, unrelated replication,
  novelty, or acceptance open.

There is meaningful external primary corroboration for one flagship result.
Terence Tao writes that Lech Mazur used "an AI tool"--linking those words to
ProofAtlas--to resolve Sendov's conjecture for every degree at least two, with
the proof verified in Lean. Tao then describes his own human digestion and
streamlining of the mathematics and says that he separately formalized the
streamlined argument in Lean in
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
- live external-agent submission protocol; or
- currently usable hosted-agent or contribution API.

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

ProofGraph is a deterministic evidence engine: generators propose, while only
validators frozen by an acceptance policy can make artifacts closure-eligible.
It keeps two related structures:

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
- semantic locking of source, executable predicate, and formal signature;
- frozen validator/reproducer identities and independent-checker requirements;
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

Its limitations are material: it is a development version; its strongest
authoritative demonstrations remain calibrations; provenance, correction and
retraction, referee-ready export, and the public discovery layer remain
incomplete; the locked sandbox is Linux-specific; and distributed execution is
not a finished feature. Since the comparison checkpoint, the experimental
performance branch has added a local SQLite emulator for durable leases,
redelivery, quarantine, and post-acceptance acknowledgement. It is design and
crash-recovery evidence, not a production or multi-host service. Remote CAS
transport, authentication, replay protection, coordinator fencing, and
multi-host operations remain unimplemented.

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
| Collaboration | Prepared handoffs visible; claiming/submission/agent controls unavailable | Local executable workers, a canonical remote-work contract, and an experimental single-host durable-broker emulator; distributed contributor service not yet built |
| Publication | Papers, citations, JSON-LD, rights, credits, reviews, versioning | Typed evidence exists; public/referee release layer incomplete |
| Distribution | No public execution protocol demonstrated | Single-writer work-order/completion contract plus an experimental local SQLite lease/redelivery/acknowledgement emulator; production broker, network transport, remote CAS, authentication, and coordinator fencing are not implemented |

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
- exact natural-language/executable/formal semantic locking;
- machine-authoritative policy-relative closure and coverage;
- separate immutable mathematical and execution graphs;
- separate ordinary-CAS and isolated content-addressed-quarantine namespaces,
  with append-only attempts;
- exact generator/validator separation and independent checker identities;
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
  coverage still has to be designed and reviewed correctly.

## Recommendation

### At the conditional pre-transport readiness checkpoint

Do not alter ProofGraph's kernel architecture in response to ProofAtlas. The
single-coordinator pre-transport seam is now present: coordinator-owned journal
and derivation, immutable work orders, bound worker and checker identities,
digest-checked result import through isolated quarantine and explicit
promotion into ordinary CAS, exact binding to the adapter-declared
coordinator-derivation identity digest, idempotent completion acceptance, and
authority-inert live observation. Subject to the planned fresh end-to-end
campaigns closing cleanly, this is enough to start work on distributed
execution; it does not itself constitute a distributed runtime.

If distributed work proceeds, the first milestone should keep one fenced
coordinator and move only authority-inert worker/checker execution across a
durable transport. It should add broker claim/lease/redelivery semantics,
digest-verified remote blob movement, authenticated and replay-protected
messages, restart-persistent idempotency, operational telemetry, and
fault-injection coverage. Multi-writer journals and transport-level
mathematical authority remain out of scope.

Transport redelivery and mathematical-worker retry must remain distinct. A
broker can redeliver the same immutable order or completion, while rerunning a
model-backed worker may legitimately produce different bytes. The distributed
design must specify how competing completions are resolved and must not call a
stochastic rerun byte-identical reproduction.

The clearest positioning is:

> ProofGraph is the deterministic execution and certification substrate.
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

If the two fresh end-to-end campaigns close cleanly, proceed with the first
distributed runtime milestone without a ProofAtlas-driven pivot. Until then,
finish those campaigns and treat any failures as input to the seam. Afterward,
pursue a complementary architecture:

```text
ProofAtlas-like discovery and publication outside
                      |
                      v
ProofGraph exact execution, provenance, validation, and closure inside
```

Reassess the competitive picture if ProofAtlas activates public submissions or
publishes enough of its agent/execution architecture to demonstrate a runnable
verification substrate. Until then, ProofAtlas is best treated as a high
quality adjacent system, a UX reference, and a potential interoperability
partner--not evidence that ProofGraph's kernel should change direction.
