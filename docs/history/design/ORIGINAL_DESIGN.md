# ProofGraph: System Design and Implementation Plan

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: working design for implementation  
Initial domain: finite and parametric graph theory/combinatorics  
Verification backend: Lean 4, with exact external solvers as untrusted
certificate generators

Roadmap discipline: implement only the active phase and the extension hooks
required by Section 16. Later phases describe gated evolution, not MVP
requirements. If any roadmap item conflicts with the non-negotiable
invariants, semantic lock, acceptance policy, or completion criteria, those
earlier requirements take precedence.

Current implementation scope: Phase 0 and Phase 1 through the Phase 1 exit
condition. Do not begin Phase 2 until this guide is explicitly advanced.

## Navigation

- [Objective and invariants](#1-objective)
- [Evidence graphs and semantic lock](#3-two-linked-graphs)
- [Artifacts, workflow, and agents](#5-artifact-and-evidence-model)
- [Runtime architecture and trust](#9-software-architecture)
- [Completion criteria](#11-completion-criteria)
- [Implementation roadmap, Phases 0 through 13](#12-implementation-roadmap)
- [MVP deferrals](#13-deferred-work)
- [First implementation milestone](#14-first-implementation-milestone)
- [Long-term campaign contract](#15-long-term-scope-and-mature-campaign-contract)
- [MVP extension hooks](#16-architectural-hooks-to-preserve-during-the-mvp)
- [Cross-project reuse](#17-cross-project-reuse-protocol)
- [Reproduction and publication](#18-reproduction-review-and-publication-contract)
- [Future evaluation](#19-future-evaluation-and-research-program)

## 1. Objective

ProofGraph is a harness for proving or disproving research-level
conjectures through a controlled loop of:

1. exact specification;
2. counterexample search;
3. computational experimentation;
4. structural and certificate discovery;
5. symbolic generalization;
6. formal verification;
7. reproducibility and trust auditing.

The system is an **evidence engine**, not a chat-based autonomous
mathematician. LLMs and solvers propose artifacts; deterministic validators
decide which artifacts are accepted.

The first version deliberately targets problems with:

- explicit finite objects or arithmetic parameters;
- executable predicates;
- useful symmetry or local structure;
- exact search procedures;
- compact witnesses or certificates;
- a realistic path to Lean formalization.

## 2. Non-negotiable invariants

1. **The target cannot drift.** The sourced statement, executable model,
   and Lean statement are versioned and hashed. Changing one creates a new
   problem version and requires human approval.
2. **LLM output is never proof evidence by itself.** Prose, code, and proof
   sketches begin as candidates.
3. **Finite testing never implies a universal result.** Every mathematical
   claim-bearing artifact has an exact logical scope or parameter region.
   Metadata artifacts identify their exact subjects by digest.
4. **Generators and validators are separate.** External search code is
   untrusted; accepted conclusions require an independent checker or a
   formal soundness theorem.
5. **Attempts are immutable.** Repairs create new descendants rather than
   overwriting failed attempts.
6. **Every accepted result declares its trust boundary.** In particular,
   uses of Lean's `native_decide` are reported explicitly.
7. **No silent weakening.** A failed proof cannot authorize changing the
   theorem, assumptions, checker, or acceptance policy.
8. **Solved means reproducible.** A proof or refutation must pass a clean,
   pinned verification run without rerunning any LLM.

## 3. Two linked graphs

### 3.1 Mathematical evidence graph

This is an AND/OR graph of mathematical claims and their evidence.

Representative node types:

- `Problem`
- `Definition`
- `Goal`
- `Hypothesis`
- `Experiment`
- `Counterexample`
- `Certificate`
- `Checker`
- `FormalTheorem`
- `Audit`

Representative edges:

- `decomposes_into` (AND)
- `alternative_route` (OR)
- `depends_on`
- `covers`
- `tests`
- `refutes`
- `generalizes`
- `verified_by`
- `formalizes`
- `equivalent_to`
- `derived_from`
- `forks`
- `supersedes`
- `retracts`

Coverage must be machine-readable. For example:

```text
normalized hole bound for m >= 8
├── finite certificate for 8 <= m <= 29
└── affine certificate for m >= 30
```

The parent may be closed only after its children cover the target region
exactly.

The MVP uses a minimal domain-supplied scope interface:

```text
ScopeRef {
  schema_version
  domain_pack_and_version
  normalized_scope_digest
  scope_payload
}

CoverageObligation {
  schema_version
  parent_scope
  child_scopes[]
  relation
}

CoverageCertificate {
  schema_version
  obligation_digest
  certificate_type
  payload_digest
}
```

Supported relations include equality, containment, disjointness, and exact
union coverage. A domain may compute candidate normal forms and coverage
certificates, but a parent claim closes only through the policy-named
coverage validator or a formal coverage theorem. The Phase 2 graph pack
implements integer intervals, finite sets, parity classes, and modular
classes. Phase 10 generalizes this contract without changing its acceptance
semantics.

The minimal persisted claim graph schema is:

```text
Claim {
  schema_version
  claim_digest
  problem_version
  kind
  statement_artifact_digest
  logical_scope
}

EvidenceEdge {
  schema_version
  edge_digest
  kind
  parent_claim_digest
  child_claim_digests[]
  evidence_artifact_digests[]
  assembly_artifact_digest
  coverage_obligation_digest
}

ClosureRecord {
  schema_version
  digest
  claim_digest
  logical_scope
  acceptance_policy_digest
  derived_status
  supporting_edge_digest
  dependency_closure_digest
  closure_validator_digest
  validation_record_digests[]
  coverage_validation_record_digests[]
  audit_record_digests[]
  reproduction_record_digests[]
  timestamp
}
```

Nullable edge fields are omitted when not applicable. Closure is derived by
the following rules:

- an AND decomposition proves its parent only when every required child is
  proved, the checked coverage records close the parent scope exactly, and
  the policy-accepted assembly theorem derives the parent;
- an OR route proves its parent when one complete alternative route satisfies
  its own proof, scope, and assembly obligations;
- proof evidence closes a claim only through the acceptance-policy validators
  required for that evidence type;
- refutation evidence disproves a claim only when a checked source-compatible
  counterexample satisfies every hypothesis and violates the conclusion;
- a `ClosureRecord` records the derivation but never mutates the `Claim` or
  its historical evidence.

The core closure validator is pinned by the acceptance policy. It checks the
full dependency closure, AND/OR rule, assembly theorem, every coverage
certificate and its targeted validation record, and every audit or
reproduction record mandated for that claim by policy. An invalid or stale
reference makes the closure record ineligible.

### 3.2 Execution DAG

Every task attempt is an immutable execution node:

```text
Lean attempt
    -> diagnostic artifact
    -> repair proposal
    -> new Lean attempt
```

The orchestration policy may loop, but the persisted history remains an
append-only DAG. This preserves failed experiments, enables replay, and
prevents hidden state mutation.

Persist execution intent and lifecycle separately:

```text
AttemptRecord {
  schema_version
  attempt_id
  campaign_id
  campaign_spec_digest
  parent_attempt_ids[]
  node_spec_digest
  configuration_digest
  input_artifact_digests[]
  environment_digest
  scheduled_at
}

AttemptEvent {
  schema_version
  digest
  attempt_id
  sequence_number
  event_type
  timestamp
  exit_status
  output_blob_digests[]
  diagnostic_blob_digests[]
  imported_artifact_digests[]
  resource_usage
}
```

Optional event fields are omitted when not applicable. The attempt's current
state is a derived fold over its ordered events. Schema-invalid, crashed, and
rejected outputs are retained as quarantined content-addressed blobs and may
be referenced by diagnostics, but they are never imported as artifacts or
accepted as evidence.

## 4. Problem package and semantic lock

Every conjecture begins with a versioned package containing:

```text
problem.yaml
Spec.lean
sanity tests
executable model
counterexample schema
acceptance_policy.yaml
literature snapshot
```

Required manifest fields:

```yaml
schema_version: 1
id: unique-problem-id
version: unique-problem-version
source:
  citation: ...
  statement_snapshot: ...
  open_status_checked_at: YYYY-MM-DD
parameters:
  variables: [...]
  target_region: ...
formal_target:
  module: ...
  theorem: ...
  specification_hash: ...
acceptance_policy_digest: ...
models:
  executable: ...
  lean: ...
symmetries: [...]
```

The referenced policy is content-addressed:

```text
AcceptancePolicy {
  schema_version
  digest
  version
  validator_registry_digest
  required_validation_capabilities[]
  artifact_validation_requirements[] {
    artifact_kind
    required_capabilities[]
  }
  minimum_trust_classification
  allowed_axioms[]
  native_decide
  lean_version
  mathlib_revision
  result_verification_required
  build_reproduction_required
  independent_second_check_required
}

ValidatorRegistry {
  schema_version
  digest
  validator_entries[] {
    capability
    validator_digest
    implementation_digest
    toolchain_digest
    supported_trust_classification
  }
  reproducer_entries[] {
    level
    runner_digest
    allowed_command_digests[]
    implementation_digest
    toolchain_digest
  }
}
```

This one policy governs success, validators, trust, axioms, native
evaluation, and mandatory reproduction. `ClaimStatus` is always relative to
its digest. Validator capabilities resolve only through the frozen registry
digest, never through the generator or ambient installation.
The artifact-kind map is authoritative. A `NodeSpec` may request additional
validation capabilities but cannot remove any required by that map. An
unmapped artifact kind remains `unverified` and cannot support claim closure.

A campaign policy must equal or strengthen the policy locked by the problem
package. The fieldwise partial order is:

- required validation capabilities may only be added;
- the artifact-kind map is an allowlist. Requirements for an existing kind
  may only gain capabilities. Removing a capability is `weaker`, removing an
  entire kind is stricter because that kind can no longer support closure,
  and adding a previously unmapped kind or changing its schema is
  `incompatible`;
- allowed axioms may only be removed;
- minimum trust may only move upward in the order from `unverified` through
  `lean_kernel_verified` defined in Section 10;
- `native_decide: forbidden` is stronger than `allowed`;
- mandatory reproduction and second-check flags may move only from false to
  true;
- Lean version, Mathlib revision, validator registry, and incomparable
  checker changes are equality-only. Changing them requires a new problem
  version rather than being called a strengthening.

```text
PolicyComparison = equal | stronger | weaker | incompatible
```

The policy comparator emits an immutable comparison record naming every
field. Toolchain or incomparable registry changes return `incompatible`.
Weakening or incompatibility requires a new problem version and cannot
retroactively change an earlier result.

The following three descriptions form the **semantic triangle**:

1. sourced natural-language statement;
2. executable predicate;
3. Lean theorem signature.

Before proof search, the harness must:

- normalize all quantifiers and conventions;
- record the exact negation and counterexample shape;
- run positive and negative sanity examples;
- compare executable and Lean models on small instances;
- create equivalence or transport obligations;
- freeze and hash the specification.

## 5. Artifact and evidence model

Artifacts are immutable and content-addressed.

```text
Artifact {
  schema_version
  artifact_digest
  payload_digest
  kind
  problem_version
  domain_pack_and_version
  logical_scope: ScopeRef | null
  producer_attempt
  parent_artifact_digests[]
  declared_trust_requirements
  provenance
  media_type
}

ValidationRecord {
  schema_version
  digest
  artifact_digest
  validator_digest
  logical_scope
  result
  supported_trust_classification
  toolchain_digest
  acceptance_policy_digest
  timestamp
}

ReproductionRecord {
  schema_version
  digest
  subject_digest
  acceptance_policy_digest
  level
  result
  bundle_digest
  runner_digest
  command_digest
  log_digest
  exit_code
  environment_digest
  toolchain_digest
  timestamp
}

AuditRecord {
  schema_version
  digest
  subject_digest
  acceptance_policy_digest
  check_results[]
  findings[]
  result
  auditor_digest
  toolchain_digest
  environment_digest
  timestamp
}
```

The payload digest identifies the stored bytes and supports deduplication.
The artifact digest identifies the complete typed envelope, including its
provenance and payload reference. Validation and reproduction records are
separate immutable objects retrieved through rebuildable derived indexes.
They never modify the artifact they assess.

A reproduction record satisfies policy only when its runner and command are
pinned together in a reproducer entry of the acceptance policy's validator
registry, its subject and bundle digests match, and the recorded exit result
passes the configured check.
Validation and audit records likewise count only when their validator or
auditor is approved for the required capability in that frozen registry.

All record digests use SHA-256 over the schema-defined canonical UTF-8 JSON
encoding with the record's own identity field omitted. Identity fields are
`digest`, `artifact_digest`, `claim_digest`, or `edge_digest` as declared by
the record schema. Payload digests use the exact stored bytes. If a producer
normalizes a payload, the normalized bytes are stored as the payload and the
original bytes are retained separately in provenance. Array ordering is
significant unless the schema explicitly requires canonical sorting.

Artifact kinds are registered in the stable form `namespace/Kind@version`,
for example `core/Claim@1` or `graphs/WitnessFamily@1`. Core and domain-pack
namespaces are disjoint, and an unknown or colliding kind is rejected during
schema validation. Mathematical claim-bearing artifacts require an exact
`ScopeRef`. Metadata artifacts such as human decisions, literature snapshots,
and reproduction bundles use `logical_scope = null` and identify their
subjects by digest.

Core artifact types:

- `ProblemSpec`
- `FormalStatement`
- `Claim`
- `InstanceTable`
- `CandidateCounterexample`
- `WitnessFamily`
- `LemmaProposal`
- `InformalProof`
- `ExecutableCertificate`
- `FormalSoundnessBridge`
- `LeanModule`
- `BuildEvidence`
- `FailureDiagnostic`
- `CoverageCertificate`
- `HumanDecision`
- `PolicyVersion`
- `StalenessRecord`
- `LiteratureSnapshot`
- `CampaignDossier`
- `ReproductionBundle`

Truth status, validation, trust, audit, and reproduction are orthogonal.
They must not be collapsed into a single confidence field.

```text
ClaimStatus = unresolved | proved | disproved

TrustClassification =
  unverified
  | external_checked
  | lean_native_verified
  | lean_kernel_verified

AuditStatus = unaudited | audited | audit_failed

ReproductionLevel =
  result_verification
  | build_reproduction
  | experiment_regeneration
  | discovery_replay
```

Attempt outputs remain drafts outside the artifact store. The orchestrator
schema-validates them before importing immutable candidate artifacts.

`ClaimStatus` is a derived view for
`(claim_digest, logical_scope, acceptance_policy_digest)` over policy-eligible
`ClosureRecord`s, not over validation records alone. All referenced
validation, coverage, audit, reproduction, and dependency records must remain
eligible. Trust, audit, staleness, eligibility, and reproduction statuses are
likewise derived under named artifact and policy digests. They are never
independently mutable fields. A verified partial theorem is a proved child
claim with an exact scope. It does not change the root conjecture from
`unresolved`. Final reports retain these dimensions separately.

## 6. Research workflow

### Stage A: problem triage

Score candidate problems by:

- mathematical relevance and current open status;
- explicit and executable definitions;
- accessible finite instances;
- symmetry or bounded local structure;
- availability of exact solvers;
- certificate compactness;
- expected symbolic stable range;
- formalization suitability;
- localization of the main bottleneck.

### Stage B: falsification first

Attack the main conjecture and every proposed lemma using a portfolio of:

- brute force;
- SAT with proof logging;
- SMT or Presburger arithmetic;
- ILP/CP-SAT;
- exact branch-and-bound;
- randomized and local search;
- parity, boundary, and degenerate cases;
- hypothesis mutation.

A counterexample candidate must be:

1. independently validated;
2. translated back to the locked source conventions;
3. minimized and canonicalized under relevant symmetries when feasible;
4. accompanied by an explicit reason artifact when minimization or
   canonicalization is skipped;
5. formally checked when practical.

Failure to find a counterexample changes no truth status.

### Stage C: representation search

Search deliberately for compressed coordinates:

- automorphism orbits;
- quotient graphs;
- residues, cyclic gaps, blocks, layers, or fibers;
- rooted local configurations;
- complements and graph transformations;
- gain graphs and forbidden-difference models;
- invariant signatures and repeated UNSAT cores.

Each transform declares and proves the exact semantic direction used by the
argument. Both directions are required only when the evidence graph labels
the transform `equivalent_to`. A one-way reduction records any loss of
completeness and may support only the conclusions justified by its proved
direction.

### Stage D: certificate harvesting

Computations should emit explanatory objects rather than Booleans:

- canonical witnesses;
- common-neighbor or deletion witnesses;
- extremal configurations;
- obstruction graphs;
- solver assignments and proof logs;
- minimal UNSAT cores;
- branch traces;
- forced-domain information.

### Stage E: certificate generalization

Normalize certificates by symmetry, cluster their shapes, and fit templates
in a restricted language:

- affine expressions;
- integer intervals;
- modular classes;
- piecewise cases controlled by inequalities;
- finite-state transitions;
- local reducibility rules.

Use counterexample-guided inductive synthesis:

1. fit a template on discovery instances;
2. test held-out and adversarial parameters;
3. ask an exact solver for a violation;
4. refine the template or case partition;
5. verify a symbolic stable range;
6. exhaust the remaining finite range.

Rank templates by a Pareto score involving coverage, description length,
exception count, proof leverage, verification cost, and formalization cost.

### Stage F: proof architecture

Decompose the root theorem into named obligations. Every decomposition
requires:

- explicit child claims;
- an assembly theorem showing that the children imply the parent;
- exact case or parameter coverage;
- paired falsification jobs for new lemmas.

Maintain alternative proof branches when they are genuinely independent.

### Stage G: formal verification

Formalize stable reductions and certificate interfaces early. The standard
checker pattern is:

```lean
def checkCertificate (c : Certificate) : Bool := ...

theorem checkCertificate_sound
    (h : checkCertificate c = true) :
    CertificateSemantics c := ...

theorem certificateSemantics_implies_target
    (h : CertificateSemantics c) :
    Target := ...
```

Recommended Lean project layering:

```text
Spec.lean
Sanity.lean
Reduction.lean
CertificateFormat.lean
Checker.lean
CheckerSound.lean
CertificateData.lean
CertificateRun.lean
Transport.lean
Main.lean
```

External SAT, SMT, CAS, Python, and C++ tools are untrusted generators.
Lean checks their outputs or a proof-producing log. Prefer:

- direct witness checking for satisfiable/existential results;
- LRAT or an equivalent checked proof log for SAT unsatisfiability;
- formally bridged exhaustive checkers for CSPs;
- exact identities or certified bounds from CAS tools;
- primal and dual certificates for optimization results.

### Stage H: adversarial audit

Before completion:

- validate every accepted dependency through the policy-named acceptance
  path and, where feasible, an independently implemented second checker;
- mutation-test certificates and witnesses;
- verify all case and parameter coverage;
- build from a clean pinned environment;
- audit transitive Lean axioms;
- reject `sorry`, `admit`, project axioms, and unexpected imports;
- report `native_decide`, custom implementations, and other TCB expansion;
- repeat the literature-status search;
- produce a reproduction bundle.

## 7. Agent roles

- **Coordinator:** owns the frontier, dependencies, and budgets.
- **Specifier:** creates and locks the semantic triangle.
- **Falsifier:** attacks claims and minimizes counterexamples.
- **Structuralist:** searches for symmetries and useful representations.
- **Certificate miner:** extracts witnesses and synthesizes templates.
- **Proof architect:** proposes reductions and alternative proof routes.
- **Formalizer:** proves semantic bridges, checker soundness, and assembly.
- **Skeptic:** attacks lemmas and audits missing cases.
- **Reproducibility auditor:** verifies provenance, trust, and clean replay.
- **Router:** allocates compute to the highest-value next action.

Artifact generation and acceptance are separate processes. A generator
cannot promote its own output. Acceptance requires the validator named by
policy, such as an independently implemented checker, a formally proved
checker, or kernel replay. Different agent names, model agreement, or
agreement among unverified solvers does not establish independence. Agents
exchange typed artifacts and diagnostics, not unrestricted conversation
histories.

## 8. Scheduling policy

Initially prioritize frontier actions by:

```text
(root leverage * probability of progress * checkability
 + information gain + reuse value + diversity bonus)
/ expected cost
```

Scheduling rules:

- prioritize unresolved leaf claims;
- run independent obligations in parallel;
- cache deterministic nodes by input and configuration hash;
- cap retries by diagnostic class;
- deduplicate equivalent attempts;
- penalize correlated strategies;
- treat failures that produce new counterexamples, cores, or diagnostics as
  progress;
- switch representation or decomposition after repeated non-informative
  failures.

Do not use LLM confidence or agent voting as mathematical evidence.

## 9. Software architecture

Recommended MVP stack:

- Python;
- Pydantic and JSON Schema;
- SQLite in WAL mode;
- filesystem content-addressed storage;
- local asynchronous DAG execution;
- isolated Git worktrees for source-state separation only;
- an actual sandbox or container with filesystem, process, network, and
  resource controls for untrusted execution;
- network disabled by default, with an explicit least-privilege policy for
  every node that enables it;
- pinned toolchain and dependency manifests;
- provider-neutral LLM adapters;
- batch Lean builds initially;
- Markdown/JSON audit reports.

Suggested layout:

```text
proofgraph/
  core/
    models.py
    artifacts.py
    ledger.py
    scheduler.py
    coverage.py
    sandbox.py
    trust.py
    audit.py
  nodes/
    falsifier.py
    structuralist.py
    certificate_miner.py
    proof_architect.py
    formalizer.py
    verifier.py
    literature.py
  domains/
    graphs/
      structures.py
      canonicalize.py
      symmetry.py
      search.py
      witnesses.py
      lean_bridge.py
  workflows/
  problems/
  benchmarks/
```

Each executable node declares:

```text
NodeSpec {
  schema_version
  id
  version
  implementation_digest
  domain_pack_and_version
  input_types
  output_types
  deterministic
  resource_limits
  network_policy
  required_validation_capabilities[]
  retry_policy
  toolchain_digest
}
```

Inputs are read-only. A task writes only to an isolated output directory;
the orchestrator schema-validates and hashes outputs, then imports them as
candidate artifacts. The acceptance policy resolves the concrete validators
for the declared capabilities. Only those validators may promote the
artifact's evidence under that policy.

## 10. Formal trust policy

At minimum, distinguish:

| Classification | Meaning |
|---|---|
| `unverified` | Informal or experimental result only |
| `external_checked` | Checked only by an external executable |
| `lean_native_verified` | Lean soundness bridge, with compiled evaluation in the TCB |
| `lean_kernel_verified` | Replayed without unexpected axioms or native evaluation |

The theorem-level auditor records:

- exact theorem name and rendered type;
- specification digest;
- Git commit and dirty patch;
- Lean and Mathlib revisions;
- imported dependency closure;
- transitive `#print axioms` output;
- certificate and solver hashes;
- compiler/platform data for native checks;
- verification commands and resource usage.

## 11. Completion criteria

### Proof

A problem is proved only when:

- the exact locked source theorem is represented;
- all obligations and parameter regions are covered;
- every computational certificate in the accepted root theorem's transitive
  dependency closure has a checked soundness bridge;
- the unconditional top-level Lean theorem builds;
- the axiom report satisfies the configured acceptance policy;
- offline result verification and clean pinned build reproduction succeed;
- the literature status has been refreshed.

### Disproof

A problem is disproved only when:

- a source-compatible witness is supplied;
- the witness satisfies every hypothesis and violates the conclusion;
- it passes an independent checker or formal witness theorem;
- it is minimized and canonicalized when feasible;
- offline result verification and clean pinned build reproduction succeed;
- the literature status has been refreshed.

Otherwise the status is `unresolved`, with the remaining obligations and
best evidence retained.

## 12. Implementation roadmap

### Phase 0: historical traces

Reconstruct timestamped evidence graphs for:

- Seymour's Second Neighborhood Conjecture at degree 8;
- the odd-parameter doubly saturated Ramsey family.

Record the artifact available at every stage, decisive transitions, failed
approaches, and final trust path. Withhold later artifacts when constructing
replay benchmarks. Also record known later refinements, planted false
refinements, and leakage-free snapshots for future theory-discovery tests.

Before replay, freeze a withholding manifest containing artifact digests,
parameter sets, allowed knowledge snapshots, budgets, and success thresholds.

Exit condition: both traces pass a documented completeness checklist, their
withholding manifests are frozen, and every event is labelled as
contemporaneous or reconstructed rather than presented as original telemetry.

### Phase 1: runtime MVP

- schemas and immutable artifact store;
- SQLite event ledger;
- claim graph and execution DAG;
- local executor with cache, resume, limits, and isolation;
- frozen problem manifests;
- basic proposer, verifier, and report nodes.

Exit condition: one known-true and one known-false synthetic problem run end
to end. Their result verification and pinned builds reproduce offline without
an LLM.

### Phase 2: graph-theory domain pack

- canonical graph serialization and isomorphism reduction;
- graph-family and local-configuration generators;
- standard graph predicates and witness formats;
- SAT/ILP/branch-and-bound adapters;
- counterexample minimization;
- circulant, residue, gap, fiber, and local-neighborhood transforms.

Exit condition: both completed projects can be represented as typed claim
graphs with executable validators.

### Phase 3: discovery and CEGIS

- diverse falsifier and structuralist nodes;
- canonical certificate collection;
- affine, interval, modular, and finite-state template synthesis;
- stable-range splitting;
- adversarial parameter generation;
- candidate Pareto frontier and strategy deduplication.

Exit condition: under the frozen withholding manifest, the harness meets the
preregistered recovery threshold for the named intermediate certificates.

### Phase 4: Lean assurance gate

- locked specification modules;
- conditional assembly and coverage theorems;
- certificate-checker and transport templates;
- proof-state diagnostics and bounded repair;
- clean-build, axiom, dependency, and TCB audits;
- reproducibility attestations.

Exit condition: both golden projects produce unconditional audited root
theorems through the harness.

### Phase 5: evaluation

Benchmark against:

- a monolithic LLM prompt;
- a fixed linear pipeline;
- ProofGraph without falsification-first;
- ProofGraph without certificate harvesting;
- ProofGraph without an independent skeptic;
- early versus late formalization.

Include known true and false problems, hidden counterexamples, mutated
statements, corrupted certificates, missing parameter regions, and hidden
trust violations.

Use the metric definitions in Section 19. The initial evaluation must at
least report verified proof, disproof, and exact partial-result rates,
seeded false accepts, offline result verification, pinned build reproduction,
expert interventions, resource cost, and time to first useful validated
artifact.

Exit condition: all frozen baselines and ablations have run, seeded false
accepts are zero, and a versioned evaluation report gives complete counts or
preregistered confidence intervals together with every failed reproduction.

### Phase 6: prospective research

Freeze the architecture version from Phases 0 through 5, benchmark corpus,
acceptance policy, knowledge snapshot, and evaluation protocol before selecting
the prospective targets. Run that version on timestamped open graph problems.
Later architectural changes create a separately versioned evaluation cohort
rather than retroactively changing the frozen experiment.

A framework paper should contain systematic benchmarks and ablations plus at
least one formally verified theorem, counterexample, or exact partial result
meeting the frozen reportability policy after the design was frozen.

Exit condition: at least one preregistered prospective campaign reaches a
`CampaignOutcome` and produces an independently replayable dossier, whether
the outcome is proved, disproved, partial, or unresolved.

### Phase 7: research workbench and proof CI

This phase operationalizes the existing semantic lock, evidence graph, and
audits for daily research use. It does not change their mathematical
meaning.

Build:

- claim, evidence, and parameter-coverage exploration;
- explicit, typed human approval records;
- branch, fork, comparison, and merge operations that create new immutable
  nodes;
- theorem-signature, specification-hash, and dependency diffs;
- dependency-impact analysis and append-only staleness records;
- CI checks for exact coverage, Lean builds, axioms, acceptance policy, and
  mandatory reproduction levels;
- campaign pause, resume, comparison, and budget inspection;
- editor links for Lean obligations and diagnostics.

CI may detect a changed signature or digest. It must not claim semantic
equivalence automatically. An intentional change requires a new problem
version, a formal transport or equivalence proof where appropriate, and the
configured human approval.

Staleness changes only a derived eligibility view. It never deletes or
rewrites the old certificate, its validation records, or the historical
policy under which it was accepted.

Entry gate: Phase 6 has completed at least one prospective campaign.

Exit gate: on both golden projects, seeded specification drift, stale
certificates, missing coverage, prohibited axioms, and unreproducible builds
are rejected. A second researcher can inspect, fork, resume, merge, and
reproduce a proof route without manually editing the ledger or mutating its
history.

### Phase 8: reusable verification fabric

Generalize the problem-specific solver adapters allowed in Stage G into
versioned, verifier-backed capabilities.

Build reusable checked interfaces for:

- satisfiable SAT models and LRAT-style unsatisfiability proofs;
- supported SMT proof formats or explicitly delimited formal fragments;
- pseudo-Boolean and optimization primal and dual certificates;
- exhaustive-enumeration and branch-coverage certificates;
- exact CAS identities and bounds;
- graph isomorphism and automorphism certificates where practical;
- streaming verification of certificates too large to load at once;
- shared Lean libraries for parser correctness, checker soundness, and
  transport to mathematical claims.

Every adapter declares its input format, logical scope, limits, parser and
checker digests, supported trust capabilities, and adversarial conformance
suite.
Malformed, truncated, and deliberately corrupted certificates must be part
of promotion testing.

Entry gate: at least two problem-specific adapters expose duplicated
certificate parsing or checker machinery, and both have passed the Phase 4
audit path.

Exit gate: at least three materially different certificate families from at
least two solver classes replay through pinned checkers on held-out
problems. Mutation testing produces zero seeded false accepts, and every
accepted conclusion receives the configured trust classification.

### Phase 9: cumulative mathematical memory

Entry gate: at least five campaigns across at least two problem families end
in frozen capsules, telemetry completeness exceeds the threshold fixed in
the phase manifest, and neither of the two most recent campaigns required a
breaking artifact-schema change. `Partial` and `Unresolved` campaigns count
when they satisfy the capsule contract in Section 18.

The first memory release is graph-pack scoped. Every registry entry is
namespaced by domain-pack identifier and version, which the core treats as
opaque. Cross-domain retrieval remains disabled until the Phase 10 contract
and conformance suite pass.

Build a provenance-preserving registry of:

- representations and semantic bridges;
- reductions, decompositions, and assembly theorems;
- certificate schemas, checkers, and soundness theorems;
- verified lemmas with exact definitions and parameter scopes;
- successful strategies and their applicability conditions;
- failed approaches, minimized counterexamples, and normalized diagnostics;
- reproduction bundles and benchmark packages;
- source, license, visibility, trust, and compatibility metadata.

All reuse follows the normative protocol in Section 17. Retrieval proposes
candidates only, and deterministic execution caching remains separate from
semantic cross-project retrieval.

Every evaluation fixes a chronological cutoff and knowledge-snapshot digest.
Retrieval and training may use only artifacts admitted before that cutoff.
Target-derived, post-cutoff, and intentionally withheld artifacts are
excluded.

Exit gate: on a preregistered held-out suite with a fixed budget, baseline,
knowledge snapshot, primary metric, and replication rule, registry-assisted
runs improve the primary metric without a core runtime modification. Seeded
false accepts remain zero, offline result verification, pinned build
reproduction, and trust-policy compliance do not regress, and holding
attempted candidates fixed yields identical acceptance decisions with
retrieval enabled or disabled.

### Phase 10: domain-pack SDK and adjacent domains

Turn the Phase 2 graph pack into the first implementation of a public,
versioned domain-pack contract. A pack supplies:

```text
DomainPack {
  schema_version
  id
  version
  object_schemas
  parameter_scope_language
  scope_normalizer
  coverage_certificate_types
  required_coverage_validation_capabilities
  coverage_soundness_bridges
  executable_semantics
  canonicalizers
  symmetry_actions
  generators
  witness_and_certificate_types
  representation_transforms
  solver_encodings
  lean_bridges
  sanity_and_conformance_suite
}
```

The core may request candidate normal forms, comparisons, intersections, and
unions from a pack, but it accepts scope or coverage conclusions only through
the policy-named checked certificate path or a formal coverage theorem. It
must not import private domain logic.

Entry gate: the graph pack has a reviewed public-boundary draft, and an
isolated spike for a second domain demonstrates which parts of that interface
are genuinely shared before the contract is frozen.

Incubate packs outside the core and add domains one at a time in this order:

1. directed graphs, hypergraphs, and set systems;
2. additive combinatorics over finite groups;
3. coding theory, designs, and finite geometry;
4. finite algebra and certificate-rich discrete optimization.

Exit gate for each pack: it passes the public conformance suite, uses no
private core bypass, and runs one known-true and one known-false benchmark
with frozen reference evidence end to end. At least one result must pass
formal verification. The new pack must not require changing the execution,
artifact, trust, or claim graph semantics.

### Phase 11: adaptive long-running campaigns

Add checkpointed, budgeted, multi-day portfolio execution. Local execution
remains the reference implementation. Administratively controlled private
workers may be added behind the same executor interface only when measured
workloads justify them. External, untrusted, and federated workers remain
deferred to Phase 13.

Build:

- durable checkpoints, crash recovery, cancellation, and resumption;
- strategy portfolios with explicit cost and diversity budgets;
- canary tasks, exploration quotas, cost ceilings, and rollback;
- normalized problem, claim, representation, strategy, and diagnostic
  features;
- retrieval-assisted routing and, only after sufficient data exists,
  contextual-bandit or learned scheduling;
- explicit escalation nodes for human decisions that cannot be inferred
  safely.

A scheduler may choose which valid action to attempt. It cannot change a
validator, theorem, acceptance policy, or claim status. Record
random seeds and action propensities so scheduling experiments can be
audited.

Entry gate for learned routing: a frozen corpus manifest containing at least
500 telemetry-complete attempts across at least five campaigns and two
problem families, a temporally separated evaluation set, and a hand-written
policy baseline. Different configured minima require a new evaluation
protocol version rather than an informal exception.

Exit gate: under an equal prospective budget, a frozen adaptive scheduler
improves the preregistered primary metric over the hand-written policy. Seeded
false accepts remain zero. Offline result verification, pinned build
reproduction, trust-policy compliance, and trust-boundary size satisfy their
preregistered non-regression limits. Replacing the scheduler while holding
attempted artifacts fixed must leave every acceptance decision unchanged.

### Phase 12: verified theory discovery

Extend the objective from proving one locked conjecture to proposing and
testing a lattice of related statements, including:

- sharp thresholds and constants;
- extremal examples and classifications;
- stability statements;
- stronger conclusions or weaker sufficient hypotheses;
- corrected conjectures after a counterexample;
- parameterized theorem families and exact partial regions.

Candidate statements are generated in typed, restricted grammars and linked
by explicit implication or strength relations. Any strengthening,
weakening, or correction is a new proposed `Problem` version. It does not
alter the original target and requires human approval before becoming an
active formal target. A claimed sharp bound requires both the bound and an
attaining family or counterexample.

Entry gate: recover withheld known refinements on historical traces without
statement leakage, and reject planted attractive but false refinements.

Exit gate: under a preregistered prospective protocol, produce a formally
verified derived result that meets the frozen reportability criteria and
whose complete provenance can be reconstructed. Then obtain a human-reviewed,
timestamped literature snapshot and significance decision. Report novelty as
a human judgment and the original target status independently.

### Phase 13: community infrastructure and independent verification

Distribute the local packages and reproduction bundles created by earlier
phases without weakening immutability or trust.

Entry gate: local capsules have been independently reproduced in two clean
environments, and schema compatibility has remained stable across the release
interval named in the Phase 13 manifest.

Build, in this order:

1. signed, citable, offline reproduction capsules and referee mode;
2. append-only package submission, supersession, correction, and retraction;
3. a public plugin SDK and compatibility suite;
4. sandboxed third-party plugin execution;
5. access-controlled private projects and embargoed artifacts;
6. remote untrusted workers and read-only registry federation;
7. archival and journal integration.

Every external package is hostile input. Network access is least-privilege,
network-derived data is snapshotted as untrusted input, and remote worker
attestations are provenance rather than mathematical evidence. Acceptance
still occurs through pinned validators under the receiving acceptance policy.
Signatures and attestations authenticate provenance only. They never elevate
mathematical trust.

Gate each rollout step on schema-migration tests, security review,
permission isolation, benchmark-contamination controls, and independent
clean replay on two environments.

Exit gate: an external group can verify and cite a release offline without
network access or an LLM. The documented threat model, least-privilege tests,
independent security review, and versioned adversarial suite have no
unresolved critical finding, and every seeded corrupt package is rejected as
mathematical evidence.

## 13. Deferred work

The post-Phase-6 roadmap is not authorization to build future features in
the MVP. Defer them to the first phase that has an evidence-based need:

| Capability | Earliest phase |
|---|---:|
| research workbench and proof CI | 7 |
| reusable solver-verification families | 8 |
| cross-project memory and registry | 9 |
| additional finite mathematical domains | 10 |
| private distributed execution and learned scheduling | 11 |
| derived-conjecture generation | 12 |
| public plugins, federation, and hosted collaboration | 13 |

The following are conditional horizons, not committed roadmap items:

- a universal mathematical DSL;
- unrestricted multi-agent chat;
- general autonomous theorem proving;
- model training before a large, provenance-clean trace corpus exists;
- multiple proof assistants before Lean support and interfaces are mature;
- analytic, continuous, or other domains without useful exact certificate
  models;
- infrastructure such as Kubernetes before local profiling demonstrates a
  real scaling need;
- automatic decisions about novelty, significance, priority, or authorship.

## 14. First implementation milestone

Implement this milestone together with the mandatory extension hooks in
[Section 16](#16-architectural-hooks-to-preserve-during-the-mvp). Stop at the
Phase 1 exit condition until the roadmap is explicitly advanced.

Create ProofGraph as a separate repository and implement one minimal loop:

```text
locked problem manifest
    -> immutable claim/execution graphs
       ├── counterexample search
       │      -> independent witness validation
       │      -> candidate refutation closure
       └── certificate discovery
              -> Lean verification
              -> candidate proof closure
    -> acceptance-policy, trust, and dependency audit
    -> offline result verification and pinned build reproduction
    -> accepted proof or refutation with reproduction bundle
```

The Phase 1 milestone uses only the known-true and known-false synthetic
problems in its exit condition. After Phase 2 begins, use the Ramsey project
as the first golden replay and the Seymour degree-8 project as the second.
Those replays are Phase 2 work and do not complete until the Phase 4 gate.
The Seymour repository path and fixed commit will be needed then.

## 15. Long-term scope and mature campaign contract

The credible end state is a verified research operating system for
computationally structured mathematics. It is not a universal autonomous
mathematician. Humans choose problems, approve exact meanings, set trust and
resource policies, and judge novelty and significance. ProofGraph conducts
structured search and accepts conclusions only through deterministic
evidence.

A mature campaign begins from:

```text
CampaignSpec {
  schema_version
  digest
  campaign_id
  version
  problem_version
  root_claim
  knowledge_snapshot
  budget
  stop_policy
  acceptance_policy_digest
  tool_and_model_policy
  network_policy
  human_approval_policy
  publication_policy
}
```

`CampaignOutcome` is distinct from `ClaimStatus`:

```text
CampaignOutcome = proved | disproved | partial | unresolved
```

It is derived from the root claim's policy-relative status, accepted
descendant claims, the frozen publication policy, and the stop policy.
`Proved` or `Disproved` takes precedence whenever the root closes. `Partial`
and `Unresolved` both retain root `ClaimStatus = unresolved`.

A campaign terminates with exactly one outcome:

1. **Proved:** the locked root claim has an accepted formal theorem and
   reproduction bundle.
2. **Disproved:** a source-compatible counterexample has an accepted formal
   witness theorem or independently checked witness bundle.
3. **Partial:** the root remains unresolved, and at least one accepted,
   exact-scope child or derived result satisfies the reportability criteria
   frozen in `publication_policy`.
4. **Unresolved:** the root remains unresolved and no accepted descendant
   satisfies the reportability criteria. The dossier may still contain
   accepted internal lemmas and refuted candidate lemmas. It records the
   remaining frontier, strongest validated artifacts, failed strategies,
   resource use, and concrete blockers.

Budget exhaustion, repeated non-informative failure, or lack of a productive
representation yields `Partial` or `Unresolved`, never an inferred truth
value. A useful unresolved dossier is a valid research output.

The following always require explicit human action:

- approving or changing the semantic triangle;
- activating a strengthened, weakened, or corrected target;
- approving a new version of the acceptance, network, budget, or publication
  policy before affected execution;
- making novelty, significance, publication, priority, and authorship
  judgments;
- releasing private or embargoed artifacts.

Policy changes are never retroactive. Existing evidence must be revalidated
under the new policy, and a weaker policy cannot reclassify a completed
release in place.

## 16. Architectural hooks to preserve during the MVP

An extension hook means a stable boundary and sufficient metadata, not an
implementation of the future feature. Preserve the following from the
first runtime version:

- `schema_version` on every persisted record and namespaced artifact kinds;
- canonical serialization and stable content digests;
- append-only events with derived indexes that can be rebuilt completely;
- versioned interfaces for domains, generators, validators, schedulers,
  executors, storage, and reports;
- a local executor behind a transport-neutral interface;
- a filesystem content-addressed store behind a storage interface;
- structured trust, validation, audit, and reproduction records rather than
  a Boolean success flag;
- typed human decisions, approvals, and policy-version changes;
- exact dependency invalidation keyed by problem and artifact versions;
- raw diagnostics together with normalized diagnostic classes;
- toolchain, platform, seed, code, model, and validator provenance;
- versioned benchmark suites and explicit knowledge snapshots;
- a core runtime that imports no graph-specific implementation code.

Draft editor or user-interface state may be mutable. Promotion always
creates a new immutable artifact. Corrections, forks, merges, and
retractions create new objects linked by edges such as `derived_from`,
`forks`, `supersedes`, or `retracts`. Existing bytes and validation records
are never rewritten.

Record attempt telemetry from the MVP even though learned scheduling is
deferred:

```text
AttemptTelemetry {
  schema_version
  timestamp
  attempt_id
  campaign_id
  campaign_spec_digest
  problem_version
  claim_digest
  domain_pack_and_version
  problem_features
  problem_feature_extractor_digest
  claim_features
  claim_feature_extractor_digest
  representation_ids[]
  strategy_id
  scheduler_policy_digest
  candidate_action_digests[]
  selected_action_digest
  selection_probability
  budget_state_before
  budget_state_after
  node_spec_digest
  tool_and_model_versions
  validator_digest
  random_seed
  input_digests[]
  output_digests[]
  outcome
  diagnostic_class
  diagnostic_classifier_digest
  raw_diagnostic_digest
  coverage_delta
  reused_artifacts[]
  human_interventions[]
  token_cost
  compute_cost
  wall_time
  peak_memory
}
```

Feature extraction and normalized diagnostic classification may evolve.
Store their version identifiers and retain the raw source data so later
versions can be recomputed without rewriting history.

## 17. Cross-project reuse protocol

Cross-project memory is a proposal mechanism. Importing an artifact never
means accepting its conclusion automatically.

For every proposed reuse:

1. retrieve a candidate using theorem shape, domain features,
   representation tags, or past diagnostics;
2. resolve the exact source artifact, definitions, parameter scope,
   dependency closure, and trust record;
3. compare the source and target semantic fingerprints;
4. create explicit substitution, compatibility, and transport obligations;
5. replay the artifact and its validators under the target policy;
6. import a new target-project artifact linked to the source provenance;
7. measure whether reuse saved cost or expert work.

Verified components suitable for reuse include:

- formal definitions and equivalence bridges;
- quotient, symmetry, gap, residue, fiber, and local-configuration
  transforms;
- certificate formats and checker-soundness theorems;
- exact solver encodings and proof-log parsers;
- assembly and parameter-coverage theorems;
- minimized counterexamples to failed lemma schemas;
- proof-state repair patterns whose preconditions are machine-readable.

Retrieval indexes, embeddings, learned similarity, and strategy scores are
derived and untrusted. A receiving project accepts only a replayed artifact
whose explicit dependencies and transport obligations close.

## 18. Reproduction, review, and publication contract

Keep four levels of reproducibility distinct:

1. **Result verification:** deterministically check the final proof or
   counterexample. This is mandatory, offline, and should be inexpensive
   whenever practical.
2. **Build reproduction:** rebuild formal modules and checkers from pinned
   sources and toolchains. This is mandatory for completion.
3. **Experiment regeneration:** rerun searches that produced tables,
   certificates, or witnesses. This is desirable but may be expensive.
4. **Discovery replay:** rerun stochastic solvers, schedulers, and LLM calls.
   This is useful for evaluating the research process but is never required
   to trust the mathematical result, and exact trajectory identity is not
   expected.

A referee-ready capsule contains:

- the source statement snapshot and locked problem manifest;
- the rendered Lean theorem signature and specification digest;
- the claim-dependency and parameter-coverage graph;
- all required certificates and formal source modules;
- toolchain locks, dependency closure, and build environment;
- validator digests, trust classification, and transitive axiom audit;
- commands for offline result verification and clean build reproduction;
- expected artifact hashes and resource requirements;
- provenance, license, citation, supersession, and retraction metadata.

The evidence graph may generate dependency diagrams, certificate tables,
computational-method sections, formal-verification appendices, and a paper
outline. Generated exposition is never itself mathematical evidence, and
the paper must not claim a stronger scope or trust level than the accepted
root artifacts.

## 19. Future evaluation and research program

After the initial Phase 5 evaluation, maintain a growing, time-stamped test
program containing:

- historical replays with later decisive artifacts withheld;
- certificate-generalization tasks with adversarial held-out parameters;
- semantic traps, corrupted certificates, missing parameter strips, and
  hidden trust violations;
- equal-budget comparisons of monolithic, linear, free-chat, and typed
  claim-graph orchestration;
- early-versus-late formalization studies;
- chronological retrieval and scheduling evaluations with frozen knowledge
  snapshots;
- preregistered prospective campaigns on genuinely open problems.

Primary long-term measurements are:

- formally verified proof, disproof, and exact partial-result rates;
- seeded false-accept rate, targeted at zero;
- root-claim and parameter coverage;
- time and cost to first useful validated artifact;
- expert interventions and formalization effort;
- transfer benefit from reused components;
- clean offline reproduction by an independent environment;
- certificate size, checking time, and trust-boundary size;
- scheduler improvement under equal budgets without changed acceptance;
- performance on temporally held-out problems without knowledge leakage.

The likely publication sequence is:

1. a systems and benchmark paper on typed evidence graphs, semantic locks,
   trust, replay, and ablations;
2. a methods paper on certificate generalization, stable-range synthesis,
   and counterexample-guided refinement;
3. a formal-methods paper if the reusable solver-verification fabric makes a
   technically new contribution;
4. a learning-to-route paper only after a sufficiently large,
   provenance-clean trace corpus exists;
5. separate mathematics papers for every substantive new theorem,
   counterexample, or classification.

The north-star demonstration is a frozen prospective campaign on a new
problem, using no problem-specific change to the core, that returns a novel
formally verified result or a substantial exact partial theorem together
with an independently replayable capsule.
