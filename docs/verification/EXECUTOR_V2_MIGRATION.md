# Executor V2 additive migration contract

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

Status: experimental implementation contract on `dev/framework-performance`
as of 2026-08-28. No verifier approval, authority-state enablement, or
production authority is established by this document.

This document records the audited migration boundary for a future
`LocalExecutorV2`. It is intentionally non-authorizing. Source code, passing
tests, capability probes, package locks, configuration records, and this
document do not by themselves review or approve an executor or permit it to
create mathematical authority.

The migration is additive. Historical V1 records keep their original meaning,
and a V2 implementation must remain outside claim closure until a new evidence
chain, package, exact deployment review, owner approval, and authenticated
state enablement have all been completed.

## Decision

Build a new executor generation and collect qualification evidence for it
without modifying, widening, or reinterpreting the existing generation. Start
with a Linux V2 implementation, because the historical Linux implementation
exposes the concrete compatibility baseline and because its newly identified
launcher caveat must be removed in a successor rather than patched under an
old identity. Treat native Darwin as a separate deployment review against the
same verification-quality contract, not as a label added to a Linux approval.

An authority-capable successor must have all of the following:

- an exact executor implementation and isolation identity;
- an identity-bearing, isolated verifier runner;
- immutable execution evidence for validator, audit, and reproduction stages;
- a distinct closure route and record generation;
- a locked implementation, critical toolchain, policy, registry, and declared
  deployment-environment boundary;
- one exact platform-specific reviewed deployment retaining the operational
  qualification evidence;
- one owner-issued `VerifierApprovalV3` binding that review, scope, validity
  window, and run configuration; and
- authenticated V3 authority state that currently enables that approval.

Until every item exists and passes its gates, V2 execution is shadow evidence
or authority-inert qualification evidence only.

## Historical V1 preservation boundary

The following identities are historical facts and must remain exact:

| Component | Interface / backend | Historical exact identity |
| --- | --- | --- |
| `LocalExecutor` | `core.executor/1`; `linux-landlock-seccomp/1` | `sha256:3c18e7a4766b232d17966e0e83c554258e7e8123c8ab9dee06c70982439b6293` |
| `BoundedLocalCampaignExecutor` | `core.campaign-executor/1`; `linux-landlock-seccomp/1` | `sha256:7c93ce8f99028d7fd7c157891640ebf1ecec2ae80e372a4bdfc89afda85f40a1` |
| reproduction V1 issuer | `proofgraph.reproduction/1` implementation closure | `sha256:0006b0ad659a32e5c306d40ff74ea63bcc543900a8f04bc664376444c67c9785` |

`tests/test_reproduction_v2.py` also freezes these V1 source bytes:

| Historical file | SHA-256, without the `sha256:` prefix |
| --- | --- |
| `src/proofgraph/bundle.py` | `588517a9c0231f0958e706610382a23437bb451d9251e29fe235b3ca066ec879` |
| `src/proofgraph/reproduction.py` | `ac4cae0dcc4c92172183a6b4dff10164332221339c2346caf484032a58a27c31` |
| `src/proofgraph/models.py` | `7c901ee74c54e847c6952ae21f232518f302c56bcefcee0177682fe4823cc28f` |
| `src/proofgraph/policy.py` | `3b1cff8f83cf5f56cff3f38e181b81cc204b1841af77f05df2ed32e6f24ee692` |
| `src/proofgraph/closure.py` | `b5a4ef793ea6172b82ee44df94aabca74ed6507c8f3c724d3ba7e9d5638f8b94` |
| `src/proofgraph/runtime.py` | `48384885b71c0ea8ea117318924b05ac8d280f6bb0f4362791b34c7e1446f975` |

These values identify the retained V1 implementation, not every source file
in the composed checkout. The networked-collaboration branch updates
`bundle.py`, `models.py`, and other core sources. The historical source-hash
test therefore cannot establish V1 runtime equivalence for this checkout;
replay that runtime with its retained original build. Do not update the
historical hash constants or package locks to bless the changed sources.
New V2 deployments must bind and qualify the current composed source closure.

Preservation therefore means all of the following:

1. Do not edit V1 source bytes under an existing identity or update the frozen
   values to make an incompatible change appear compatible.
2. Do not change the exact-type gates in `runtime.py`, `reproduction.py`, or
   `closure.py` to accept `LocalExecutorV2`, a subclass, or a structural
   implementation.
3. Do not make a V2 parser or resolver issue an existing V1 record kind with a
   new interpretation.
4. Do not allow a V1 snapshot, `ClosureRepository`, `ClosureRecord`, package
   approval, or claim-status query to consume V2 evidence.
5. Do not relock a historical package against V2 source. A successor uses new
   package, profile, version, implementation-closure, and lock identities.
6. Do not export V2 through an import surface included in a historical
   implementation closure. In particular, adding an export to a frozen
   `__init__.py` or registering V2 in the frozen runtime is not an additive
   change merely because the new implementation lives in another file.
7. Keep old records replayable and retain their original authority status. A
   newly discovered V1 weakness is documented and fixed in V2; it does not
   silently rewrite historical evidence.

The exact gates that enforce this boundary include the `LocalExecutor` check in
`runtime.py::run_validator_stage`, the exact executor and receipt checks in
`reproduction.py`, and the exact `ValidationExecutionSnapshot` and
`ReproductionExecutionSnapshot` checks in `closure.py`.

## Existing reproduction V2 is not this migration

`src/proofgraph/reproduction_v2.py` is already an additive command and evidence
experiment for bounded semantic nonzero exits. It requires the exact
`BoundedLocalCampaignExecutor`, reuses the V1 `ReproductionRecord` and
`ReproductionExecutionRecord` wire models, and explicitly states that its
snapshot is not closure-authorizing.

That meaning must be preserved. A future reproduction path that participates
in an executor-successor closure must use generation 3 names and distinct wire
records; it must not widen or reinterpret `reproduction_v2.py`.

## Current safe implementation scope

Before approval, work may implement and exercise the following on this
experimental branch:

- a new, additive `LocalExecutorV2` and private helper with new interface,
  isolation, configuration, and implementation digests;
- isolated absolute helper launch, pre-execution identity checks, bounded
  diagnostic capture and output harvesting, fail-closed resource controls, and
  adversarial capability probes;
- canonical environment and qualification-evidence records that are explicitly
  pre-approval and cannot enable themselves;
- factory-sealed validator, audit, and reproduction evidence that can enter
  only the new V2 closure repository after resolution through an exact reviewed
  deployment and currently enabled approval;
- differential replay against retained V1 fixtures, including valid, invalid,
  malformed, timeout, crash, budget, and adversarial cases; and
- negative tests demonstrating that every existing authority route rejects the
  new executor and its records.

This scope does not authorize any of the following:

- changing claim status, closure eligibility, promotion, or journal authority;
- treating a green CI job, host probe, declared platform, or configuration
  digest as qualification;
- treating a research-worker environment assertion, broker lease, transport
  identity, or coordinator receipt as execution attestation;
- using a distributed worker result without a fresh, identity-bound verifier
  execution at the coordinator authority boundary; or
- issuing or enabling an approval.

The distributed runtime remains authority-inert at the worker and transport
boundary. The single authority-owning coordinator and single-writer research
journal boundary in `EXPERIMENTAL_DISTRIBUTED_RUNTIME.md` remains unchanged.

The executor candidate remains lower-level than the authority runner and is
deliberately ineligible by itself. `ProductionVerifierRuntimeV2` supplies the
missing trust boundary: it creates private coordinator-owned job roots, stages
only digest-verified inputs, binds an exact environment/toolchain manifest,
and rechecks critical bytes before and after execution. The executor now grants
Landlock execute permission only to the exact initial command and its native
runtime chain. A command is native ELF or the narrow digest-bound
`#!ABSOLUTE_INTERPRETER -I` form, in which case the exact native interpreter
and its ELF loader are also bound; declared working/input trees are readable
but not generally executable.
It also uses the ABI 6 abstract-UNIX-socket and signal scopes. This is an
enforced policy difference, not a proxy for a preferred distribution or one
frozen machine: ABI 5 and older cannot express the signal-domain boundary.
The separate seccomp policy denies socket creation but continues to permit
threads, so ProofGraph does not replace Landlock signal scoping with a broad
`kill`/`tgkill` denial that could change checker behavior.
The isolated launcher is single-threaded when it restricts itself; all target
threads are created afterward and inherit that domain. The profile consequently
does not claim or require the later ABI 8 existing-thread synchronization flag.
External-signal denial is therefore already enforced by the ABI 6 scope and
bound through the executor implementation/policy identity, even though the
current authority schema does not expose it as a separately named capability.
Caller-selected paths remain available to the low-level testing API, but no
authority issuance path accepts them directly.

## Implemented additive interfaces and records

The names below now exist on the experimental branch. Their presence is not
qualification evidence or an authority claim; they remain separate modules
and do not widen the V1 authority gates. Current core sources also include the
upstream changes described in the historical preservation boundary above.

| Proposed module | Proposed exact surface | Purpose before approval enablement |
| --- | --- | --- |
| `executor_v2.py` and `_executor_v2_worker.py` | `LocalExecutorV2`; `core.executor/2`; Linux backend `linux-landlock6-seccomp-rlimit/2` | Execute under the successor Linux boundary and emit raw run evidence. |
| `verification_execution_v2.py` | `ValidatorExecutionRecordV2`, `AuditExecutionRecordV2`, and exact factory-issued snapshots | Bind actual validator/audit runs to exact inputs, executable, executor, environment, outputs, and results. |
| `reproduction_v3.py` | exact `BundleCommandV2` semantic contract carried by `ReproductionExecutionRecordV4`, `ReproductionExecutionSnapshotV4`, and issuer `proofgraph.reproduction/3` | Preserve existing reproduction meanings while creating a distinct authority-integrated evidence generation. |
| `verification_authority.py` | `VerifierProfileV2`, `VerifierApprovalV3`, and `VerifierRevocationV3` | Represent a stable profile, one owner approval of an exact V4 deployment review and run configuration, and approval-wide revocation. |
| `closure_v2.py` | `ClosureRouteSubjectV2`; `ClosureRecordV2`; `ClosureRepositoryV2`; `claim_status_v2` | Accept only the new evidence generations and an enabled, exact approval chain. |
| `verification_runtime_v2.py` | coordinator-owned staging and sealed raw execution evidence | Prevent request-controlled paths and caller-authored results from crossing the authority boundary. |
| `verification_execution_archive_v2.py` | deterministic live-only export, authority-inert parse, external-journal-gated historical review, and distinct durable V3/V4 evidence snapshots | Preserve execution resolution across coordinator restart without promoting structural records or weakening live factories. |
| `verification_native_linux_operator_v2.py` | manifest-last six-member native Linux qualification publication and strict replay | Produce durable, content-addressed, authority-inert native qualification evidence without making a review or authority decision. |
| `verification_native_linux_deployment_review_v2.py` | exact publication acquisition and explicit `ReviewedVerifierDeploymentV4` handoff | Preserve the complete producer/custody manifest under an external deployment-review digest without issuing an approval, changing authority state, or writing a journal. |
| `executor_darwin_v2.py` and `_executor_darwin_v2_worker.py` | exact ARM64/x86-64 native Darwin executors; `core.darwin-executor/2`; architecture-specific Seatbelt backends | Execute under the separately versioned baseline Darwin boundary without reinterpreting the legacy research shadow executor. |
| `verification_native_darwin_environment_v2.py`, `verification_native_darwin_deployment_v2.py`, and `verification_native_darwin_qualification_v2.py` | exact Darwin environment/candidate/typed-closure/review records and `run_native_darwin_qualification_v2` | Produce and independently review authority-inert baseline qualification evidence for a native Mac before any separate owner approval or activation. |
| `verification_native_darwin_operator_v2.py` | committed request, typed runtime-closure review, live pre/post recapture, exact six-member manifest-last publication, and strict acquisition/replay | Preserve the complete producer/input-custody contract and bind its completion manifest into the native Darwin deployment review without making an authority decision. |

Every V2 execution record should bind, at minimum, the subject and stage,
canonical input digests, command and executable bytes, toolchain and
implementation closure, executor authority/configuration/interface/backend,
exact platform-environment identity, exit outcome, stdout/stderr/output/log
digests, timestamp, and the record it supports. An immutable snapshot must
reconstruct or replay these bindings from retained evidence; accepting a
caller-authored record with a valid self-digest is insufficient.

An approval names one exact profile, one exact platform-specific reviewed
deployment, one certification scope, and one run
configuration; a collection such as “Linux or Mac” cannot be approved as one
boundary. This does not restrict ProofGraph to one machine or OS image. Many
Linux, Mac-hosted Linux-VM, and native-Darwin deployments may be
reviewed and approved concurrently. The stable profile identifies the
checker/executor/policy contract, the review binds the deployment-specific
environment and retained qualification evidence, and the approval binds the
run configuration. Platform, architecture, and isolation-backend
substitutions remain separate chains even when they implement the same logical
verification contract.

The baseline tier freezes only what can affect verification or containment:
the exact checker and critical runtime bytes, execution policy, declared host
facts, and observed capability evidence. Full immutable-image, measured-boot,
recursively sealed library, exact aggregate-memory, and lifecycle/recovery
evidence belong to the optional high-assurance tier. They are not universal
preconditions for mathematical authority.

## Audit execution-evidence resolution

The historical `require_audit_eligible` path validates a digest-valid
`AuditRecord` without execution evidence. That behavior is unchanged for V1.
The V2 path closes the gap separately: `ClosureRepositoryV2` requires an exact,
factory-issued `AuditExecutionSnapshotV2`, and each accepted audit resolves to
an `AuditExecutionRecordV2` derived from retained input, executable, command,
environment, toolchain, process, result-envelope, and authority-chain bytes.
The outer transport envelope remains bound while the exact validated inner
semantic result is supplied to the legacy policy predicate. Fabricated passing
audits, substituted payloads, structural-only evidence, and cross-generation
snapshots fail closed in the V2 tests.

## Approval-gated stages

The migration should move through the following one-way stages:

1. **Implement the separated path — complete on this experimental branch.**
   The isolated executor, environment/runtime, qualification harness,
   validator/audit/reproduction evidence, authority resolver, negative gates,
   and generation-separated closure exist. They do not alter V1 and cannot
   authorize themselves.
2. **Freeze a candidate — not yet performed.** Freeze exact source, helper, configuration, sandbox
   policy, executable/critical-toolchain, declared platform facts, and fixture bytes.
   Produce a successor implementation closure and new package/profile/version
   locks without changing a historical lock.
3. **Produce qualification evidence for each deployment — publication and
   review handoff implemented, live records absent.** Collect reproducible isolation, resource,
   startup, identity, semantic, and adversarial evidence for each exact
   deployment environment. High-assurance candidates additionally collect
   immutable-host and lifecycle/recovery evidence. These reports and archives
   are authority-inert and cannot approve themselves.
4. **Create the exact reviewed deployment.** Run successor package preflight and obtain an
   external semantic/security review over the exact locks, evidence, policy,
   registry, executor authority, and environment. Persist the resulting
   `ReviewedVerifierDeploymentV4`. Existing
   `SemanticLockApproval` does not bind an executor. An existing
   `SemanticReviewApproval` binding a `BoundedLocalCampaignExecutor` identifies
   the discovery producer, not the validator/reproducer authority, and must not
   be reused for this purpose.
5. **Issue one verifier approval.** An authorized owner issues a new
   `VerifierApprovalV3` over that exact review, one certification scope,
   validity window, and exact run configuration. Code or CI must not
   synthesize this decision or add its digest to authority state.
6. **Enable the approval in authenticated state.** Add the approval digest to
   an exactly linked V3 complete-replacement state. Its lifecycle is the
   half-open interval `[enabled_at, disabled_at)`; removal closes the interval
   permanently, and the same approval cannot be enabled again. Later
   authorization requires a fresh approval. A valid but disabled approval
   remains inert.
7. **Generate and journal fresh evidence.** Rerun validators, audits, and
   reproductions through the enabled approval. While their process-local
   factory seals remain live, export the exact deterministic execution archive
   and commit its digest through the single-writer authenticated journal. Do
   not translate or relabel historical V1 receipts, and do not use cached
   outcomes as V2 execution evidence.
8. **Enable only V2 closure.** A separately reviewed `ClosureRepositoryV2` may
   consume either exact live V3/V4 evidence snapshots or distinct durable snapshots
   reissued only after exact external-journal membership and historical
   authority review. Existing `ClosureRepository` and `claim_status` remain
   unchanged.

The reviewed deployment, approval, and approval-wide revocation records must
be content-addressed, canonical, immutable, and mutually bound. The approval
is scope- and time-limited and binds the exact run configuration. Mutation of
the executor, configuration, platform, package, policy, registry, toolchain,
qualification evidence, owner, lifecycle, or validity window must fail closed.

## Required test gates

Implementation tests are necessary but do not themselves grant authority. The
following gates must all pass before an approval request is considered:

- retained V1 source bytes, executor/issuer identities, record fixtures, and
  historical package locks remain byte-identical in their historical build;
  current V2 inputs bind and qualify the composed source closure separately;
- V1 exact-type gates reject V2 executors, records, snapshots, and closures,
  while V2 gates reject every V1 counterpart;
- record kinds and schema generations are distinct and canonical; no parser
  dispatches one generation as another;
- neither a V1 child closure nor a V2 child closure can cross the generation
  boundary;
- no V2 evidence changes status through the existing `ClosureRepository` or
  existing `claim_status` path;
- missing, malformed, mutated, expired, revoked, disabled, wrong-scope, or
  wrong-owner review/approval/lifecycle data fails closed;
- mutations to executor authority, executor configuration, interface, backend,
  helper, executable, toolchain, platform, OS build, policy, registry, or input
  bytes fail resolution;
- closure binds the exact validator, audit, and reproduction execution-record
  digests, not merely their semantic result records;
- a fabricated digest-valid passing audit is rejected without exact retained
  execution evidence;
- authority-path runs are fresh and cannot be satisfied by shadow-result or
  memoization caches;
- failed, timed-out, killed, over-budget, truncated, partially harvested, or
  ambiguously encoded runs cannot issue passing evidence;
- Linux and Darwin approval chains are separate and cannot be substituted for
  each other; and
- successor package locks introduce only new identities and never overwrite or
  silently absorb a historical package.

Before enabling an approval, repeat the gate suite from the clean, locked
candidate artifact rather than from a mutable working checkout.

The native Linux handoff now requires each new reviewed deployment to retain
the complete canonical qualification output manifest. This intentionally
rotates experimental native deployment-review identities. Because
`verification_deployment_review_v2.py` belongs to the native operator's
defined implementation source set, it also rotates the producer implementation
identity and newly created request digests; unexecuted experimental requests
must be regenerated. This is a fail-closed pre-production rotation, not a
reinterpretation of production evidence.

The separately versioned native Darwin V2 handoff has the same structural
completion rule under its own platform identity: one typed external
runtime-closure review is a committed producer input, `manifest.json` is
committed last in an exact six-member publication, and
`ReviewedNativeDarwinVerifierDeploymentV2` embeds that exact manifest. It does
not reuse or alter either the native Linux or Mac-hosted Linux-VM record type.

Successor corpus and candidate records also separate a logical
`ReproducerEntry.runner_digest` from the physical executable alias and digest
used on one platform. The additive `verification_reproducer_binding_v2.py`
model preserves that exact projection without adding verifier-specific fields
to the V1 `ReproducerEntry` model. The composed networked branch updates other
core model implementations; retained V1 source locks remain historical
evidence and do not authorize those changed bytes.
Producer, qualification, and reviewer cross-pair gates compare the complete
mapping, so two aliases with identical executable bytes are not
interchangeable unless the qualified corpus explicitly says so.

## Linux-to-Mac evidence, review, and approval sequence

Linux is the first successor qualification-evidence and review target, not an
assumption that all Linux environments are already production-equivalent. The
historical Linux V1 runtime is the locked certification reference, but its
helper starts through `python -m` from the request working directory before
the sandbox and resource controls are installed. V2 must replace that startup
shape with an isolated, absolute, identity-checked helper and must produce
qualification evidence for the complete resulting boundary.

The intended sequence is:

1. Preserve Linux V1 and its records exactly.
2. Implement Linux `LocalExecutorV2` and close the startup, capture, output,
   resource, executable-identity, and fail-closed cleanup gaps under a new identity.
3. Run the full Linux adversarial and semantic corpus, bind each intended
   deployment and its critical toolchain, and obtain fresh profile-specific
   qualification evidence, `ReviewedVerifierDeploymentV4`, and owner-issued
   `VerifierApprovalV3`. Additional Linux deployments can use the same stable
   profile when their checker/executor/policy identities match, but each exact
   deployment and run configuration needs its own review and approval.
4. Only after authenticated V3 state enables that approval, allow fresh Linux V2 evidence into
   `ClosureRepositoryV2`; keep V1 and V2 histories independently replayable.
5. Preserve the old native Darwin research shadow as authority-inert. Qualify
   the separately versioned native Darwin V2 successor against its exact
   baseline filesystem, external-network, process, resource, output,
   toolchain, stable non-root and untainted credential, and execution-evidence
   contract. Its deprecated/private Seatbelt interface, monitored/final
   peak-RSS acceptance, and residual local socket capability are declared
   baseline semantics, not high-assurance claims.
6. Run the same real verification corpus through the enabled Linux V2
   candidate and the exact Darwin candidate. Require identical mathematical
   decisions and document every allowed raw-process difference.
7. Freeze Darwin as its own package/profile/environment, then obtain a separate
   `ReviewedNativeDarwinVerifierDeploymentV2` and `VerifierApprovalV3`, and enable that
   approval through authenticated state. Never widen or
   replace the Linux approval with a multi-platform label.
8. Only then may fresh Darwin evidence enter `ClosureRepositoryV2`, subject to
   the same evidence and closure gates as Linux.

A Mac that hosts a Linux verifier VM follows the Linux qualification path for
the guest plus a separate binding of the runner, image, host-to-guest protocol,
storage isolation, and resource enforcement. A baseline profile requires exact
image/runner identity and a fresh fail-closed run; measured boot, immutable
physical-host attestation, and exhaustive lifecycle evidence are
high-assurance additions. It is not equivalent merely because the guest reports
Linux. The implementation calls this a “Mac-hosted Linux verifier VM”;
“appliance” is not a ProofGraph role or authority term.

## Nonclaims

This contract does not state that `LocalExecutorV2` or either native Darwin V2
executor is approved, enabled, or closure-authorizing; that a Linux or Darwin
V2 deployment has a live review, approval, or state enablement; that native
Darwin has identical Linux kernel semantics; that a
distributed worker can mint evidence; or that any historical approval covers
a successor executor. It defines the conditions under which those conclusions
could later be reviewed and made by the appropriate owner without weakening
ProofGraph's existing discovery or verification semantics.
