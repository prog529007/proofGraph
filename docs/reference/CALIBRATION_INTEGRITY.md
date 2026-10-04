# Calibration integrity for ProofGraph

Status: design and implementation guide. This document distinguishes what a
calibration run demonstrates from what its validators establish. It does not
approve a campaign, grant evidence authority, or assert mathematical
originality.

## The two questions a calibration must keep separate

A ProofGraph calibration can test two different things:

1. **Evidence correctness:** do frozen validators, policy checks, reproduction,
   dependency closure, and durable replay accept exactly the right result?
2. **Discovery integrity:** did the producer obtain its candidate without
   reading a retained solution, proof, or undeclared external source?

The first question is the framework's authority boundary. The second is an
experimental property of a particular producer run. A correct validator can
certify a candidate even when the candidate was copied; conversely, a genuinely
independent discovery has no authority until the validators accept it.

Disabling network access is necessary for a closed-book experiment, but is not
sufficient. A producer might still read a proof from the repository, an
installed package, a shared cache, its prompt, or an ambient filesystem path.
For an LLM, relevant knowledge may also already be present in model weights.
No execution receipt can prove that a pretrained model had never encountered a
famous theorem.

The collaborative coding agents used to implement ProofGraph are not thereby
calibration producers. A prompt saying "do not browse" is a useful operating
instruction, but it is not an isolation boundary. Their mathematical output
must remain untrusted design input unless the actual producer process runs
through an enforced executor and receives the corresponding isolation
receipt.

## Required vocabulary

Reports and APIs should use the narrowest applicable classification.

### `golden_replay`

The retained package may contain the solution, certificate, or a generator
that deterministically reconstructs it. The run tests parsing, validation,
composition, closure, persistence, and reproduction. It is not evidence about
independent discovery.

The current `R(3,3)=6` package belongs here until its producer stages are
separated from the retained witnesses.

### `repository_withheld`

The producer runs with kernel-enforced network denial and cannot read the
ProofGraph source tree, problem package, validator sources, sibling proofs, or
retained witnesses. Its declared producer inputs are exact and empty except
for data deliberately staged by the runner. A trusted ambient language runtime
and dynamic libraries may remain readable.

This classification says nothing about latent model knowledge and does not
claim that every readable byte was inventoried. ProofGraph's production
campaign executor and isolation receipt are designed to support this claim.

### `fully_capsuled`

Every readable input, executable, runtime file, library, model, prompt, tool,
and configuration byte is supplied from or identified by a sealed capsule.
ProofGraph does not currently implement this classification. A digest of path
names is not a substitute for a content-frozen runtime closure.

The terms "closed book" and "original proof" should not appear without an
explicit qualifier that states which of these properties was actually
enforced. In particular, `repository_withheld` must carry
`originality_claimed=false`.

## Producer and verifier separation

Known-answer calibrations should have two deliberately asymmetric sides.

The producer receives only:

- the canonical problem instance;
- a bounded instruction or strategy identifier;
- exact resource limits;
- explicitly declared tools, models, and context; and
- a writable empty work/output area.

The producer must not receive validator implementations, reference witnesses,
formal proof files, package-local fixtures, expected artifact digests, or a
path from which those bytes can be read. Network and process expansion are
disabled for a production calibration.

The verifier may receive the candidate plus the frozen semantic snapshot,
independent validators, formal sources, and acceptance policy. Verifier access
does not expand producer access. Candidate bytes remain untrusted until all
policy-required routes validate them.

An implementation lock is complete only when its declared path set is closed
under every behavior-bearing repository-local import. Rehashing the files that
happen to be listed is not enough: an omitted imported module can change
validator or reproducer behavior without rotating the advertised authority.
Package lockers should resolve ordinary imports, relative imports, and
statically named dynamic imports transitively, and fail when any resolved local
module is outside the exact closure. Hostile tests should remove at least one
core module, one domain module, and the package locker itself to prove that the
gate is active.

Each production producer attempt should issue a digest-bound isolation receipt
that binds at least:

- campaign plan, campaign specification, node, command, and attempt;
- the exact execution-policy and executor identities;
- the exact declared input-artifact set;
- the network and process policy;
- whether repository/package material was withheld;
- whether ambient runtime content was frozen; and
- an explicit false originality claim.

Cache hits cannot issue a new isolation receipt because no fresh isolated
execution occurred.

Isolation also does not establish determinism. Ambient entropy interfaces such
as `getrandom` may remain available even when network and child processes are
denied. A deterministic node declaration is therefore a reviewed producer
contract, not a sandbox theorem; repeated output and reproduction checks must
test it separately.

## A calibration ladder

ProofGraph should advance by capability, not by theorem difficulty.

| Level | Purpose | Example | Discovery interpretation |
| --- | --- | --- | --- |
| 0 | Schema and validator unit tests | synthetic true/false fixtures | none |
| 1 | Golden compound replay | `R(3,3)=6` lower and upper branches | none |
| 2 | Repository-withheld positive discovery | exact `S(2,2,2,2,2,2)` | repository-withheld only |
| 3 | Negative proof receipt | PHP(5,4) and LRAT | untrusted solver, trusted checker |
| 4 | Generated known-answer batch | planted finite instances | stronger discovery test |
| 5 | Fully capsulated replay | future sealed runtime image | every readable byte is bound |

A level is not better because its mathematics is harder. Each level should be
kept only if it exercises a new framework boundary.

The authority-inert machine-readable projection of this ladder is
[`calibrations/registry.json`](../../calibrations/registry.json). Run
`make calibration-registry` to check its self-digests and closed package
bindings without supplying approval or activation authority. The check treats
the five v1 packages as history: it verifies each complete package tree, exact
locker source, exact standalone replay verifier, and any embedded historical
executor-authority digest. It deliberately does not import a frozen locker or
ask current framework/runtime bytes to regenerate an old host-bound identity.

Successor branches therefore exercise two separate test surfaces. Ordinary
test discovery runs the authority-inert historical checker and asserts that a
current locker fails closed when its executor authority differs from the
frozen value. Legacy preparation, campaign, failure-control, and offline-replay
tests that first regenerate those V1 locks are skipped because they require the
exact historical executor implementation. On a checkout providing that exact
implementation, they can be requested explicitly with
`PROOFGRAPH_RUN_HISTORICAL_V1_CAMPAIGNS=1`. The guard also compares the live
executor authority with the frozen authority, so the opt-in cannot accidentally
run against a successor implementation. A successor-branch mismatch is not
evidence that the frozen package should be relocked.

The synthetic package and V1 reproduction source boundary have separate
coverage in `tests.test_historical_source_boundary` and
`tests.test_campaign_runtime_support`. Their read-only byte inputs come from
the full pinned Git commits `ca187cc6f787f47c43f2a67074d7ae77beca377c` and
`30b2756fd96cc242463f7a5c717e312a9c987bcd`, respectively. Fetch those exact
objects or use a full-history checkout; unavailable history is a test failure.
No test fetches history, rewrites locks, or imports a historical authority into
the current process. The structural frozen-lock parser fixture substitutes
only the declared old tool identities, not evidence of actual old executables;
unmocked negative checks require current-source admission to fail.

`make check-historical-runtime-linux` separately requires actual Linux
Landlock/seccomp execution of current-build V1 closure and V1/V2 reproduction
regressions, with zero skips accepted. The old fixed receipt remains an
explicit exact-source/exact-host fixture, not a portable current-build
expectation. Its constants are preserved; requesting it with
`PROOFGRAPH_RUN_FROZEN_V1_RECEIPT=1` fails on mismatched source instead of
silently substituting the current issuer. This does not enable a verifier or
approve a new deployment.

## Current calibration matrix

The current technical rehearsals deliberately cover different framework
boundaries. They remain PREAPPROVAL unless a real external semantic approval
is issued and the exact preflight and activation gates follow; test-only
lifecycle records do not become durable authority.

| Calibration | Rehearsed outcome | Producer-visible input | Discovery boundary | Validation and replay boundary |
| --- | --- | --- | --- | --- |
| `R(3,3)=6` | compound `PROVED` | retained known-answer programs and evidence | `golden_replay`; no discovery-isolation claim | lower, upper, and assembly routes; exact-CNF, independent, and Lean checks; result and build replay |
| exact `S(2,2,2,2,2,2)` | singleton `PROVED` | reviewed producer source, exact instance, budget, and output name; no witness Artifact | `repository_withheld`; network and child processes denied; ambient runtime readable | primary, independent, and candidate-specific Lean validation; result and build replay; close/reopen |
| generated GF(2), consistent | `PROVED` | one canonical 478-byte 17-by-16 system, byte-frozen generic Gaussian producer, sealed Python, operation limit 1000, and output path | `repository_withheld`; seed, oracle, commitment, and expected answer withheld | two independently implemented equation checkers; result and deterministic build replay; close/reopen |
| generated GF(2), inconsistent | `DISPROVED` | the same producer/tool/budget shape with the canonical negative system | same producer boundary as the positive case | two independent checks of the row-combination contradiction; result and build replay; close/reopen |
| PHP(5,4) SAT | `DISPROVED` | one canonical 437-byte CNF and an exact sealed CaDiCaL executable | `repository_withheld`; raw solver output is untrusted; ambient runtime readable | two separately implemented native-LRAT normalization and semantic replay routes; result-only closure replay; exact post-discovery V2 rerun is non-authorizing |

The generated and PHP rows are especially useful because they exercise both
polarity and failure behavior without relying on a difficult research result.
Operation exhaustion and timeout after writing a plausible output remain
unresolved. Malformed output and validator disagreement are rejected as
non-authorizing; none of the four is converted into negative evidence. Both
generated-GF(2) registry entries bind that exact control set and its
dispositions.

The authority-inert batch reporter revalidates two ordinary runs for each
polarity and all four controls for each case: twelve observations in total. It
keeps the stable claim-result identity separate from each run's exact receipt
and full durable provenance. These remain test-only rehearsal facts. Distinct
transcripts do not prove separate physical executions, semantic approval,
production readiness, originality, or a fully content-frozen runtime.

## Framework findings from the matrix

The simpler calibrations have already exposed several issues that were hard to
see in the open-problem campaign:

- network denial alone was insufficient, leading to exact repository/package
  path separation and digest-bound producer-isolation receipts;
- listed-file implementation locks were insufficient, leading to recursive
  repository-local import-closure checks and hostile omission tests;
- solver exit codes are semantic protocol values rather than generic process
  success, leading to exact expected-nonzero-exit support while retaining the
  raw `failed/20` execution fact;
- structural proof normalization is not semantic proof authority, so the PHP
  route requires actual LRAT replay on both independent paths;
- equivalent results can have stable semantic-result identities while honest
  wall-time telemetry makes their authority-bearing closure identities differ;
  and
- a static expected-output digest can become a producer oracle, so exact
  post-discovery reproduction may need to remain separate from the package's
  closure-authorizing policy.

These are framework results, not mathematical novelty claims.

## Generated known-answer instances

Famous textbook problems are poor tests of LLM discovery because their answers
may be memorized. For discovery-integrity tests, prefer deterministic instances
created after the model cutoff or from a run-specific seed.

A useful generated calibration has this shape:

1. A trusted instance generator commits to a seed and generation algorithm.
2. It creates an instance together with a private construction witness or an
   independently checkable expected polarity.
3. Only the instance is staged for the producer.
4. The producer emits a candidate without network or repository access.
5. Independent validators check the candidate from first principles; they do
   not merely compare it with the private witness.
6. After the run, the seed, generator identity, producer-visible input digest,
   and validator trace are disclosed for replay.

The private witness is a test oracle, not ProofGraph evidence. It should be
kept outside the producer-readable tree and should not be required by the
authoritative validator. This design tests whether the flow works on a fresh
instance while preserving ordinary validator soundness.

Useful generated pairs include:

- planted satisfiable instances with a witness, paired with independently
  generated unsatisfiable instances carrying a proof certificate;
- graph-isomorphism instances created by a secret permutation, paired with
  non-isomorphic graphs separated by a checkable invariant or exhaustive small
  certificate;
- small exact-cover or scheduling instances with both feasible and infeasible
  cases; and
- finite combinatorial statements whose complete search space is small enough
  for an independent exhaustive checker.

Every batch should include positive, negative, malformed-candidate, timeout,
budget-exhaustion, and validator-disagreement cases. Timeout and exhaustion
must remain `unresolved`, never negative evidence.

## What to measure

Framework evaluation should report separate results for:

- semantic-package correctness;
- producer isolation and declared-context integrity;
- candidate quarantine and parser rejection;
- independent validation and formal-kernel agreement;
- positive, negative, and unresolved routing;
- reproduction and close/reopen behavior;
- adversarial substitution resistance;
- stable semantic-result identity across runs; and
- run-specific provenance identity, including real resource telemetry.

The last two are intentionally different. Measured wall time and execution
receipts should remain in the authority-bearing closure even when they make
closure digests differ across otherwise equivalent runs. A separate
non-authoritative semantic-result projection may identify the same claim,
scope, and proved/disproved polarity across those runs.

## Legacy implementation-lock migration

A 2026-08-16 audit applied the transitive local-import rule above to the older
package locks. Their official byte checks remain current, but most individual
validator and reproducer closures are not import-closed under the stronger
rule: C5 passes 1 of 8 authority entries, R33 passes 1 of 11, and each
synthetic package passes 1 of 7. The common omission is the package locker
imported by its runner; C5 and R33 also omit behavior-bearing domain or
coverage modules from some individual closure identities. The files may occur
elsewhere in a package-wide component inventory, but that does not make the
affected validator or reproducer identity complete.

This finding does not erase the historical mathematical result. It does mean
that those package versions are legacy explicit-inventory replays rather than
new-style import-closed calibrations. Approved C5 and synthetic packages must
be preserved byte-for-byte and migrated through successor versions with fresh
external approvals. R33 is still preapproval, so it may be relocked before
approval or retained as a golden replay and superseded. New production
activation under the stronger calibration gate requires an import-closed
successor.

## Near-term sequence

The first matrix now has technical rehearsals for golden compound replay,
repository-withheld positive discovery, generated positive and negative
instances, and an external-solver negative proof. The machine-readable
registry now checks package locks, isolation declarations, polarity, required
validators, and replay levels for drift. The next framework work is:

1. keep technical rehearsals distinct from real semantic approval and never
   promote test-only lifecycle records;
2. add repeated-run and generated-batch reporting that compares stable
   semantic-result identities separately from run-specific provenance;
3. migrate legacy approved packages through import-closed successor versions
   rather than silently rotating their historical authority; and
4. design a content-frozen runtime capsule before using `fully_capsuled`.

The open spider problem remains useful regression material, but completing it
is no longer a prerequisite for validating ProofGraph's architecture.
