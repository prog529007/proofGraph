# Production verifier architecture

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

Status: experimental V2 implementation contract on `dev/framework-performance`.
No verifier is approved, enabled, or made production-authoritative by this
document.

## Decision

ProofGraph V2 separates mathematical verification quality from deployment
assurance. A verifier becomes authoritative only through this chain:

1. a versioned verifier profile binds the exact checker, critical toolchain
   components, executor implementation, isolation policy, resource semantics,
   and required runtime capabilities;
2. an authority-inert qualification package retains the exact candidate and
   conformance evidence, with the platform's declared custody/closure inputs;
3. an external deployment reviewer records the platform-specific exact
   reviewed-deployment conclusion over that evidence without approving it;
4. an owner issues one scope- and time-bounded `VerifierApprovalV3` that binds
   that exact review, certification scope, and run configuration;
5. authenticated complete-replacement authority state enables that approval,
   retains its cumulative half-open lifecycle, and selects any approval-wide
   revocation;
6. the trusted coordinator performs a fresh, identity-bound execution and
   retains its inputs, outputs, diagnostics, and environment observation; and
7. while the raw-execution and active-verifier seals still exist, the trusted
   semantic factory derives the exact validation, audit, or reproduction
   issuance from its retained artifact/bundle, policy, registry, workflow, and
   result-source context;
8. while those live issuance seals still exist, the single-writer coordinator
   commits the exact deterministic execution-evidence archive digest to an
   independently authenticated durable journal; and
9. only the V2 closure path may consume either the live snapshots or a fully
   re-reviewed archive whose exact digest is present in that external journal
   trust state.

The existing V1 authority path and its historical records are unchanged. A V2
record cannot enter V1 closure, and a V1 record cannot satisfy a V2 execution
gate.

## Assurance tiers

The production baseline requires the properties that protect mathematical
verification and the coordinator boundary:

- no request-controlled import or executable lookup before isolation;
- exact initial checker, runner, critical toolchain, command, and policy
  identities;
- an exact manifest and run-time recheck of the checker-affecting library,
  runtime, and toolchain closure;
- coordinator-owned staging of digest-verified inputs;
- undeclared filesystem reads and writes denied;
- external network bind and connect denied;
- child-process creation denied while bounded verifier threads may run;
- signaling processes outside the verifier's own isolation domain denied;
- a clean fixed environment and fail-closed `close_range` removal of every
  residual descriptor above standard input/output/error before target exec,
  including a launcher-bound FIFO sentinel deliberately inherited at an
  executor-selected descriptor above the target open-file limit and checked
  open before the sweep and `EBADF` afterward;
- finite wall/CPU/open-file limits and bounded accepted diagnostics and output;
- a fresh, fail-closed capability self-test bound to execution evidence; and
- retained operational qualification evidence, an exact reviewed deployment,
  an owner approval, authenticated enablement history, and revocation.

The high-assurance tier adds deployment properties that are useful but are not
universal prerequisites for mathematical authority:

- an immutable OS image and recursively sealed runtime/library closure;
- measured boot or physical-host attestation;
- kernel-atomic job memory, process, CPU, and disk quotas;
- stronger namespace or VM separation; and
- full boot, update, rollback, sleep/wake, and recovery qualification.

Exact RSS accounting is not implied by `RLIMIT_AS`; every profile records its
actual resource semantics. Creating a socket or local `socketpair` is not by
itself network authority. A baseline must deny external bind/connect and
unapproved process creation, while a stricter profile may additionally deny
all socket creation and local IPC.

## Stable profile versus deployment binding

A stable profile used by an approval must be portable across installations
that implement the same critical boundary. It therefore does not use absolute
paths, device IDs, or inode numbers as its stable identity. Those observations
remain valuable and are bound into each deployment and run receipt, where they
detect drift on the machine that actually executed the verifier.

This split allows a security-patched host to receive a new deployment review
and approval without rewriting mathematical problem packages. A checker,
toolchain, executor, policy, or capability-contract change creates a new
profile identity and requires fresh review.

## Linux profiles

Linux x86-64 and Linux ARM64 are distinct profiles with distinct backend and
approval identities. Both use the V2 descriptor-bound launcher, Landlock,
libseccomp, explicit resource semantics, bounded capture, and bounded output
harvesting. Architecture-specific ELF and seccomp rules must never be inferred
from a caller label or silently shared between the profiles.

The low-level executor is not globally authority-enabled. A coordinator-owned
verification runtime supplies private staging roots and exact executable
bindings, and authority exists only for a fresh run resolved through a
currently enabled approval chain.

The fixed baseline probes require the exact installed `RLIMIT_NOFILE`,
`RLIMIT_FSIZE`, CPU, wall-time, and `RLIMIT_AS` semantics and their specific
terminal errno/outcome. The executor conveys its dynamically selected
high-descriptor sentinel through the reserved fixed
`PROOFGRAPH_DESCRIPTOR_PROBE_FD` environment key; callers cannot set that key,
the canonical launcher configuration binds its exact value, and both native
and VM probes require exact `EBADF` after the target limit is installed. Both
the native-Linux path and the Linux guest used by the Mac-hosted VM install a
hard `RLIMIT_CPU` of `max(1, ceil(wall_timeout) - 2)` seconds. Their direct CPU
evidence is a three-second CPU-burning probe that must end with Linux's exact
hard-limit `SIGKILL` result (`-9`) without reaching the independent wall
watchdog; limit introspection is corroborating evidence only.
The separate sleeping wall probe retains a deadline of at most two seconds and
must time out. Read-only staging also tests metadata mutation, bytes, and mode;
process isolation includes a positive allowed-thread control. Archive review
replays every retained request, command, nonce, limit, channel, file tree,
expected outcome, and fixed structural observation. This proves internal
semantic consistency of the retained bytes, not that an untrusted archive
author physically performed the run; deployment review remains an independent
trust decision.

For native Linux, the live qualification operator ends at an exact,
manifest-last six-member publication. The separate reviewer handoff replays
that package around member acquisition, requires explicit reviewer identity,
time, statement, and conclusion, and produces only a
`ReviewedVerifierDeploymentV4`. The review retains the complete canonical
output manifest, so its digest covers the producer request and implementation,
corpus-input custody, candidate and closure, qualification archive/report,
execution roots, and completion assertions. Neither the operator nor the
handoff issues an approval, enables authority state, changes claim status, or
writes a journal entry.

The native runtime-trace producer is a separate discovery aid. Its canonical
record retains bounded raw bootstrap and target streams, validates the exact
descriptor-clean target handoff, derives file observations only from that
boundary onward, retains unresolved target observations and post-trace file
identities, and fixes completeness to `not-established`. It cannot be used as
`NativeRuntimeClosureBasisEvidenceV2`. Production review still needs a
declarative image or package/build dependency closure; a green trace only
helps locate omissions.

## Native Darwin profile

The original `proofgraph_research` native-Darwin executor remains a shadow and
differential-testing implementation with no authority path. It is not upgraded
or reinterpreted by the new work.

The additive native Darwin V2 successor is a separate ARM64/x86-64 baseline
profile. It binds the exact launcher, worker, declared checker/runtime closure,
`sandbox-exec` bytes, Seatbelt policy, OS build, executor configuration, and
fresh pre/post capability observations. Construction and every sealed-runtime
recheck require matching nonzero real/effective UID and GID, which are retained
in configuration and capability identities together with an untainted
`issetugid()` result. It denies undeclared filesystem
access, external bind/connect, fork/spawn, unapproved exec, and external signals
while retaining threads. The production runtime gives it coordinator-owned
staging and the same one-shot approval resolution, evidence issuance,
archive/journal, and closure lifecycle used by the other V2 paths.

The first concrete production target is the ARM64 baseline profile
`proofgraph.native-darwin-arm64.gf2-positive-canary` version 1. Baseline is a
deliberate production-authority tier, not a temporary synonym for high
assurance: it covers the exact semantic and containment boundary required for
sound decisions, while measured boot and stronger immutable-host or aggregate
quota guarantees remain optional high-assurance additions. The current
generated-GF(2) tool authors qualification inputs only; it does not instantiate
or approve that profile. Native Darwin ARM64/x86-64, native Linux, and
Mac-hosted Linux-VM deployments retain separate platform-specific profiles,
reviews, and approvals even when they share a mathematical corpus.

Its authority-inert live operator requires one committed candidate, one typed
external runtime-closure review, and one committed corpus input. It recaptures
the exact live candidate around qualification and emits a six-member private
publication whose content-addressed manifest is the sole completion record and
is committed last. Reviewer acquisition pins and strictly replays that complete
directory. `ReviewedNativeDarwinVerifierDeploymentV2` embeds the exact
completion manifest together with distinct environment, toolchain,
containment/custody, signing, Seatbelt-policy, operator, durable-storage,
lifecycle/recovery, and monitoring evidence, so later authority records cannot
drop the producer request or publication binding.

Its limitations are part of the profile rather than hidden: Seatbelt/SBPL is a
deprecated private interface, residual unbound socket and `socketpair`
capability exists, and memory is a monitored/final peak-RSS acceptance ceiling
rather than a kernel-atomic job quota. This is sufficient only for the declared
portable baseline on an exactly reviewed trusted host. It is not high assurance
and no live native Mac deployment is approved or enabled in this checkout.

Qualification and publication are authority-inert. The exact completed
publication must be retained, independently replayed, and bound into one exact
`ReviewedNativeDarwinVerifierDeploymentV2`. A separate owner approval and
authenticated state enablement are still mandatory. CI does not substitute for
those decisions.

## Mac-hosted Linux VM profile

The separate Mac-hosted, native-architecture Linux verifier VM path using
Apple's Virtualization.framework remains intact:

- Apple Silicon hosts run an ARM64 Linux profile; Intel hosts run an x86-64
  Linux profile;
- the base disk, kernel, initial ramdisk, guest agent, executor, and critical
  toolchain are digest-bound;
- the base disk is read-only and each job receives disposable bounded scratch;
- no network device or host directory share is configured;
- one bounded virtio-socket protocol carries a fresh nonce, content-addressed
  inputs, a locked command identifier, and the execution receipt;
- the required retained live qualification evidence includes an
  owner-writable guest job-root control and a Landlock-denied undeclared sibling
  write, and deployment review requires a live VM lifecycle report rather than
  a portable transcript;
- the guest cannot access the coordinator journal, artifact store, repository,
  or promotion APIs; and
- stale nonces, partial replies, guest crashes, timeouts, or identity drift fail
  without issuing execution evidence.

Its live operator produces an exact six-member, manifest-last package after
recapturing the host adapter and replaying the retained lifecycle evidence. A
separate reviewer supplies external Darwin runtime-closure, build provenance,
replay, containment/custody, and optional baseline attestation evidence. A
typed host-containment record is bound to the exact candidate and host
configuration and retains distinct service-credential, same-UID process,
private-APFS-storage, and launch-artifact parent-chain evidence. The review also
requires five distinct categorized artifacts for the exact host environment,
operator installation/execution, durable evidence custody, lifecycle/recovery,
and operational monitoring plan. A typed signing record binds the exact runner
executable to distinct external code-signature
assessment and entitlement-manifest evidence; high assurance requires
attestation and the defined independent replays. The resulting
`ReviewedVerifierDeploymentV4` must embed the exact Mac completion manifest;
later authority records therefore cannot select that review while dropping the
producer request, source-custody, and manifest-last binding. This makes the
Linux and Mac-hosted paths structurally parallel without claiming that either
deployment has actually been approved or enabled.

This is a Linux verifier *hosted by a Mac*, not the native Darwin V2 profile.
The two routes have separate platform, executor, qualification, review, and
approval identities. Neither route has an approved and enabled live deployment
merely because its framework integration or CI regression suite passes.

## Authority boundary

Distributed workers, transports, VM guests, capability reports, CI jobs, image
builders, and qualification-evidence records cannot approve or enable
themselves.
The coordinator is the only component that may run the trusted replay and
append to the single-writer journal. The presence of a valid record on disk is
never sufficient authority.

The live resolver consumes one authenticated, complete-replacement authority
state, not caller-provided digest lists. That state names currently enabled
approvals, cumulative approval lifecycles, and trusted approval-wide
revocations. Every digest selected by the state must have its exact canonical
record available or resolver construction fails closed. A lifecycle is the
half-open interval `[enabled_at, disabled_at)`; `disabled_at: null` means the
approval is currently enabled. Removing an approval from a successor state
closes its interval, and that approval digest cannot be enabled again. A later
deployment decision must issue a fresh approval. Revocations and lifecycle
history are cumulative across exactly linked state generations. Historical
reopen checks the retained execution timestamp against the exact lifecycle
interval rather than treating past membership as permanent authority.

For a live run, resolution emits a pending, process-sealed capability without a
caller-selected evidence timestamp. The runtime atomically claims it once,
performs the complete run and cleanup, then re-observes the leased current
authority state using coordinator-owned UTC. Only a successful post-run
recheck finalizes the capability and supplies the timestamp retained in raw
evidence. A failed attempt remains spent, so an approval cannot be resolved
once and cached for later reuse past expiry, disablement, or revocation.

The baseline authority-state checkpoint uses HMAC inside the trusted
single-writer coordinator. HMAC authenticates a shared-key domain; it does not
prove an independent signer identity, and any process holding the key has
authoring-equivalent power. Trusted bootstrap must keep that key and the
independently retained latest checkpoint outside workers, VM guests,
transports, request data, record storage, and evidence archives. Supplying an
old authentic snapshot together with its old authentic checkpoint remains a
rollback unless the deployment independently retains the newest checkpoint.
Each process store privately commits to the exact key-derived authentication
domain, so a linked successor authenticated under another key cannot silently
take over the same authority ID. Key rotation requires a separately designed
and reviewed authority transition; it is not implicit in V3 state advancement.
Asymmetric signatures or an HSM-backed monotonic authority are a separate
high-assurance strengthening when cryptographic operator/controller separation
is required.

`verification_authority_controller_v2.py` is the offline authoring boundary.
It issues one `VerifierApprovalV3` directly from an exact
platform-specific reviewed deployment and exact run configuration, and it may issue an
approval-wide `VerifierRevocationV3`. It enforces record integrity and
chronology, but does not add intervening authority principals and does not
require the reviewer and owner to be different people.
These records remain authority-inert until authenticated state selects them.
The controller can also author genesis or exactly linked successor snapshot
and checkpoint bytes; it never installs them.

`verification_production_bootstrap_v2.py` is the coordinator-side use boundary.
It requires the exact materialized records and platform-specific reviews, authenticates the
snapshot/checkpoint pair, compares the checkpoint with an explicitly supplied
rollback-independent newest-head digest, and only then creates the trusted
state store and resolver. It reconstructs the selected native Linux executor,
native Darwin executor, or Mac-hosted Linux VM adapter before resolving a one-use
approval capability. Authentication key bytes are used for that operation and
are not retained by the bootstrap object. The module is a composition API, not
a daemon, key store, newest-head service, or authority author.

Approval expiry gates new evidence issuance. Historical evidence is evaluated
against the approval window at its execution time so an ordinary expiry does
not rewrite history. Serious retroactive invalidation uses an explicit
approval-wide revocation.

## Durable execution-evidence reopen

The live `RawVerifierExecutionV2`, validation/audit issuances, and reproduction
V4 snapshots intentionally carry process-local identity seals. Canonical bytes
or a valid self-digest cannot recreate those capabilities after a coordinator
restart. `verification_execution_archive_v2.py` provides a separate reopen
boundary:

- export accepts only live, deeply rechecked factory issuances and retains all
  raw input, output, stdout, stderr, semantic, bundle, and context bytes;
- strict parsing is authority-inert;
- reopen requires a process-sealed trusted journal state issued by complete
  HMAC-chain verification against an independently retained authenticated
  latest checkpoint, plus an authority resolver configured from the exact
  authenticated complete-replacement authority-state store;
- every raw record is reconstructed as an unregistered object, every authority
  chain is resolved at the original evidence timestamp, and validation, audit,
  and reproduction receipts are fully re-derived before new durable snapshot
  resolvers are process-sealed; and
- `ClosureRepositoryV2` accepts those distinct durable resolver types without
  widening either the live issuance factories or the historical V1 path.

`verification_execution_journal_v2.py` supplies the bounded single-writer
HMAC-chained journal, detached authenticated checkpoints, explicit forward
recovery, and process-sealed verified state.  Its key and independently trusted
latest checkpoint remain external deployment responsibilities. Computing the
digest from the archive being opened, trusting every file in a directory, or
treating successful parsing as journal membership is unsound.

`verification_production_coordinator_v2.py` composes the live export and
journal operations in the only safe order. It first publishes the exact
archive through a no-overwrite, durable mode-`0400` commit beneath a
caller-pinned private parent, then appends the still-live archive seal to the
authenticated journal, and returns the newly authenticated detached checkpoint
bytes for rollback-independent handoff. A pre-journal failure can leave only an
authority-inert archive; any failure once append starts is reported as an
ambiguous journal outcome requiring explicit forward recovery. Neither path
deletes a residue, writes the research journal, or retains the journal key.

Journal creation is deliberately non-destructive after it reserves the final
name: no failure path unlinks that inode. A failure before durable initialization
therefore leaves an untrusted mode-`0600` residue, while a failure after journal
bytes are synchronized has an explicitly ambiguous outcome. The residue must be
retained for independent inspection; it must not be deleted or reused as though
the attempt never occurred. Creation, append, and forward recovery reject Darwin
extended ACLs on the private parent and journal, and synchronize the journal and
parent with `fsync` plus `F_FULLFSYNC` on Darwin. A failed append or recovery must
be reconciled from the independently retained prior checkpoint.

For Mac-hosted Linux runs, the bridged raw record retains the source VM snapshot
digest. The journal commitment attests that the complete source VM object was
live-validated when export occurred, but this baseline archive does not retain
the full VM transport object. It is therefore sufficient for journal-backed
coordinator reopen, not for an independent third party to re-review every VM
transport byte without the original lower-layer evidence archive. Retaining
that complete transport object is a future strengthening, not a fact inferred
from the current format.
