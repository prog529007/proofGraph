# Cross-platform verification

Status: experimental architecture, native-Darwin shadow executor, and
non-authorizing Linux executor-successor candidate as of 2026-08-26. Linux
x86-64 V1 remains the only locked certification runtime. This document does
not qualify a Mac, VM, host, image, or deployment for production authority.

## Decision

Platform support is a property of an exact verifier environment, not a new
ProofGraph role. The established roles remain:

- the coordinator owns campaign state, trusted checker replay, derivation,
  promotion, and the single-writer research journal;
- workers execute immutable orders and return authority-inert material; and
- the broker and transport lease work and retain bytes but never interpret a
  result as mathematical evidence.

The implementation now names a worker environment and a separate aggregate
verification boundary because they belong to different trust domains:

- a **worker execution environment** is the untrusted runtime selected for one
  remote attempt; and
- a **configured verification boundary** declaratively binds the coordinator
  identity together with the intended verifier runner, platform, toolchain,
  sandbox, checker set, and policies.

Neither record identifies a physical host, VM, signature, or attestation merely
because it contains platform labels. Deployment qualification is a separate
operational process. The word **appliance** is reserved for a concrete immutable
VM image and its deployment, if ProofGraph later builds one; it is not a
protocol role or a synonym for any verifier.

## Current platform state

| Environment | Implemented capability | Current authority status |
| --- | --- | --- |
| Linux x86-64 | locked `LocalExecutor`, Landlock/seccomp isolation, resource limits, and pinned production Lean/compiler layout | historical locked certification reference; fresh qualification must address the launcher caveat below |
| Linux x86-64 V2 candidate | independent `LocalExecutorV2`; descriptor-bound isolated helper and initial executable launch; Landlock ABI 6 scopes; seccomp and explicit `RLIMIT_AS` semantics; bounded parent capture and descriptor-relative output harvest | experimental qualification target only; `authority_eligible` is false and no V1 authority path imports it |
| Darwin ARM64/x86-64 portable lane | imports, assets, research contracts, and native/non-Rosetta process checks | development capability only |
| Native Darwin Seatbelt experiment | real filesystem/network/process/signal probes; an isolated absolute launcher; bounded shadow execution; canonical differential records | permanently authority-ineligible in version 2 |
| Mac hosting a Linux verifier VM | possible packaging direction for a separately qualified Linux environment | not implemented or qualified |

The Darwin experiment is meaningful progress: it executes actual requests
under a parameterized Seatbelt policy; launches a self-contained helper by
absolute path under Python `-I -S -B`; hashes and rechecks the launcher,
`sandbox-exec`, target executable, implementation, and executor configuration
at defined stages, without descriptor-binding the path-launched executable;
reserves the fixed environment; requires a finite timeout and a pre-existing,
empty, current-user-owned, non-shared-writable output root; uses bounded file-backed diagnostic
capture; monitors output byte/count/depth caps; kills and reaps the process
group; and harvests only regular, singly linked outputs. The adversarial suite
covers pre-sandbox module/site shadowing, stream and file-count floods,
prepopulation, executable drift, timeouts, filesystem access, network
operations, and process creation.

It is deliberately not described as production-equivalent. On the tested
native ARM64 Mac, the probe denies undeclared reads and writes, IPv4 bind and
connect, Unix-socket bind, process fork, and external signals while retaining
threads. It also records that ordinary socket construction and local
`socketpair` IPC are still possible and that this version-2 executor has no
supported mechanism establishing the exact per-process memory ceiling required
by the current contract. That is not a claim about every possible privileged
Darwin design or Linux VM. The probe and target dynamic-library
closures are also not byte-pinned. More importantly,
`/usr/bin/sandbox-exec` and SBPL are deprecated/private interfaces. A passing
probe cannot turn that implementation into a supported security boundary.
The aggregate output cap is parent-monitored rather than an atomic kernel
quota, and path harvesting remains a host-trusted TOCTOU boundary. CPU and
descriptor probe fields currently establish that their `setrlimit` calls work;
they are not yet adversarial over-limit evidence.

The locked certification runtime also requires the exact `LocalExecutor` type
and its Linux isolation identity. The experimental Darwin executor therefore
cannot enter existing certification authority through structural typing or a
configuration flag. Native Darwin authority needs a versioned core successor
and fresh approvals after the platform boundary is qualified.

There is also a locked-reference launcher caveat. The historical Linux
`LocalExecutor` starts `python -m proofgraph.sandbox_worker` from the request
working directory before Landlock, seccomp, and resource limits are installed.
That startup shape permits request-directory Python startup/module shadowing
before the sandbox boundary. This branch preserves the approved source bytes
rather than silently rewriting their identity, so it does not fix that issue in
place. The additive V2 candidate now adopts a descriptor-bound Python and
initial target executable, an isolated stdlib-only helper, bounded diagnostic
capture,
descriptor-relative bounded output harvesting, and adversarial control probes.
That closes the identified startup and unbounded-parent implementation shapes
in the candidate; it does not qualify the candidate or alter historical
authority. Its remaining gaps include post-execution rather than kernel-atomic
aggregate output accounting, mutable-inode executable and read-tree races,
non-recursive runtime-directory identity, no job-scoped task ceiling, the
audit burden of a default-allow syscall policy, no immutable
host/kernel/toolchain attestation, no namespace boundary, general Landlock
rules that still permit post-launch execution of unbound allowed bytes, trusted
caller-selected read paths that are not confined to immutable staging roots,
and no validator/audit/reproduction authority integration. The exact additive
migration and approval gates are in
[`EXECUTOR_V2_MIGRATION.md`](EXECUTOR_V2_MIGRATION.md).

## Correct distributed acceptance sequence

The private version-4 broker/coordinator rehearsal implements the following
stage order:

1. The coordinator publishes the immutable work and stripped action together
   with a stable worker-environment identity, its per-work requirement, and the
   configured verification boundary.
2. A worker can claim the order only when its advertised stable environment
   digest matches. Routing equality is compatibility, not attestation.
3. The worker returns a submitted, checked attempt plus a
   `DeclaredWorkerEnvironmentClaim` bound to the exact requirement, consumer,
   and lease generation. The name is intentional: this is an unauthenticated
   worker statement, not proof of execution location.
   Configured completions must use `unmeasured_external_import` telemetry with
   null counters, so the journal charges the action's full wall-time
   reservation instead of trusting a worker-authored duration.
4. The broker verifies canonical bindings and quarantine bytes. Completion
   persists no terminal or acceptance receipt.
5. The coordinator reconstructs the exact broker result and inputs, selects a
   checker that explicitly declares the bound checker identity, and reruns it.
   Any mismatch stops before journal mutation. Version 4 binds the configured
   verification boundary but does not claim the in-process replay ran under it;
   an identity-bearing isolated verifier runner is still a production gate.
6. Only after exact replay does the campaign runner reconstruct the durable
   decision, derive and promote allowed material, and append or recover the
   journal terminal.
7. The coordinator creates a `CoordinatorAcceptanceReceipt` over the worker
   requirement/claim, configured verification boundary, trusted replay result,
   and returned terminal. The receipt rejects terminal semantics derivable
   from those records when they conflict. Broker acknowledgement atomically
   stores the terminal and receipt; it does not duplicate the configuration as
   an “accepted environment.”

This order removes the previous architectural mismatch in which an
“appliance” was attached to the untrusted worker claim even though the trusted
checker and journal were coordinator-owned. Worker location and verifier
location may be the same by deployment choice, but the protocol never infers
that they are the same trust domain.

The receipt is a canonical, post-acceptance linkage record. It checks the
derivable outcome, promoted/quarantined outputs, known ordinary-blob bounds,
wall charge, and a minimum output charge. Without the adapter delta and actual
journal/CAS, it cannot prove the exact frontier, derived/materialized set,
journal existence, or execution location. It creates no authority. The
supported coordinator composition supplies the ordering guarantee; the broker
alone cannot.

The broker retains a no-environment mode solely for its direct local transport
rehearsal. That mode cannot be used by the version-4 distributed coordinator,
cannot be claimed by an environment-bound worker, and cannot carry a configured
verification boundary, terminal, or acceptance provenance.

## Environment records

The companion records leave the existing version-2 work-order and completion
bytes unchanged:

- `WorkerExecutionEnvironmentIdentity` identifies reusable worker execution,
  isolation, resource, and network policy manifests;
- `WorkerExecutionEnvironmentRequirement` binds that identity to one work
  order;
- `DeclaredWorkerEnvironmentClaim` binds the worker's declaration to one lease;
- `ConfiguredVerificationBoundary` pins the OS, architecture, runtime,
  toolchain, sandbox, coordinator/checker-runner implementations, checker set,
  and policies the coordinator is configured to require; it is not evidence
  that this boundary executed; and
- `CoordinatorAcceptanceReceipt` links those exact records; the supported
  coordinator composition emits it only after trusted replay and journal
  acceptance, while the record alone cannot prove that ordering or journal
  existence.

All five records are explicitly authority-inert. They do not contain a generic
`trusted`, `production`, or `qualified` boolean because such flags would be
self-asserted. Qualification belongs to an external, versioned decision record
or approved package that binds concrete evidence.

## Path to native Darwin equivalence

“Same level as Linux” means equivalent fail-closed guarantees and independent
verification quality, not merely the same command exit code. Before native
Darwin can be an alternative certification host, it needs all of the following:

1. **Supported isolation.** Replace the deprecated Seatbelt command-line
   experiment with a supported, signed App Sandbox/XPC design or another
   reviewed boundary. Prove filesystem, network, process, IPC, signal, device,
   and output restrictions with adversarial tests.
2. **Exact resource enforcement.** Supply dependable wall, CPU, process,
   descriptor, output-size, and memory ceilings with documented semantics.
   Refuse any request whose declared controls cannot be enforced.
3. **Toolchain identity.** Bind exact native Darwin Python, Lean, compiler,
   checker source/dependencies, sandbox policy, and OS build manifests. The
   current Linux compiler path and binaries cannot simply be relabelled as
   Darwin equivalents.
4. **Semantic and differential evidence.** Run deterministic valid, invalid,
   malformed, timeout, budget, crash, and adversarial fixtures through Linux
   and Darwin. Require the same verification decisions and explain every
   platform-dependent raw-process difference.
5. **Lifecycle qualification.** Test fresh boot, sleep/wake, update, rollback,
   power loss, filesystem/object-store failure, and recovery without shared
   mutable checkout or journal access.
6. **Versioned authority integration.** Introduce an exact core interface and
   isolation identity successor, lock the approved source/toolchain closure,
   and issue fresh package approvals. Do not modify or silently widen historical
   Linux approvals.

A Linux VM on a Mac is a separate and potentially shorter path. If implemented,
it should be called an appliance only when the VM image is immutable and
identity-bound. Containers and ordinary runtime probes do not establish that.
The VM still needs an authenticated management channel, isolated storage,
fresh-boot qualification, resource enforcement, and lifecycle tests.

## CI meaning

Native Darwin CI can continuously exercise both portable contracts and the
experimental isolation probe/executor on ARM64 and x86-64 runners. Those jobs
should fail when a required observed control regresses, while continuing to assert
`authority_eligible == false`, `production_equivalent == false`, and
`exact_memory_limit_enforced == false` for version 2.

The separate `check-linux-v2-experimental` lane requires a Linux x86-64
process with no known qemu-user indicators, Landlock ABI 6, descriptor
execution, and the required libseccomp surface, then executes the real
adversarial V2 probe. It fails instead of silently skipping when that
explicitly selected host lacks those capabilities. Absence of known emulation
markers is not hardware or host attestation.
A green run is regression evidence and qualification input for that ephemeral
CI run and environment; it is not host attestation, an approval, or activation.

The checked-in differential unit tests validate canonical comparison semantics
with synthetic fingerprints. CI does not yet run the same real verification
corpus through Linux and Darwin and join those observations; that remains a
qualification milestone, not present evidence.

Hosted CI cannot qualify a physical Mac deployment, prove a measured boot,
exercise all sleep/power/update behavior, or approve a new certification
runtime. Green Darwin jobs are shadow-executor evidence and regression
protection, not production authorization.

## Nonclaims

This experimental branch does not provide:

- a production multi-host service, authenticated transport, or coordinator
  fencing;
- a qualified native Darwin verifier or Linux VM appliance;
- a claim that a worker environment is attested;
- a cryptographically authenticated acceptance receipt;
- equivalence of Linux and Darwin resource or isolation semantics; or
- permission to relock, reinterpret, or replace approved certification
  packages.

The current result is narrower: the trust domains and terminology now match
the implementation, the distributed acceptance sequence places trusted replay
before authority-owned state, and native Darwin has a real, measurable shadow
execution path from which qualification work can proceed without weakening
ProofGraph's discovery or verification quality.
