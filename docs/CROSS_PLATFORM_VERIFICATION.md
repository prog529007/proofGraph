# Cross-platform verification

Status: experimental V2 implementation and deployment-qualification work as
of 2026-09-01. Linux x86-64 V1 remains the only historical locked
certification runtime. The additive V2 authority and closure path is
implemented but no V2 deployment has received a live owner approval and
authenticated state enablement. This document does not approve a Mac, VM,
host, image, or deployment for production authority.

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
operational process. **Appliance is not a ProofGraph role or authority term.**
The concrete implementation is called a Mac-hosted Linux verifier VM.

## Current platform state

| Environment | Implemented capability | Current authority status |
| --- | --- | --- |
| Linux x86-64 | locked `LocalExecutor`, Landlock/seccomp isolation, resource limits, and pinned production Lean/compiler layout | historical locked certification reference; fresh qualification must address the launcher caveat below |
| Linux x86-64 V2 candidate | independent `LocalExecutorV2`; descriptor-bound isolated launch; exact critical runtime manifest; coordinator-owned staging; fixed qualification corpus; factory-sealed validator/audit/reproduction evidence; and generation-separated V2 closure | authority-capable only behind one exact `ReviewedVerifierDeploymentV4`, an owner-issued `VerifierApprovalV3`, and authenticated V3 state that enables it; no such live deployment record currently exists |
| Linux ARM64 V2 candidate | distinct `LocalExecutorV2Arm64` implementation/configuration/backend identities and native AArch64 ELF/seccomp behavior under the same runtime, qualification, evidence, and closure contract | same not-enabled status as x86-64; native ARM64 CI is regression and prospective qualification evidence, not approval |
| Darwin ARM64/x86-64 portable lane | imports, assets, research contracts, and native/non-Rosetta process checks | development capability only |
| Legacy native Darwin shadow executor | research-only filesystem/network/process/signal probes and differential records in `proofgraph_research` | permanently authority-ineligible; unchanged by the native Darwin V2 work |
| Native Darwin V2 candidate | architecture-specific ARM64/x86-64 executors; exact launcher, worker, executable, runtime, Seatbelt-policy, environment, stable unprivileged/untainted process, and capability identities; coordinator-owned staging; typed external runtime-closure review; fresh pre/post recapture; explicit per-capability evidence indexing with direct environment/input/output/open-file/CPU/memory/wall controls and live IPv4/Unix connect denial; exact manifest-last qualification publication; manifest-bound external review; the same approval/state/runtime/evidence closure integration; and a five-workflow/15-case generated-GF(2) ARM64 corpus with exact successor-review-input and candidate-capture bridges | structurally eligible for the portable baseline authority chain only; the composer/review publisher remain authority-inert, the bridge can create only an authority-inert exact candidate, and no exact Mac deployment has completed live candidate capture, review, owner approval, or authenticated state enablement |
| Mac-hosted Linux verifier VM | canonical image/request/receipt contracts; digest-bound Virtualization.framework launcher with an explicit discarded virtio console; read-only root plus newly formatted disposable scratch; no network/share devices; bounded one-shot virtio-socket transport; explicit private temporary-parent and ACL-free launch-artifact parent-chain custody; same-UID process exclusion plus child no-fork enforcement; deterministic image-build contract; authority-inert qualification harness; manifest-last evidence publication; and V4 deployment review with typed containment/signing plus categorized operational evidence | structurally eligible for the same V2 baseline authority chain as native Linux, but no actual guest artifact/host has yet completed a live reviewed-deployment, owner-approval, and authenticated-state selection |

The Darwin CI matrix exercises the native Darwin V2 implementation and the
Swift runner/portable VM contracts on Apple Silicon and Intel hosts. CI output
is ephemeral regression and qualification input, not a reviewed deployment,
host attestation, approval, or state enablement. It is also not live VM
evidence: CI has no reviewed final guest artifacts and exercises the VM
qualification producer/reviewer publication path with the live VM execution seam mocked.
Synthetic adapter transcripts remain useful regressions but cannot establish
the independently reviewed host/build facts required by Mac deployment review.

The offline authority controller, newest-head-anchored coordinator bootstrap,
and live archive-before-journal persistence composition are implemented for
native Linux, native Darwin V2, and the Mac-hosted Linux VM. They close the
framework integration gap; they do not manufacture external evidence or
decisions. Consequently “Mac can be an authority host” now means that either a
genuinely reviewed native Darwin V2 deployment or a genuinely reviewed
Mac-hosted Linux VM can enter the baseline
qualification/review/approval/state/resolution/closure pipeline. It does not
mean this checkout contains such a live deployment. The older research shadow
executor remains a separate, permanently authority-ineligible path.

The Linux V2 profiles require Landlock ABI 6 because their exact policy
installs both ABI 6 IPC scopes, not because ProofGraph recognizes only one
Linux distribution. The signal scope prevents an untrusted checker from
signaling processes outside its Landlock domain while allowing threads inside
that domain. The abstract-UNIX scope is retained as defense in depth alongside
the independent seccomp denial of socket creation. ABI 3/4 kernels can still
host development and non-authoritative work, but they do not enforce this
profile; a different profile would need its own semantics and qualification.
External-signal denial is presently bound by the exact executor implementation
and isolation-policy identities rather than surfaced as a separate authority
capability field.

The native Darwin V2 successor executes actual requests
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

It is deliberately a baseline profile, not a high-assurance or generic
“production-equivalent Mac” claim. The required probe denies undeclared reads
and writes, IPv4 bind/connect, Unix-socket bind/connect, fork/spawn,
unapproved exec, and external signals while retaining threads. The connect
observation targets a live, unsandboxed-control-tested IPv4 or Unix listener
and requires a policy denial rather than accepting a closed or absent endpoint
failure. Ordinary unbound socket creation and local `socketpair` IPC remain
possible. Memory is enforced as a monitored
acceptance ceiling with a mandatory final `wait4` peak-RSS observation; it is
not a kernel-atomic job limit. `/usr/bin/sandbox-exec` and SBPL are
deprecated/private interfaces, and same-user mutable-path races and
host-trusted harvesting remain declared trusted-host semantics. The candidate
therefore binds the exact OS build, toolchain/runtime closure, policy, and
capability contract, and any drift requires a new review rather than being
silently accepted.

The locked certification runtime still requires the exact `LocalExecutor` type
and Linux isolation identity. Native Darwin cannot enter that historical
authority through structural typing or a configuration flag. The new Darwin
V2 path is a separate core successor and still requires retained qualification
evidence, its exact external deployment review, a fresh owner approval, and
authenticated enablement before any run can become authoritative.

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
authority. The low-level executor remains deliberately authority-ineligible on
its own. The production runtime confines authority-path inputs and outputs to
coordinator-owned private staging, requires exact regular critical-runtime
files, rechecks their byte identities around each run, and limits Landlock
execution to the initial native ELF command and loader, or to an exact
isolated-shebang command plus its native interpreter/loader chain. Factory-sealed V2
validator and audit evidence, V4 reproduction execution evidence, and the
generation-3 closure wire now bind those runs to an enabled approval chain.

The first native-Darwin canary's former framework gaps are now implemented: its
five workflows cover primary/independent statement and solution validation plus
an exact three-record dependency audit; its registry binds current closure V2
and reproduction V3; and its review-input publisher and candidate bridge
cross-pair the exact corpus, materialized launcher, runtime-toolchain identity,
and ARM64 deployment configuration. These are authority-inert mechanisms, not
a completed deployment. The remaining baseline work is live and external:
publish and independently review the exact successor inputs, provision the
non-writable runner/toolchain configuration, capture the live candidate, retain
the full qualification corpus on the intended host, complete runtime-closure
and platform deployment review, have the owner issue one
`VerifierApprovalV3`, enable it in authenticated V3 state, and install its
newest checkpoint through a rollback-independent coordinator channel.
The approval lifecycle is `[enabled_at, disabled_at)`; closing it is terminal
for that digest, and later authorization requires a fresh approval.
Post-execution aggregate-output accounting, same-user mutable
inode races, the absence of a kernel job-scoped task ceiling, and the audit
burden of a default-allow syscall policy remain documented resource/trusted-host
semantics. Immutable-host or measured-boot attestation, kernel-atomic aggregate
quotas, and stronger namespace separation are high-assurance additions rather
than undisclosed baseline guarantees. The exact additive migration and approval gates are in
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

This order removes the previous architectural mismatch in which a verifier
host label was attached to the untrusted worker claim even though the trusted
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
self-asserted. Operational qualification evidence remains authority-inert;
authority requires the exact platform-specific reviewed deployment, an
owner-issued `VerifierApprovalV3`, and authenticated state enablement.

## Native Darwin and Mac-hosted alternatives

“Same level as Linux V2” means the same baseline authority lifecycle and
mathematical evidence gates, not identical kernel mechanisms or a shared
approval. The native Darwin V2 path now has its own architecture-specific
executor/profile identity, exact deployment/environment records, fresh
capability evidence, semantic/adversarial qualification, a typed closure review,
manifest-last publication and manifest-bound review support, authority
resolution, production-runtime preparation, and durable execution-evidence
routing. It never reuses a Linux approval. The concrete qualification handoff
is documented in
[`NATIVE_DARWIN_V2_QUALIFICATION.md`](NATIVE_DARWIN_V2_QUALIFICATION.md).

The boundary deliberately records its different enforcement semantics:

1. external filesystem, network, process creation, unapproved execution, and
   signal operations are denied by the exact Seatbelt policy and tested by a
   fresh capability suite;
2. wall, CPU, descriptor, file-size, stream, output-tree, and process limits
   are bounded, while memory is a monitored/final peak-RSS acceptance ceiling;
3. the sandbox child launcher and authority-coordinator Python are separate
   path-and-content identities; their declared runtime files, worker,
   `sandbox-exec`, Seatbelt policy, OS build, and executor configuration are
   content- and environment-bound, and a runtime recheck requires the retained
   coordinator executable to equal the interpreter currently in use;
4. construction and every capability/runtime recheck require one stable
   unprivileged process identity with equal nonzero real/effective UID and GID,
   plus an untainted Darwin `issetugid()` result; those facts are bound into
   configuration and evidence; and
5. qualification remains authority-inert until an external reviewer accepts
   the exact baseline candidate and evidence, the owner issues a fresh
   approval, and authenticated state enables it.

This makes native Darwin V2 baseline-authority-capable in the framework. It
does not make `/usr/bin/sandbox-exec` a supported public Apple API, supply
kernel-atomic aggregate memory enforcement, deny every residual socket/IPC
capability, attest an immutable host, or create lifecycle/recovery evidence.
Those facts keep it out of the high-assurance tier unless a stronger separately
versioned boundary is implemented and qualified. They do not silently weaken
the declared baseline contract.

A Linux VM on a Mac remains a separate production-target implementation path.
It is called a Mac-hosted Linux verifier VM, not an appliance. The exact runner and
image are identity-bound; the guest has no network or host-directory device;
and a bounded virtio-socket request/response is the only management channel.
The input/output protocol, authority bridge, deterministic image-build
contract, semantic/adversarial qualification harness, manifest-last producer,
and deployment-review handoff are implemented. It still needs an actual
artifact produced from the locked offline inputs, a live run of that corpus
through the exact adapter on each intended Mac deployment, an authority-inert
`ReviewedVerifierDeploymentV4`, an owner-issued `VerifierApprovalV3`, and
authenticated state enablement. Publication replay against the reviewer-controlled copy is
mandatory; a second independent live boot replay is required for high
assurance.

The image build has an explicit two-phase enrollment contract. A provisional
initramfs contains only a candidate bootstrap with desired executor policy and
critical paths; it contains no claimed final environment. `enroll-candidate`
creates a fresh nonce-bound challenge, `plan-candidate-launch` binds the exact
Swift runner, kernel, provisional initramfs, root image, port, kernel command
line, and resource configuration, and `run-candidate` actually invokes that
runner in a fresh private workspace. `run-candidate` requires the caller to
name the explicitly provisioned private temporary parent; it never selects an
ambient or default temporary directory. The retained run receipt contains the
exact launch manifest, runner status, and guest response bytes. Those bytes
remain unauthenticated, authority-inert review input: a structurally valid
receipt can be fabricated by a caller and must be independently reviewed or
replayed against the named artifacts.

The Mac adapter pins each unpredictable workspace and its parent, rejects
extended ACLs, and performs bounded descriptor-relative cleanup of only its
known regular-file inventory; it never recursively deletes a mutable path.
Production operation additionally requires a dedicated non-root verifier
account with matching real/effective UIDs, no unrelated same-UID process, and a
single-threaded launch, because Darwin
pathname execution and filesystem ownership do not isolate mutually
distrustful processes that share an account. Before `exec`, the runner inherits
a hard `RLIMIT_NPROC=0`, preventing fork/`posix_spawn` escape from its process
group. The launchd-managed Virtualization.framework XPC service is outside that
process tree. Cleanup therefore requires containment and group absence plus the
exact normal-success status emitted only after Swift receives VM stop
acknowledgment, releases its VM reference, removes scratch, and publishes the
bound response. Interrupted, forced, nonzero, or invalid-protocol paths fail
closed and preserve workspace residue. That residue must not be deleted or
reused until an operator independently proves both complete runner-process
absence and release by the VZ XPC service, or safely quiesces/reboots the
dedicated host; later runs use fresh workspaces.

Only the live candidate observer may create the final environment/bootstrap.
That bootstrap feeds a distinct deterministic initramfs rebuild; a final image
manifest rejects the provisional recipe, provisional initramfs, absent final
artifact verification, or a broken provisional-to-final binding. The
`build-review` command writes one bounded canonical
`LinuxVerifierVMBuildReviewBundleV2` containing every recipe, lifecycle,
compile/root plan, candidate launch/receipt/observation, artifact-verification
record, final binding, and image manifest needed for external review. It cannot
create a reviewed deployment, approval, or trusted-state entry.

The final VM memory ceiling now separately covers the target subprocess limit
and a conservative fixed guest protocol/agent reserve. The host launcher gives
Virtualization.framework the image memory ceiling while the request retains
the smaller executor-enforced target limit. Until request/response handling is
streaming, this intentionally reserves simultaneous decoded and canonical
representations of the maximum input/output envelopes and prevents a profile
that would predictably OOM while serializing a permitted response.

## CI meaning

Native Darwin CI continuously exercises the legacy research shadow lane and
the separate native Darwin V2 baseline candidate on ARM64 and x86-64 runners.
The legacy lane continues to assert its non-authority flags. The V2 lane runs
the real containment/resource probes plus portable candidate, environment,
qualification, typed runtime-closure, manifest-last operator, manifest-bound
review, and authority-lifecycle regressions. Each architecture job retains the
exact six-member live publication inside a mode-preserving, replay-checked tar
transport for 14 days. A green job and its retained authority-inert bytes are
evidence for that ephemeral runner only; they are not an external deployment
review, owner approval, authenticated activation, or high-assurance host
attestation.

The separate `check-linux-v2-experimental` lane requires a Linux x86-64
process with no known qemu-user indicators, Landlock ABI 6, descriptor
execution, and the required libseccomp surface, then executes the real
adversarial V2 probe. It fails instead of silently skipping when that
explicitly selected host lacks those capabilities. Absence of known emulation
markers is not hardware or host attestation.
A green run is regression evidence and qualification input for that ephemeral
CI run and environment; it is not host attestation, an approval, or authority-state enablement.

The `check-linux-v2-arm64-experimental` lane applies the distinct native ARM64
profile on an ARM64 Linux runner. Both native Linux jobs additionally run
`check-linux-v2-live-qualification`: a real executor, exact candidate
persistence/reconstruction, operational semantic corpus, complete fixed probe
suite, qualification archive export/import, semantic/structural replay, and
report review. Successful jobs
retain the authority-inert candidate and qualification archive plus a third
canonical `strace` discovery record. That record retains bounded raw bootstrap
and target streams, validates a descriptor-clean handoff, derives exercised
`open`/`openat`/`openat2` activity only from the target boundary onward, and
conservatively reports unresolved target paths; its schema fixes closure
completeness as unestablished. It does not prove that no unexercised dependency
exists, satisfy the separate declarative closure review, issue a reviewed
deployment or approval, or mutate authority state.

Darwin jobs also run the live native Darwin V2 capability and operational
qualification paths plus the six-member manifest-last producer and strict
replay, then compile the exact Swift VM launcher and exercise the portable VM
contracts, host adapter, image-build
preflight, lifecycle-tier schema, authority bridge, and qualification-report
logic. They also exercise manifest-last qualification publication and the
manifest-bound deployment-review handoff with the VM execution seam mocked.
These jobs do not boot a reviewed guest image, establish the external
host/build evidence, or qualify a Mac deployment.

The checked-in differential unit tests validate canonical comparison semantics
with synthetic fingerprints. CI does not yet run the same real verification
corpus through Linux and Darwin and join those observations; that remains a
qualification milestone, not present evidence.

Hosted CI cannot qualify a physical Mac deployment, prove a measured boot,
exercise all sleep/power/update behavior, or approve a new certification
runtime. Green Darwin jobs provide legacy-shadow evidence plus native Darwin V2
regression and authority-inert qualification input, not production
authorization.

## Nonclaims

This experimental branch does not provide:

- a production multi-host service, authenticated transport, or coordinator
  fencing;
- an approved and state-enabled native Darwin or Mac-hosted Linux verifier;
- a claim that a worker environment is attested;
- a cryptographically authenticated acceptance receipt;
- equivalence of Linux and Darwin resource or isolation semantics; or
- permission to relock, reinterpret, or replace approved certification
  packages.

The current result is narrower: the trust domains and terminology match the
implementation; the distributed acceptance sequence places trusted replay
before authority-owned state; Linux V2, native Darwin V2, and a Mac-hosted
Linux VM share the same generation-separated baseline evidence/closure
boundary; and the older Darwin research executor remains a measurable shadow
path. An exact retained deployment package, external review, owner approval,
and authenticated state enablement remain mandatory for every live deployment.
