# Experimental Mac production-verifier host contract

Status: host-role and appliance-qualification scaffolding on the experimental
`dev/framework-performance` branch. This document does not claim that a
production verifier appliance, remote-verifier service, or qualified physical
Mac deployment exists.

## Decision

A Mac may supervise ProofGraph, but native Darwin is not an authoritative
verification environment. The current reference verifier remains the exact
Linux x86-64 execution profile whose filesystem and network isolation is
implemented by Landlock and seccomp. Production-equivalent verification from a
Mac therefore means one of these two topologies:

- an Intel Mac supervises a pinned x86-64 Linux **full virtual machine** using
  hardware virtualization; or
- an Apple Silicon Mac supervises a separately operated, native x86-64 Linux
  verifier appliance over an authenticated management connection.

The second topology is the initial production target. Full-system x86-64
emulation on Apple Silicon may be useful for development and shadow tests, but
it is not production-equivalent until the unchanged resource budgets and the
complete differential and adversarial gates below pass. A native Linux ARM64
verifier would be a separately versioned future execution profile, never an
implicit substitute for the existing x86-64 profile.

```text
  native macOS                              qualified Linux x86-64 appliance
  -----------------                         ------------------------------
  supervision and UI       authenticated     one exclusive coordinator
  start/stop/status only  <--------------->  single-writer journal
  no verifier authority                      derivation and promotion
  no journal filesystem                      trusted checker replay
                                             Landlock/seccomp verifier
                                             ordinary CAS + quarantine
                                                     |
                                                     | pull only
                                                     v
                                             authority-inert workers
```

This topology keeps the existing single-writer journal and authority-inert
transport boundaries intact. The Mac does not open the journal, promote CAS
objects, construct a checked result, derive a graph delta, or append a terminal.
An observation API may expose immutable, read-only snapshots to a Mac UI; a
shared checkout or journal mount may not.

## Role vocabulary

The host checks use deliberately narrow terms:

- **Mac controller** means that the native process can run portable
  controller, observation, and UI code and that it identifies itself as
  Darwin. It grants no verifier authority.
- **Linux verifier runtime** means that an x86-64 Linux process can enforce the
  existing sandbox and exact tool requirements. It is a runtime prerequisite,
  not proof that the containing image is immutable. The current doctor calls
  this profile `linux-verifier-appliance` for deployment routing, but its
  execution-mode check explicitly disclaims host attestation; it cannot issue a
  qualified-appliance record.
- **Qualified verifier appliance** means that an immutable appliance identity
  has been matched against a fresh runtime observation and all production gates
  have passed on the real deployment topology. Hosted CI and an ordinary
  container do not satisfy this definition.
- **Production-equivalent Mac host** means a physical Mac plus its supervisor
  and one qualified appliance have passed fresh boot, differential, crash,
  suspend, recovery, and update/rollback qualification. This status is not
  implemented or claimed by the current branch.

The distinctions are intentional. A successful portable test, Docker command,
VM boot, TLS handshake, sandbox probe, or worker completion proves only its own
bounded fact.

The `mac-production-host` doctor profile is deliberately unavailable until an
authenticated verifier-appliance bridge is implemented. A green
`mac-controller` profile therefore cannot be mistaken for a production-host
qualification.

## Appliance identity, observation, and receipts

Qualification needs two related records rather than one mixture of stable and
volatile facts.

The current experimental module, `proofgraph_research.verifier_appliance`,
defines four canonical, digest-bearing, authority-inert records:

- `VerifierApplianceIdentity`
  (`proofgraph.research.verifier-appliance-identity/1`);
- `VerifierApplianceWorkBinding`
  (`proofgraph.research.verifier-appliance-work-binding/1`);
- `VerifierApplianceObservation`
  (`proofgraph.research.verifier-appliance-observation/1`); and
- `VerifierApplianceRunReceipt`
  (`proofgraph.research.verifier-appliance-run-receipt/1`).

Each has `authority_effect=no-authority`, cannot create closure or an
authoritative status, and strictly reconstructs its canonical bytes. The work
binding links an appliance identity to an existing version-2 work order without
changing that work order. The observation links a capability-report digest to
the identity. It represents a fresh observation only after a future
qualification service supplies and authenticates freshness; the current record
carries a caller-declared digest. The run receipt cross-links those records to
the exact existing completion and attempt. There is deliberately no CLI, signature, remote
attestation, or production allowlist yet.

### Immutable appliance identity

The appliance identity is built before a run and is suitable for allowlisting.
It must bind at least:

- the identity profile and exact target architecture;
- the read-only root image, kernel, initrd, kernel configuration, and boot
  command line;
- the executor interface, isolation-backend name, and executor/sandbox source
  closure;
- the required Landlock ABI and the exact seccomp, Bubblewrap, and relevant
  AppArmor policy material;
- the Python interpreter, libpython or static-runtime fact, loader, shared
  libraries, and bounded standard-library closure;
- the pinned Lean declaration and complete Lean toolchain tree;
- the compiler, Lean-role launcher/interposer, and their loader closures;
- every enabled solver/checker and its transitive runtime closure, including
  exact NumPy, SciPy, and HiGHS material when the Cubic3DC solver is enabled;
- the enabled component identities and their resource/network/process
  policies; and
- the image-build recipe and dependency lock or content manifest used to
  reproduce those bytes.

The root image must be read-only. Journal/CAS state belongs on a separate
persistent data disk, and attempt scratch belongs on a disposable disk. A
mutable VM disk containing both the runtime and campaign state cannot have a
stable appliance-image identity.

The appliance identity does not acquire mathematical authority merely because
it is signed or allowlisted. Its purpose is to prevent a different runtime
from silently executing work under an expected component identity.

### Runtime observation and appliance run receipt

A fresh-boot qualification must observe the actual guest architecture, booted
kernel, Linux security module state, Landlock ABI, seccomp/Bubblewrap probes,
tool and runtime closures, immutable-image marker, and exact configured
resource policies. The current `VerifierApplianceObservation` binds the digest
of that capability report and exact identity fields; collection and remote
attestation are not implemented. Future qualification fails if a required field
is missing or differs; it never converts a missing requirement into a skip.

The deterministic `VerifierApplianceRunReceipt` is a **structural completion
link**, created by the broker when it accepts the worker completion and before
coordinator-side checker replay. It binds the appliance work binding and
observation to the exact existing completion/attempt, worker, checker, check
result, desired isolation backend, broker consumer, and positive lease
generation. It does not prove that the named worker/checker ran under that
backend. It deliberately excludes timestamps, timing, and Mac/hypervisor facts
so those volatile values cannot silently rotate the semantic cross-link.

A separate host-run provenance record, which is not implemented yet, should
record volatile provenance such as:

- physical Mac model and OS build;
- supervisor and hypervisor/emulator versions;
- VM configuration, CPU presentation, memory, and persistent-state identity;
- appliance identity and qualification-result digests;
- guest boot identifier and per-launch instance identifier;
- start/end times, clock-discontinuity observations, and measured resources;
  and
- the exact work, completion, terminal, and output identities for the run.

Volatile host facts must not be folded into mathematical output identity or the
deterministic appliance run receipt. They belong in host-run provenance so two
semantically identical verifications can be compared without pretending they
were the same physical execution.

An image signature authenticates a publisher; it does not prove that the
expected checker ran. A production run must match the identity and execute the
checker gate described next.

In the current emulator, the consumer label, appliance identity, and capability
report digest are supplied by the caller rather than an authenticated workload
principal or qualification service. SQLite integrity checks catch malformed or
inconsistently indexed rows, not a coherent rewrite by a database writer. These
records are therefore provenance scaffolding only. Production requires
principal-bound claims, strict resolvable capability-report bytes with a fresh
boot/session challenge, append-only/audited publication anchors, and a separate
post-replay acceptance record.

## Trusted checker boundary

The experimental distributed broker accepts a structurally bound
`CheckedResearchAttempt`; it does not cryptographically prove that the named
checker executed. Exact worker/checker digests and mTLS authorization prevent
misrouting and substitution by cooperating services, but a canonical hash is
not an execution attestation.

For the initial Mac-host topology, the worker may remain authority-inert and
remote, but the qualified Linux appliance must rerun the exact bound checker
over the quarantined submission before coordinator derivation or promotion.
The checker implementation and its toolchain are part of the appliance
identity. The runtime checker object must also declare the same canonical
checker identity as the action and registry route. The coordinator then
reconstructs the work order from its durable decision and uses the existing
acceptance seam. Worker-supplied checked-result fields alone are insufficient;
the declaration still relies on the appliance manifest to bind actual source
and dependency bytes.

Coordinator import reruns the checker on every retry, including recovery after
a terminal was committed but before broker acknowledgement. Checkers must be
deterministic and the exact prior appliance must remain available until work is
acknowledged. A future coordinator-owned post-replay receipt should make that
gate durable without treating the worker completion receipt as checker
attestation.

The experimental coordinator implements this local replay boundary now. It
requires an exact component registry and appliance identity, refuses to publish
an order whose checker is unavailable, resolves the exact broker-owned inputs,
and requires trusted replay to match the worker-side canonical result before
campaign acceptance. A failure leaves the journal untouched and the broker
completion retryable. The code does not yet prove that the coordinator or
checker is running in the claimed image; that remains the appliance build,
measurement, authentication, and qualification work described below.

Moving checker execution outside the appliance would require a new versioned
two-stage protocol or independently verified execution attestation. It must not
be introduced as an optional flag on the current work-completion profile.
Likewise, the research work/completion protocol is not a remote core
certification protocol and must not be presented as one.

## Intel and Apple Silicon operation

### Intel Mac

The intended local topology uses a full x86-64 Linux VM with hardware
virtualization through Apple's Hypervisor.framework/HVF, never TCG emulation.
The appliance receives no shared ProofGraph checkout or host home-directory
mount. A narrow management channel and explicitly transferred, digest-checked
inputs replace shared paths. Container engines remain useful for portable and
calibration development, but their shared host kernel is not the qualified
appliance kernel.

### Apple Silicon Mac

The initial production path uses a remote native x86-64 appliance. The Mac is
only its controller and observer. A local ARM64 container is the wrong
architecture; an `--platform linux/amd64` container normally adds user-mode
emulation while still sharing another VM's kernel. Neither is equivalent to a
fresh boot of the identity-bound x86-64 appliance.

A local full-system x86-64 emulator may run shadow verification. It must use
the same appliance bytes and unchanged budgets, identify emulation in future
host-run provenance, and remain non-authorizing until sustained parity and the
complete qualification matrix pass. If it cannot meet the existing time and
memory ceilings, the correct response is to use the remote x86-64 appliance,
not to weaken those ceilings.

## Power, clock, lease, and snapshot rules

Laptop lifecycle is an operational fault boundary, not a harmless pause.

The experimental SQLite broker persists absolute `time.time_ns()` lease
deadlines. A host or guest suspend can jump wall time forward so a lease expires
on resume; a clock rollback can retain a lease longer than intended. The
generation and token checks still prevent stale completion from winning, so
these events do not grant authority, but they can cause duplicate stochastic
work or dead letters.

Production operation therefore requires:

1. stop admitting work before an intentional local-VM suspend or shutdown;
2. drain active work where possible and leave every open decision intact;
3. treat an unexpected sleep, wake, boot-ID change, clock regression, or lost
   heartbeat as a crash boundary;
4. after resume, block import/promotion, requalify the appliance, run broker,
   journal, and CAS integrity checks, then allow the normal lease-expiry path to
   requeue work;
5. never decrement a delivery generation, resurrect a stale lease, or turn a
   dead letter into mathematical negative evidence; and
6. keep worker heartbeat scheduling relative to server replies rather than
   comparing unsynchronized worker and coordinator wall clocks.

A macOS power assertion may reduce accidental idle sleep while a local VM is
active, but it is not a correctness boundary and does not make lid-close or
power loss impossible. A remote appliance avoids making laptop sleep a verifier
outage.

Live VM snapshots, clones, and rollback are forbidden while campaign state is
open. The current coordinator has no epoch or fencing protocol; restoring a
snapshot could resurrect journal and lease state or create two coordinators.
Backups must be application-consistent, integrity-checked exports, followed by
a single-instance restore drill. High availability and coordinator failover
remain separate versioned protocol work.

## Qualification gates

The production-equivalence gate is conjunctive:

1. **Build gate:** reproduce the read-only image from pinned, digest-verified
   inputs; emit its manifest/SBOM; verify the image signature and exact digest.
2. **Fresh-boot gate:** boot without shared host paths, match the appliance
   identity, and pass every required doctor check without skips.
3. **Sandbox gate:** run filesystem, network, process, resource, and output-path
   adversarial probes under the actual guest kernel and security policy.
4. **Toolchain gate:** match Python/libpython/loader, Lean, compiler/interposer,
   solver, checker, and source-closure identities.
5. **Semantic differential gate:** for deterministic campaigns, require exact
   work-order, completion, terminal, frontier, promoted-byte, and final-result
   parity with the native x86-64 Linux reference. Compare timing and memory as
   run provenance, not semantic identity.
6. **Recovery gate:** exercise crashes before/after publish, quarantine,
   completion, journal append, and acknowledgement, plus host sleep/wake,
   guest reboot, network loss, disk-full, clock discontinuity, and corrupt CAS.
7. **Role gate:** prove the native Mac cannot acquire verifier, journal,
   promotion, or checker authority and that a worker cannot read the journal or
   ordinary-write/promote CAS objects.
8. **Update gate:** drain open decisions, qualify the replacement image, retain
   the old image needed for exact in-flight recovery, and demonstrate rollback.

The rollout is then shadow mode, disposable/preapproved campaigns, and only
after sustained parity an explicit owner decision to enable production
authority. No gate automatically grants that decision.

## What hosted CI proves

The workflow has native `macos-15` ARM64 and `macos-15-intel` x86-64 controller
lanes. They run portable checks, require the exact native architecture, require
the Mac-controller doctor profile, and require both the Linux-appliance and
production-host doctor profiles to remain unavailable. These are role
diagnostics, not an executor interlock: the locked historical
`proofgraph.sandbox`/`LocalExecutor` still lacks an explicit Darwin gate, so
production equivalence remains blocked until a versioned successor enforces
that boundary. These lanes catch Darwin path, import, model, telemetry, and
controller regressions.

Hosted macOS CI does **not** prove:

- a physical laptop's sleep/wake or power-loss behavior;
- nested/full-VM hardware virtualization;
- an immutable Linux image, booted kernel, or separate state disk;
- Linux sandbox behavior;
- remote x86-64 connectivity or service authorization; or
- production equivalence.

The Linux GitHub jobs likewise exercise a mutable hosted runner, not the final
appliance image. Docker/Colima and a pinned `linux/amd64` calibration container
are valuable compatibility tools, but a container shares its host/VM kernel and
must not emit an appliance qualification.

The eventual physical-host lane must use a dedicated self-hosted Mac, boot a
fresh pinned appliance, perform the full qualification matrix, destroy the
disposable guest, and retain the manifest and run receipt as test artifacts.

## Operator runbook

Until the appliance and management service exist, this is a target runbook,
not an executable production procedure.

### Provision

1. Verify the image signature, image digest, manifest, and supervisor binary.
2. Create one read-only root disk, one new persistent state disk, and one
   disposable scratch disk; configure no shared folders or host sockets beyond
   the narrow management channel.
3. Record the physical host and VM configuration in run provenance.
4. Boot one instance and reject a second instance for the same state disk.
5. Run fresh-boot qualification and retain its canonical result.

### Start or resume work

1. Recheck the appliance identity and guest boot/instance identifiers.
2. Validate the journal, ordinary CAS, quarantine CAS, and broker.
3. Confirm that no incompatible open decision crosses an image/component
   upgrade.
4. Start the single coordinator, then enable worker pulls.
5. Expose only read-only observations to the Mac UI.

### Sleep, shutdown, and recovery

1. Disable new pulls and attempt to drain active leases.
2. Stop the coordinator before an intentional local-VM shutdown.
3. On an unexpected interruption, keep imports disabled until fresh
   qualification and all integrity checks finish.
4. Let generation-fenced lease expiry and idempotent import recover retained
   work; never edit broker or journal rows manually.
5. Escalate dead letters for diagnosis without translating them into a claim.

### Upgrade and rollback

1. Drain all open decisions, or retain the exact old appliance capable of
   accepting them.
2. Build and qualify a new immutable image under a new identity.
3. Back up and integrity-check persistent state using the application-level
   procedure.
4. Start the replacement in shadow mode before allowing authority.
5. Roll back by shutting down the replacement and starting the single retained
   old appliance against a compatible state copy; never run both.

## Current nonclaims and next implementation boundary

This branch now defines and tests host roles, authority-inert appliance
contracts, exact broker routing/receipts, and coordinator-local checker replay.
It does not yet include an immutable VM image, signed-image distribution,
remote management service, remote observation service, mTLS worker API,
PostgreSQL/S3 transport, trusted-checker service split, physical-Mac runner, or
production qualification receipt.

The private broker schema intentionally rotated from version 1 to version 2
without migration. Drain and archive a version-1 database with its matching old
code, then create a fresh version-2 database. Historical rows must never be
rewritten to invent appliance provenance.

The next honest milestone is a local process split inside Linux with no shared
journal access, followed by a reproducible x86-64 VM image and a fresh-boot
self-hosted qualification harness. Multi-host transport, coordinator fencing,
native ARM64 verification, and production authority remain later, separately
versioned work.
