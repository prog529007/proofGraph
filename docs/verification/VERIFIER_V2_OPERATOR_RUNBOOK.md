# Experimental V2 verifier operator runbook

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

Status: experimental baseline-candidate workflow on
`dev/framework-performance`. Nothing described here is an approval, trusted
authority-state selection, production authorization, or mainline deployment.

## What the operator path now does

`proofgraph.verification_deployment_v2` composes a candidate from live exact
objects instead of asking an operator to hand-fill a `VerifierProfileV2`.

For native Linux, the composer checks the current executor configuration,
platform, environment manifest, every checker/probe alias, and every regular
file exposed by each alias. It derives the interface, implementation, policy,
checker, registry, acceptance-policy, and baseline-capability identities.

For a Mac-hosted Linux VM, it checks the current host adapter, Darwin identity,
image, bootstrap, guest environment, command registry, protocol/resource
limits, operational checker set, and fixed qualification commands. It derives
the separate Darwin-host profile while retaining the Linux guest identities.

For native Darwin V2, the separate composer checks the exact architecture
executor, launcher/worker/Seatbelt identities, current Darwin environment and
OS build, declared checker/runtime closure, policy, registry, and operational
corpus. It derives a Darwin profile without relabelling either Linux path.

All three candidates:

- are canonical content-addressed records;
- retain the exact semantic `ValidatorRegistry` and `AcceptancePolicy`;
- separate framework/core implementation digests from domain implementation
  digests;
- state `authority_effect: none` and explicitly state that no approval or
  authority-state change occurred; and
- can be exclusively persisted and stability-checked with mode `0400`.

The native Linux candidate additionally retains the complete canonical executor
constructor configuration: policy, executable alias/path/digest bindings,
runtime read/execute files, system read files, launcher/worker identities, and
execution roots. `reconstruct_native_linux_executor_v2` rebuilds checker and
runtime paths from that record. The constructor also observes the current
process's launcher Python and installed worker module, and reconstruction
requires those ambient package identities and the resulting full configuration
bytes to match the retained record exactly. It performs no dependency discovery
or `PATH` lookup.

The native Darwin candidate likewise retains the exact constructor and
environment boundary and is reconstructed only by
`reconstruct_native_darwin_executor_v2`. Its memory contract is monitored/final
peak-RSS acceptance, and its Seatbelt/SBPL dependency is explicitly a
deprecated private interface. Those facts make it baseline-only rather than
high assurance; they are not silently represented as Linux semantics.

The `run_and_export_*_qualification_evidence_v2` functions recompose the
candidate from the current live deployment and require exact candidate
equality before running the existing fixed corpus. They return (and may
exclusively write) a reviewable, authority-inert qualification evidence archive.
They deliberately do not construct a verifier approval.

The experimental native-Linux production-host wrapper described in
[`NATIVE_LINUX_V2_QUALIFICATION_OPERATOR.md`](NATIVE_LINUX_V2_QUALIFICATION_OPERATOR.md)
adds a canonical run request, persisted corpus input, independently authored
runtime-closure review, live pre/post recapture, and a manifest-last retained
evidence directory around that lower-level function. Independence is an
external governance requirement; the review record identifies its author but
does not authenticate that identity. Its manifest records
producer assertions and the operator's defined implementation source-set
digest; neither is a host attestation or an authority decision.

The corresponding Mac-hosted Linux VM producer and reviewer flow is described
in
[`MACOS_VM_V2_QUALIFICATION_OPERATOR.md`](MACOS_VM_V2_QUALIFICATION_OPERATOR.md).
It retains the exact candidate, corpus input, build-review bundle, live VM
qualification archive, and manifest-last completion record. The independent
deployment review stores that exact manifest inside
`ReviewedVerifierDeploymentV4`; it is not a detachable wrapper that later
authority records could discard.

The native Darwin V2 qualification API and its deliberately authority-inert
handoff are described in
[`NATIVE_DARWIN_V2_QUALIFICATION.md`](NATIVE_DARWIN_V2_QUALIFICATION.md).
`run_native_darwin_qualification_v2` produces a reviewed in-memory evidence
bundle which can be exported through the shared qualification archive. The
installed Darwin operator adds a committed candidate, a typed external
runtime-closure review, a persisted corpus input, live pre/post recapture, and
an exact six-member manifest-last publication around that harness. Its
reviewer-side handoff replays the complete publication and embeds the exact
completion manifest in `ReviewedNativeDarwinVerifierDeploymentV2`. Neither
boundary self-approves, alters state, or claims a live production deployment.

Archive import does more than recheck hashes: it reconstructs the fixed suite
and replays retained requests, aliases, nonces, resource limits, input/output
trees, exact channel outcomes, and structural observations. Deployment review
also binds the suite's checker/probe aliases back to the candidate. This
detects internal semantic/structural inconsistency and cross-paired evidence,
but a fully self-consistent transcript can still be fabricated. Replay cannot
by itself prove physical execution; that judgment uses retained live evidence
and the independent reviewer boundary.

`tools/inspect_proofgraph_verifier_v2.py` is read-only. It reparses a candidate,
qualification archive, VM build-review bundle, persisted reviewed deployment,
or individual authority record and prints canonical review data including
policies, component partitions, exact file inventories, and explicit
non-authority fields. Its `review-set` command requires candidate and
qualification identities to agree; for Mac/VM candidates it also requires the
exact build-review bundle and checks the image/bootstrap/host implementation
links. `authority-record` deliberately reports that file presence neither
trusts nor enables an approval. These comparisons remain
authority-inert.

`verification_deployment_review_v2` provides the bounded canonical Linux/VM
reviewed-deployment record and its exclusive persistence APIs; native Darwin
uses its separately versioned exact review record. A separate reviewer binds
the exact completed publication manifest, candidate, qualification archive,
platform-specific custody/closure evidence, and reviewer conclusion without
granting authority. The owner can then use
`issue_verifier_approval_v3` to bind that exact review, one certification
scope, one validity window, and one exact `VerifierRunConfigurationV2` in a
single `VerifierApprovalV3`. The review and approval are distinct records, but
the framework does not require separate reviewer and owner identities.
`verification_authority_ingestion_v2` provides bounded canonical persistence
and loading for the profile, V3 approval, and V3 revocation record types. Its
writer freezes and exactly reads a final-name mode-`0600` inode reserved with
`O_EXCL`, closes write access, and uses the same one-way mode-`0400` commit
gate. It never deletes a name on
failure: incomplete mode-`0600` residues are rejected, while post-gate errors
are preserved and require independent replay. Its resolver
assembly API requires an exact process-sealed
`TrustedVerifierAuthorityStateStoreV3` and never derives trust from loaded
files or caller-provided naked digest sets.

`verification_authority_state_v2` verifies one canonical complete-replacement
snapshot against a detached authenticated checkpoint and emits the only state
capability accepted by the resolver. The operator must obtain the exact newest
checkpoint from a rollback-independent trusted bootstrap channel, authenticate
it with coordinator-only key material, verify the matching snapshot bytes, and
then create the process store. File presence, a self-digest, successful parsing,
or a checkpoint copied from the same rollbackable directory is not that trust
decision.

The V3 state contains currently enabled approval digests, cumulative approval
lifecycles, and trusted approval-wide revocation digests. Each lifecycle is the
half-open interval `[enabled_at, disabled_at)`; a null `disabled_at` is the only
currently enabled form. Removing an approval in an exactly linked successor
closes it permanently. The same approval digest cannot be enabled again; issue
a fresh approval for any later authorization. Historical review checks the
execution timestamp against that exact interval.

## Execution-journal custody

Place each execution-evidence journal under an exact current-user-owned
mode-`0700` directory and retain its returned authenticated checkpoint in a
rollback-independent store before treating the journal as trusted state. On
Darwin, both the parent and journal must be free of extended ACLs. Journal
creation, append, and forward recovery synchronize the file and parent with
`fsync` and, on Darwin, `F_FULLFSYNC`.

Once creation reserves its final mode-`0600` pathname, failure never removes
that inode. A failure before durable initialization leaves an untrusted
incomplete residue; failure after the journal bytes synchronize is ambiguous.
Retain and independently inspect that residue, never delete or reuse the name
as an apparently fresh attempt, and create a new journal at a fresh path. For
an ambiguous append or recovery, use the independently retained prior
checkpoint and the explicit forward-recovery path; successful parsing alone
does not establish the newest trusted state.

The prepared runtime's `execute` method returns a
`ProductionVerifierExecutionResultV2`: its `raw_execution` and
`active_verifier` are not themselves an archiveable validation, audit, or
reproduction issuance. While both live seals still exist, pass those exact
objects and the retained semantic context to `issue_validation_execution_v2`,
`issue_audit_execution_v2`, or `issue_reproduction_v3`. Only then call
`persist_and_journal_execution_evidence_v2` with the resulting issuance.
Supply a caller-held descriptor for the exact private
mode-`0700` archive parent, a previously absent archive name, the journal's
current authenticated checkpoint, and key bytes obtained outside worker and
request custody. The coordinator publishes the archive as an exact
single-link mode-`0400` file before it appends the live archive identity. Hand
the returned checkpoint bytes to rollback-independent storage before advancing
the trusted newest head. If the operation reports that journal commitment may
be visible, retain the archive and use journal forward recovery from the prior
checkpoint; never retry as though the append did not happen.

## Native Linux sequence

1. Install one exact x86-64 or ARM64 Linux environment and create a private
   mode-`0700` execution root plus a dedicated, initially empty mode-`0700`
   qualification directory beneath it.
2. Determine the exact regular-file runtime closure for every checker and the
   qualification probe. Construct exact `ExecutableBindingV2` records and an
   exact `LocalExecutorV2`/`LocalExecutorV2Arm64` from those files.
3. Call `capture_native_linux_verifier_candidate_v2` with explicit semantic
   roles for every critical file and export the exact unexecuted operational
   corpus input archive.
4. Independently inspect the candidate, runtime closure, semantic
   registry/policy, and external closure evidence; then persist the resulting
   `NativePreControlRuntimeClosureReviewV2` outside every execution root.
5. Follow
   [`NATIVE_LINUX_V2_QUALIFICATION_OPERATOR.md`](NATIVE_LINUX_V2_QUALIFICATION_OPERATOR.md)
   to create one canonical request, run preflight, execute the wrapper, and
   independently reopen its six-member manifest-last publication.
6. Transfer that complete publication together with the separately retained
   closure, host/toolchain environment, operator, storage, lifecycle/recovery,
   and monitoring evidence for independent review. Host attestation is a
   separate optional baseline input and is mandatory for high assurance.

`run_and_export_native_linux_qualification_evidence_v2` remains the
lower-level authority-inert harness used by the wrapper. Calling it directly
is useful for development and live CI, but does not provide the wrapper's
request custody, input archive, pre/post recapture, or completed-publication
contract.

## Native Darwin V2 sequence

1. On the intended native ARM64 or x86-64 Mac, use a dedicated non-root account
   with matching nonzero real/effective UID and GID, and create private
   mode-`0700` execution and qualification roots. The process must also have an
   untainted Darwin `issetugid()` history. Select an exact native Python/checker
   runtime and construct `NativeDarwinExecutableBindingV2` records containing
   its complete declared read/execute closure.
2. In a separate reviewed provisioning step, materialize
   `generated_gf2_reproduction_v3_launcher_bytes(exact_python)` and install
   those exact, toolchain-digest-independent bytes under non-writable custody.
   Run `tools/build_generated_gf2_native_darwin_configuration_v2.py` under that
   exact Python with the installed launcher, launcher Python, execution roots,
   complete Python/launcher runtime paths, and explicit coordinator runtime
   files. Retain its mode-`0400` executor configuration and reported
   `runtime_toolchain_manifest_digest`; the tool does not install files, assert
   closure completeness, or create authority.
3. For the selected first ARM64 target, use that exact runtime-toolchain
   manifest digest with
   `tools/build_generated_gf2_operational_corpus_v2.py
   --runtime-toolchain-manifest-digest DIGEST --output ABSENT_PATH` to publish
   the generated-GF(2) positive corpus input. It contains five workflows, five
   commands, and 15 accepted/ordinary-rejected/malformed cases: primary and
   independent statement routes, primary and independent solution routes, and
   an exact dependency-audit route. The registry binds closure V2 and
   reproduction V3, including the exact materialized launcher. The tool
   attaches the Darwin ARM64 target only on that platform and creates no
   profile, candidate, review, or authority.
4. Use `tools/publish_generated_gf2_successor_review_input_v2.py` with that
   committed corpus and the same runtime-toolchain digest. Independently review
   the resulting committed successor manifest and its corpus companion. The
   manifest cross-binds the semantic records, statement, exact case matrix,
   three-record dependency-audit adapter, closure V2 identity, reproduction V3
   issuer/runner/commands, launcher bytes, and runtime toolchain. Publication is
   a review input, not a semantic approval.
5. Reopen and reconstruct the retained configuration, then run the exact
   architecture-specific `NativeDarwinExecutorV2Arm64` capability report.
   Ambient `env`/`PATH` shebangs, additional shebang arguments, symlinked
   interpreters, and missing or extra execute paths fail closed. A passing
   report establishes only the declared baseline controls on that host; it is
   not approval or attestation.
6. Keep the sandbox child launcher's exact path/content identity separate from
   the Python interpreter running the authority coordinator. Declare the
   coordinator executable and its runtime files explicitly through
   `coordinator_runtime_files`; the observed-runtime helper is only a starting
   inventory, not a completeness claim. For the ARM64 GF(2) target, use the
   exact retained `NativeDarwinExecutorDeploymentConfigurationV2` and invoke
   `tools/capture_generated_gf2_native_darwin_candidate_v2.py` with it, the
   committed successor review input, its corpus companion, and the exact same
   repeated `--coordinator-runtime-file` declaration used during configuration
   authoring. The bridge
   reauthors and cross-pairs the inputs, reconstructs the executor, publishes
   and reopens the candidate, and performs a post-publication recapture. It
   rejects substituted aliases, executables, launcher bytes, interpreter,
   toolchain, semantic records, or corpus. Another workload must perform an
   equivalently exact capture with the generic API.
7. Before the producer request exists, author and persist one exact
   `NativeDarwinRuntimeClosureReviewV2`. It binds the candidate's environment
   and configured runtime inventories, at least one declarative closure basis,
   distinct corroborating evidence, and an explicit external baseline
   conclusion. Trace-only discovery cannot satisfy this record.
8. Use `proofgraph-native-darwin-qualification-v2 create-request` to bind the
   candidate, typed closure review, corpus input, exact persistent roots, and
   operator source-set identity. Run `preflight REQUEST`, then `run REQUEST`.
   The latter recaptures the live candidate before and after qualification,
   replays the exported `darwin-native-v2` archive, and commits
   `manifest.json` last in an exact six-member private publication. Transfer
   the completed directory into independent custody and run
   `verify-output PUBLICATION_DIRECTORY` there.
9. Independently retain the exact environment, toolchain closure,
   containment/custody, runner signing, Seatbelt-policy review, operator
   installation/execution, evidence-store durability/custody, lifecycle
   cleanup/recovery, and operational monitoring-plan artifacts. A separate
   reviewer may use
   `proofgraph-native-darwin-deployment-review-v2 review-output
   PUBLICATION_DIRECTORY` with those evidence paths to reacquire the complete
   publication and bind its exact completion manifest into one
   `ReviewedNativeDarwinVerifierDeploymentV2` with conclusion
   `complete-for-baseline`. This record remains authority-inert.
10. Only a later owner-issued `VerifierApprovalV3` plus authenticated state
   enablement can authorize an exact run configuration. Prepare native Darwin
   execution through the production bootstrap and retain its distinct
   `darwin-native` execution origin; never substitute it for a Linux or VM
   approval.

This path is experimental and baseline-only. It does not claim a supported
public Apple sandbox API, kernel-atomic aggregate memory, denial of every
socket/IPC primitive, immutable-host attestation, or a live approved deployment.
No live native-Mac candidate/review/approval/state has been produced by the
repository changes described above, and this runbook makes no production-
approval claim for either Linux route.
See
[`NATIVE_DARWIN_V2_QUALIFICATION.md`](NATIVE_DARWIN_V2_QUALIFICATION.md) for the
exact non-authority boundary.

## Mac-hosted Linux VM sequence

1. Complete the two-phase guest-image observation/final-build process and
   independently review the image-build evidence. The final image manifest and
   bootstrap must bind one another's exact environment/toolchain identities.
2. Provision a dedicated non-root verifier OS account with matching
   real/effective UIDs and no unrelated same-UID process, run the operator
   single-threaded, and provide an
   extended-ACL-free private APFS temporary parent. The adapter installs an
   inherited hard `RLIMIT_NPROC=0` before runner `exec`. That boundary does not
   contain the launchd-managed Virtualization.framework XPC service, so cleanup
   also requires the exact success status emitted after VM stop acknowledgment,
   VM-reference release, scratch removal, and response publication. An
   indeterminate/forced launch, nonzero or invalid result, or failure to
   establish process-group absence preserves workspace residue and fails.
   Never delete or reuse that residue until an operator independently proves
   both complete runner-process absence and release by the VZ XPC service, or
   safely quiesces/reboots the dedicated host; subsequent runs must use fresh
   workspaces.
   Construct `MacOSLinuxVerifierVMHostAdapter` from the final Swift runner,
   kernel, initial ramdisk, read-only root filesystem, and private temporary
   parent on the intended Mac.
3. Call `compose_mac_hosted_linux_vm_verifier_candidate_v2` with the exact
   `LinuxVerifierVMBuildReviewBundleV2`, then persist the returned candidate.
   The candidate binds that package's `bundle_digest` as well as the final
   image manifest. Composition performs no VM boot; retain the build-review
   package separately because it can be substantially larger than the
   candidate lock.
4. Independently inspect the candidate and image-build evidence, then follow
   [`MACOS_VM_V2_QUALIFICATION_OPERATOR.md`](MACOS_VM_V2_QUALIFICATION_OPERATOR.md)
   to create and preflight one exact run request.
5. Run the installed Mac VM qualification operator. This is the first step in
   this sequence that boots the VM; it runs a fresh VM for every qualification
   probe. The exact live adapter derives the baseline lifecycle bundle from the
   successful semantic probe, ordinary nonzero verifier-process probe, and
   target wall-timeout probe. The archive retains each exact request/response,
   case record, and lifecycle report, not only their digests. Patched adapters
   and synthetic fixtures cannot set the live lifecycle fields.
6. Transfer the exact six-member manifest-last publication into an independent
   reviewer-controlled evidence store, then run `verify-output` against that
   copy and inspect it with the external Darwin closure, signing,
   build-provenance, and custody evidence. Host attestation and a second
   independent boot replay are optional baseline inputs; high assurance
   requires both of them plus independent reproducible-build replay evidence.
7. Have the independent reviewer author one private canonical review-input
   record and run the separate deployment-review command against the reviewer
   copy. The resulting
   `ReviewedVerifierDeploymentV4` must retain the exact Mac completion manifest
   and remains authority-inert.

Before the Mac candidate can become a `ReviewedVerifierDeploymentV4`, the
reviewer must also retain the concrete evidence named by
`MacHostRuntimeClosureBasisEvidenceV2` and
`MacBuildProvenanceBasisEvidenceV2`, plus one
`MacRunnerSigningEvidenceV2`. The first covers the exact Darwin dependencies
loaded before VM control (the coordinator Python/runtime plus the
Swift/Foundation/Virtualization runner closure); the second covers the exact
guest kernel, initramfs, root image, compiler/packager, and build recipe supply
chain. The signing record binds the exact runner executable to distinct
external code-signature-assessment and entitlement-manifest evidence. These
records bind evidence digests and a reviewer conclusion—they do not discover
that closure or make a caller-supplied digest true. The evidence artifacts
must be produced, retained, and reviewed outside this schema before passing
`complete-for-baseline`.

The baseline does not require mutating a healthy production image to force
startup, connection, guest-crash, or response-corruption failures. Keep those
as portable runner regressions or run them with a separately reviewed fault
image/helper for optional high assurance. Every high-assurance review does
require host attestation, independent reproducible-build replay evidence, and
a second independent boot replay; sleep/wake, update/rollback, and power-loss
exercises remain optional strengthening. Do not represent any of these as live
merely from caller booleans or a synthetic test transcript.

## Concrete critical-closure readiness gap

The executor proves that every *declared* critical regular file is exact and
that every configured executor-visible file appears in the environment
manifest. It cannot prove that the constructor's `runtime_read_paths` list is
complete for every operational code path. A Python, Lean, solver, or
dynamically linked checker may need a previously unobserved file on an
unexercised path.

This is not a route to silently read unpinned bytes: Landlock grants access
only to the declared exact regular files, so an omitted dependency fails the
constrained run. The gap is primarily operational coverage/availability and
evidence that the actual constrained checker semantics were exercised. It is
not itself an approval decision or a hidden authority gate.

Accordingly every candidate record says:

```text
critical_closure_completeness_proven: false
critical_closure_review_required: true
```

The repository now provides the canonical, installed discovery workflow in
[`NATIVE_LINUX_V2_RUNTIME_CLOSURE_TRACE_EVIDENCE.md`](NATIVE_LINUX_V2_RUNTIME_CLOSURE_TRACE_EVIDENCE.md).
It retains bounded raw `strace -ff -yy` bootstrap and target streams, validates
the descriptor-clean target handoff, derives successful, failed, and unresolved
observations only from that boundary onward, and retains post-trace file
identities. Its schema permanently records
`closure_completeness: not-established`, rejects use as a closure basis, and
has no authority effect. The Linux live lanes retain this third artifact next
to the candidate and qualification archive. Trace launch uncertainty preserves
the private trace directory: do not delete or reuse it until complete
tracer/tracee absence and release of its directory capability are independently
proven, or the capture host is safely quiesced/rebooted; retry with a fresh
trace directory. Before calling a deployment production-ready, the independent
review must still use one of these closed bases and cover the actual constrained
semantics/corpora:

- derive and review a package/build dependency closure, using the canonical
  trace only to locate omissions; or
- build a closed, declarative runtime filesystem whose complete inventory is
  mechanically derived from the image/build graph rather than runtime
  observation.

For the Mac-hosted path, the deterministic image/build graph is the preferred
way to close this readiness gap. For an installed native Linux toolchain, a reviewed
trace plus package/build dependency closure is the practical immediate path.
Merely passing a caller-supplied list to the candidate capture function does
not demonstrate this operational coverage.

## Remaining external/manual gates

After successful candidate capture and live qualification evidence export,
authority is still absent. The repository owner must arrange all of the
following through explicit evidence review, owner approval, authority-state,
and deployment-operation responsibilities. The framework does not introduce
additional authority principals and does not require the deployment reviewer
and approval owner to be different people:

1. review the declared critical closure, constrained corpus coverage, and the
   exact candidate/profile;
2. review the retained semantic/adversarial qualification evidence;
3. persist the canonical platform-specific reviewed deployment (Linux/VM use
   `ReviewedVerifierDeploymentV4`; native Darwin uses
   `ReviewedNativeDarwinVerifierDeploymentV2`);
4. have the owner call `issue_verifier_approval_v3` with that exact review and
   exact `VerifierRunConfigurationV2`, plus the intended certification scope
   and validity window. Durably publish the resulting `VerifierApprovalV3`
   with `write_verifier_authority_record_v2`;
5. have the offline authority controller author the next exactly linked,
   short-leased complete state containing the currently enabled approval
   digests, cumulative `[enabled_at, disabled_at)` lifecycles, and complete
   cumulative trusted `VerifierRevocationV3` set, together with its detached
   checkpoint. Durably publish the returned
   snapshot and checkpoint bytes through an external no-overwrite store, then
   advance the rollback-independent newest-head digest only after both are
   durable. Once an approval is closed it cannot be re-enabled; a later run
   requires a fresh approval;
6. create a fresh execution-evidence journal with
   `create_execution_evidence_journal_v2`, serialize its initial checkpoint,
   and durably install that checkpoint in a different rollback domain before
   accepting the journal as trusted;
7. obtain the independently retained authority-state newest checkpoint digest and
   coordinator-only HMAC key through trusted bootstrap, then call
   `bootstrap_production_verifier_authority_v2` with the exact state bytes,
   reviewed deployments, and authority records. Missing or stale
   state-selected material fails bootstrap; other cross-paired deployment or
   run-configuration material in the selected chain fails no later than
   preparation;
8. prepare the selected native Linux, native Darwin V2, or Mac-hosted Linux VM
   runtime through that bootstrap. It reconstructs the exact deployment and
   resolves one pending approval/run capability;
9. execute the prepared attempt. The runtime claims the capability once and
   supplies the evidence timestamp only after successful execution, post-run
   identity checks, cleanup, and a fresh authority-state recheck. Do not cache
   or reuse it;
10. while the returned raw-execution and active-verifier seals remain live,
    derive the exact `ValidationExecutionIssuanceV2`,
    `AuditExecutionIssuanceV2`, or `ReproductionIssuanceV3` with the matching
    semantic artifact/bundle, policy, registry, workflow, and result-source
    inputs;
11. obtain and canonically parse the independently retained current journal
    checkpoint, then pass it and the live issuance to
    `persist_and_journal_execution_evidence_v2`. The append authenticates that
    checkpoint against the journal and supplied key; and
12. durably install the returned detached checkpoint bytes in the
    rollback-independent journal newest-head store before advancing that head.

The baseline HMAC proves membership in the trusted coordinator's shared-key
domain, not an independent reviewer or operator signature. The key must never
enter a verifier worker, Linux guest, transport envelope, request, authority
record, snapshot directory, or evidence archive. Any holder can author state;
the process store binds the exact key-derived authentication domain and rejects
a successor authenticated under a different key. Do not treat key replacement
as an implicit rotation mechanism; use a separately reviewed authority-domain
transition if rotation is required. Deployments that require the controller to
be cryptographically unable to do
so need an asymmetric/HSM authority design.

No read, parse, inspection, candidate-build, qualification-run, or review
operation modifies external trust state. The record constructors and ingestion
APIs make the chain deployable, but the repository intentionally supplies no
command that self-approves a record or silently edits the trusted/enabled
digest sets. It also does not supply the production daemon, authentication-key
store, durable authority snapshot/checkpoint publisher, or either
rollback-independent newest-head service; those remain deployment-owned
components around these composition APIs.
