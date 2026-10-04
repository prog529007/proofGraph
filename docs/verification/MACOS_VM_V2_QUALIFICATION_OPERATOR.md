# Experimental Mac-hosted Linux VM V2 qualification operator

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

Status: authority-inert evidence tooling on `dev/framework-performance`.
The qualification producer does not issue or complete a deployment review.
The separate reviewer command can persist an authority-inert
`ReviewedVerifierDeploymentV4`; neither command issues a verifier
approval, enables authenticated authority state, changes a claim, or writes
the research journal.

## What this operator binds

`proofgraph.verification_macos_vm_operator_v2` accepts one canonical
`MacHostedLinuxVMQualificationRequestV2`. The request mechanically binds:

- one already-persisted exact `MacHostedLinuxVMVerifierCandidateV2`;
- one `OperationalQualificationCorpusInputArchiveV2` and its decoded corpus;
- the exact `LinuxVerifierVMBuildReviewBundleV2` named by the candidate;
- the image manifest and live host-adapter configuration digests;
- absolute paths and content digests for the Swift runner, kernel, initial
  ramdisk, and root filesystem copied from the candidate;
- the temporary-parent path used for fresh VM runs;
- a previously absent private publication path; and
- the defined producer implementation source-set digest.

The candidate, corpus archive, and build-review bundle are inputs, not things
selected or approved by this operator. Their source files must be mode `0400`,
single-link regular files below trusted, non-shared-writable parents, with no
symlinked path component. The publication parent must be current-user-owned,
non-shared-writable, and safely pinnable. The publication target must not exist
at preflight or run time.

A production host must run the operator under a dedicated, non-root verifier
OS account with matching real/effective UIDs and no unrelated same-UID process.
macOS path execution and ownership checks distinguish UIDs, not mutually
distrustful processes sharing one UID; digest recapture cannot turn a shared
user account into a process-level security boundary. The host adapter performs
a bounded `/bin/ps` observation immediately before launch and accepts only its
own process, its ancestor chain, and already-exited observation helpers for the
current real/effective UID. This is an observational check, so dedicated-account
and host-administration custody remain external requirements.

The temporary parent must be a private, extended-ACL-free APFS directory owned
by that account. Host-configuration profile `/2` binds its path, UID, GID, and
filesystem ID and revalidates them around each run; APFS type itself remains an
external provisioning/attestation fact. The runner, kernel, initial ramdisk,
root filesystem, and temporary-parent custody chains are symlink-free and
extended-ACL-free. The already-loaded adapter file is still directly
digest/ownership/ACL checked, but its package parent-chain custody is explicitly
external evidence because standard macOS installations may carry inherited
parent ACLs. Installed operator CLIs set and restore umask `077` around the
single-threaded operation. The host adapter rejects a root or observably
multi-threaded Darwin launch, then gives the runner child an
inherited hard `RLIMIT_NPROC=0` before `exec`. That no-fork boundary makes
process-group absence sufficient for the runner and any process it could have
created. It does not contain the launchd-managed Virtualization.framework XPC
service. Workspace cleanup is authorized only when the contained runner exits
normally and its exact status proves that Swift reached VM stop acknowledgment,
released its VM reference, removed scratch, and published the bound response.
An interrupted/forced launch, nonzero exit, invalid protocol, or unproven group
absence instead fails closed and preserves the private workspace residue for
external recovery. Never delete or reuse preserved workspace/scratch until an
operator independently proves both complete runner-process absence and release
by the VZ XPC service, or safely quiesces/reboots the dedicated host; every
later run uses a fresh workspace.

## Commands

Use the exact reviewed package interpreter with isolated Python startup. The
package also installs convenient `proofgraph-macos-vm-qualification-v2` and
`proofgraph-macos-vm-deployment-review-v4` console aliases for development and
inspection. Generated console wrappers do not supply Python `-I`; they are not
equivalent to the production invocations below and are not qualification or
review startup boundaries.

```console
/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_macos_vm_operator_cli_v2 \
  create-request \
  --candidate /secure/candidates/mac-vm-candidate-v2.json \
  --corpus-input-archive /secure/corpus/production-corpus-input-v2.json \
  --build-review-bundle /secure/build/vm-build-review-v2.json \
  --publication-directory /secure/evidence/mac-vm-run-0001 \
  --request-output /secure/operator/mac-vm-request-v2.json

/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_macos_vm_operator_cli_v2 \
  preflight /secure/operator/mac-vm-request-v2.json

/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_macos_vm_operator_cli_v2 \
  run /secure/operator/mac-vm-request-v2.json

/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_macos_vm_operator_cli_v2 \
  verify-output /secure/evidence/mac-vm-run-0001

# Transfer the exact six-member directory through the reviewed evidence-store
# procedure, then replay the reviewer-controlled copy.
/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_macos_vm_operator_cli_v2 \
  verify-output /secure/reviewer/evidence/mac-vm-run-0001

/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_macos_vm_deployment_review_cli_v2 \
  review-output /secure/reviewer/evidence/mac-vm-run-0001 \
  --review-input /secure/reviews/mac-vm-run-0001-review-input.json \
  --review-output /secure/reviews/mac-vm-run-0001-reviewed-deployment.json
```

The request-output parent must already be current-user-owned,
non-shared-writable, and free of symlinked path components, and the request
target must be absent. `create-request`
strictly parses and cross-pairs the three persisted inputs,
copies their exact identities, and exclusively writes a canonical mode-`0400`
request. It does not execute a VM or make a closure, signing, provenance, or
reviewer conclusion.

`preflight` reconstructs the existing Mac host adapter from the candidate,
rehashes its exact host files through the adapter's existing checks, replays
the corpus and build-review bundle, recomposes the candidate, requires exact
candidate equality, confirms that the publication target remains absent, and
rechecks the producer source-set identity at the return boundary. It executes
no qualification command.

`run` repeats preflight and then:

1. creates the previously absent publication directory as mode `0700`;
2. retains private mode-`0400` copies of the request, candidate, corpus-input
   archive, and build-review bundle;
3. calls the existing live Mac-hosted Linux VM operational and baseline
   qualification harness, which requires retained live lifecycle evidence;
4. retains, rereads, imports, structurally/semantically replays, and checks the
   qualification archive against the exact candidate;
5. rereads all three external source records and independently reconstructs
   the adapter and candidate after the VM run;
6. rechecks the producer implementation identity; and
7. writes `manifest.json` last as the sole positive completion record, then
   fsyncs and identity-revalidates the complete pinned snapshot.

Each VM boot uses an unpredictable mode-`0700` workspace pinned together with
its parent. Cleanup inventories at most the fixed known request, launch,
response, scratch, and staged-runner names through the directory descriptor and
removes only exact current-user-owned single-link regular files. It never calls
recursive path deletion. A substituted workspace, extended ACL, special file,
or unexpected member is preserved and fails the operation for operator review.

A completed publication has exactly these six members:

```text
build-review.json
candidate.json
manifest.json
operational-corpus-input-v2.json
qualification.tar
request.json
```

The manifest binds the request, candidate, corpus input archive and decoded
corpus, build review, image, host configuration, qualification archive and its
internal manifest, qualification report, retained live lifecycle report, and
the exact path/role/digest/size/mode inventory of every non-manifest member.
Every authority-effect field remains `none` or `false`.

The final `manifest.json` name is reserved directly with `O_EXCL` at mode
`0600`. The producer writes and durably syncs the bytes, performs repeated
descriptor-bound readback, closes the writable descriptor, and reruns every
acceptance-critical source, input, inventory, and parent check. Changing the
same single-link inode to mode `0400` is the logical commit; the producer then
requires APFS `F_FULLFSYNC` for the file and directory and revalidates the exact
snapshot. Extended ACLs on all custody-bound files and directories are rejected.
Publication inventory scans remain bounded.

No failure path unlinks a name. A failure before the mode gate leaves a
mode-`0600` incomplete manifest that official readers reject. A failure at or
after the gate preserves the mode-`0400` record and reports an ambiguous result
for independent replay. Never resume, delete automatically, or overwrite that
directory; preserve it and create a new request naming a fresh path.

`verify-output` safely pins any private copy of the completed directory,
requires the exact six-member inventory and mode/link constraints, reparses all
canonical records, replays the corpus, build review, qualification archive and
live lifecycle bundle, and checks every request/manifest/candidate binding.
The request's original publication path is producer provenance, not a ban on
copying the exact package to an independent reviewer or evidence store.

## Manifest-bound deployment-review handoff

`acquire_macos_vm_qualification_publication_v2` is the reviewer-side acquisition
API. It returns the exact request, candidate, corpus, build-review bundle,
qualification archive/report, output manifest, and all member digests only
after a complete pinned replay. It remains authority-inert.

`verification_macos_vm_deployment_review_v2` adds the independent acquisition
boundary. It acquires and re-derives every member, passes the exact candidate,
build bundle, qualification archive, and completion manifest to the generic
review constructor, and reacquires the publication after record construction.
`ReviewedVerifierDeploymentV4` requires the canonical Mac manifest for a
Mac candidate and cross-binds its candidate, build, image, host configuration,
corpus, archive, report, lifecycle, and independently derivable artifact
identities. It also requires `MacRunnerSigningEvidenceV2`, which binds the
exact candidate runner executable digest to distinct external code-signature
assessment and exact entitlement-manifest evidence digests. Native reviews
reject both Mac-only fields. Because the manifest is nested
inside the reviewed deployment, a later `VerifierApprovalV3` cannot retain the
deployment-review digest while discarding the manifest-last package binding.

That owner-issued approval is the next authority record: it binds this exact
review, one certification scope, validity window, and run configuration.
Authenticated V3 state may then enable it with the half-open lifecycle
`[enabled_at, disabled_at)`. Closing the lifecycle is terminal for that
approval digest, so later authorization requires a fresh approval. A trusted
`VerifierRevocationV3` applies approval-wide according to its effective time.
The review and approval remain authority-inert until state selects the
approval, and the framework does not mandate different reviewer and owner
identities.

This creates the experimental `/4` reviewed-deployment identity while the Mac
runtime-closure identity remains `/3`. The private Mac reviewer-input wire
record also rotates from `/2` to `/3`, because embedding mandatory typed host
containment evidence and five categorized operational-evidence identities is an
incompatible schema change. Earlier reviewed
deployments and reviewer inputs intentionally fail current parsing and must be
regenerated from retained source evidence. No such deployment was approved or
enabled, so the rotation neither reinterprets nor relocks an
authority-bearing historical record.

The outer Mac candidate record remains
`proofgraph.mac-hosted-linux-vm-verifier-candidate/2`, but this explicitly
pre-production line now requires nested host-configuration `/2`. Earlier `/2`
candidates containing host-configuration `/1` intentionally fail current
parsing and must be regenerated; they were authority-inert, no production
approval or authority-state enablement exists for them, and their implementation
source identities changed with this containment work in any event. A public or
authority-bearing candidate generation must not make another incompatible
cutover under the same outer record type.

The external reviewer supplies one canonical private
`MacOSVMDeploymentReviewInputV3`. It binds the candidate and output-manifest
digests, reviewer identity/time/conclusion/statement, Darwin runtime-closure
bases and evidence, typed runner-signing/entitlement evidence, guest
build-provenance bases and replay evidence, optional independent boot replay,
mandatory typed host-containment evidence, five categorized operational
evidence artifacts, and optional baseline host attestation. High assurance
requires host attestation plus independent reproducible-build and boot replay
evidence. Construct it with the
review API, call `.with_digest().to_bytes()`, and place the bytes through the
reviewer's durable no-overwrite evidence store as a current-user-owned,
single-link mode-`0400` file below a mode-`0700` parent. The producer must not
author this independent input.

There is intentionally no repository CLI that authors reviewer judgment. The
reviewer constructs the record from independently retained facts using
`MacOSVMDeploymentReviewInputV3` and the enums/evidence models in
`verification_deployment_review_v2`. Supply all of these exact fields:

- `candidate_digest` and `qualification_output_manifest_digest`, whose values
  are the candidate digest and the replayed manifest's
  `output_manifest_digest`;
- `reviewer_conclusion`, `reviewed_by`, `reviewed_at`, and
  `reviewer_statement`; the conclusion must match the candidate assurance
  tier, identity and statement must be nonempty and trimmed, and the timestamp
  must be RFC 3339 UTC ending in `Z`;
- `host_runtime_closure_basis_evidence`, a nonempty basis-sorted tuple of distinct
  `MacHostRuntimeClosureBasisEvidenceV2` records and a nonempty sorted unique
  `host_runtime_closure_evidence_digests` tuple;
- `runner_signing_evidence`, one `MacRunnerSigningEvidenceV2` whose
  `vm_runner_executable_digest` equals the candidate image manifest and whose
  distinct `code_signature_assessment_evidence_digest` and
  `entitlement_manifest_digest` name the independently retained signing review
  and exact entitlement set;
- `host_containment_evidence`, one digest-valid
  `MacHostContainmentEvidenceV2` bound to this exact candidate and host
  configuration. Its four distinct evidence digests cover dedicated service
  credential custody, same-UID process exclusivity, private APFS storage
  custody, and symlink-free launch-artifact parent-chain custody. Live policy
  additionally rejects extended ACLs on the launch-artifact and temporary-parent
  chains; adapter-package parent-chain custody remains external evidence. The four required
  policy assertions are fixed true and the record has no authority effect;
- `host_environment_evidence_digest`,
  `operator_installation_execution_evidence_digest`,
  `evidence_storage_durability_custody_digest`,
  `lifecycle_cleanup_recovery_evidence_digest`, and
  `operational_monitoring_plan_digest`, five distinct artifacts covering the
  exact host/toolchain environment, installed operator execution boundary,
  evidence-store durability/custody, cleanup and recovery exercises, and the
  monitoring/response plan;
- `build_provenance_basis_evidence`, a nonempty basis-sorted tuple of distinct
  `MacBuildProvenanceBasisEvidenceV2` records, plus sorted unique independent
  `independent_build_replay_evidence_digests` and
  `independent_boot_replay_evidence_digests`; baseline requires build replay
  exactly when its selected basis claims it and makes boot replay optional,
  while high assurance requires independent reproducible-build and boot
  replay evidence; and
- `host_attestation_digest=None` for baseline when policy does not require it,
  or the exact attestation digest when supplied; high assurance requires it.

Call `.with_digest()`, serialize only with `.to_bytes()`, and have the
reviewer's evidence store publish those bytes without overwrite. Do not hand
edit the JSON or copy a producer-authored conclusion. The review-input parent
and review-output parent must already exist, be current-user-owned mode `0700`
directories; both final paths must be absent. Input, output, and the reviewer
publication copy must be pairwise path-disjoint.

The publication and review writers require a local filesystem with reliable
exclusive creation and durable file/directory sync semantics. On Darwin they
require successful `fsync` plus `F_FULLFSYNC` and reject extended ACL custody;
APFS is the required production target pending qualification of an exact host.
The current implementation checks the required durability and ACL operations;
filesystem identity remains a host-attestation/provisioning fact. FAT/exFAT
and network filesystems without those guarantees are unsupported.

The installed review CLI pins that input and its parent for the complete
operation; requires input, publication, and output paths to be pairwise
disjoint; rechecks the input bytes after review; and exclusively publishes one
mode-`0400` `ReviewedVerifierDeploymentV4` through the mode-gated writer.
Its standard output is only a bounded authority-inert digest/status summary.
It still does not issue an approval or change authority state.

## External reviewer facts not produced here

The exact candidate and publication do not establish these external facts:

- the Swift runner's accepted code signature, designated requirement, signing
  identity/team, hardened-runtime/notarization state, and exact entitlement set
  (including the Virtualization.framework entitlement); the typed signing
  record binds the digests of that external evidence but does not produce it;
- the Darwin runtime and dynamic-library closure, Apple OS build provenance,
  and the exact Mac host identity covered by retained qualification evidence;
- independent build provenance or reproducible-build evidence for the final
  guest kernel, initramfs, root filesystem, and runner binary;
- independent boot replay evidence beyond the producer's retained live run;
- the independently retained bytes named by the five mandatory host,
  operator-installation, storage/custody, lifecycle/recovery, and monitoring
  evidence digests, plus trustworthy clock and reviewer authentication;
- the external reviewer conclusion, owner approval, and rollback-independent
  authority state.

Those inputs belong to the existing external Mac deployment-review boundary.
Do not derive them from producer assertions or fabricate them in CI.

## CI and live operation

A live CI/operator lane must run only on an explicitly provisioned Mac host
with the exact candidate, corpus archive, build-review bundle, Swift runner,
kernel, initramfs, and root filesystem. Hosted portable CI can test publication
fault boundaries with the existing live execution seams mocked, but it cannot
claim runner signing, host closure, real boot qualification, or production
equivalence.

Portable and native-Darwin CI exercise the producer, manifest publication,
independent replay, nested deployment-review binding, reviewer-input custody,
and output-writer fault boundaries with the live VM execution seam mocked.
Those tests deliberately do not synthesize the missing external reviewer facts
listed above.
