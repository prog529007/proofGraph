# Experimental native Linux V2 qualification operator

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

Status: authority-inert evidence tooling on `dev/framework-performance`.
Running this workflow does not create a reviewed deployment, issue or enable a
verifier approval, alter authenticated authority state, upgrade a claim, or
write the research journal.

## Linux runtime compatibility

Linux executor configuration profile `/3` distinguishes exact regular-file
reads from optional `ExecutableBindingV2.runtime_list_paths`. The latter grants
Landlock `READ_DIR` only: directory names, including descendant directory names,
are visible, but unbound file contents and executables remain inaccessible.
Every listed directory must contain an exact bound runtime read file; its
path, inode, owner and mode are retained, rechecked and reconstructed with the
configuration. The default is empty. Filesystem-based Python imports generally
need explicit listing grants as well as the exact stdlib and extension files.
Do not put runtime directories into `runtime_read_paths` or staged input trees.

All `ioctl` calls remain blocked with `EACCES`, allowing CPython's close-on-exec
fallback to `fcntl`. `prlimit64` permits only read-only queries of the calling
process (`pid=0`, `new_limit=NULL`); mutations, explicit process lookups and the
legacy `setrlimit` syscall are denied. These rules apply to both native Linux
architectures and are tested with actual compiled and Python targets.

The new profile and changed implementation digest invalidate old Linux V2
deployment configurations; they do not migrate approvals. Capture and qualify
fresh evidence before seeking a new deployment review. V1, Darwin, research
campaign defaults and authenticated authority state are unchanged. Never
replace the code or runtime files underneath a running pinned deployment.

## Required inputs

The live operator in
`proofgraph.verification_native_linux_operator_v2` accepts one canonical
`NativeLinuxQualificationRequestV2`. The request explicitly binds:

- a persisted `OperationalQualificationCorpusInputArchiveV2`, including its
  archive and corpus identities;
- a persisted `NativePreControlRuntimeClosureReviewV2`, including its exact
  independently reviewed candidate identity;
- every critical-file role, absolute path, and content digest;
- checker and probe aliases, candidate domain-component identities, and the
  profile identity;
- every persistent executor root, a private persistent qualification root
  beneath one of them, and a distinct initial publication directory outside
  every executor root; and
- the defined implementation source-set digest expected to produce the
  retained evidence.

The runtime-closure review must already exist. The operator never calls
`review_native_pre_control_runtime_closure_v2` and therefore cannot turn its
own file observations into a closure conclusion. A reviewer must base that
record on a declarative image closure or package-dependency closure and retain
the digest-identified external evidence before the live run is requested.
The review stores those digests, not the evidence bytes or storage locators,
and the six-file operator publication does not copy that external evidence.
Custody and reviewer authentication therefore remain separate operational
requirements.

The separate
[`NATIVE_LINUX_V2_RUNTIME_CLOSURE_TRACE_EVIDENCE.md`](NATIVE_LINUX_V2_RUNTIME_CLOSURE_TRACE_EVIDENCE.md)
workflow can produce bounded, content-addressed `strace` discovery evidence
for that investigation. It permanently records that completeness is not
established and is unrepresentable as an accepted closure basis. A reviewer
may use it to find omissions, but must still retain a declarative image or
package-dependency closure before authoring the pre-control review used here.

`write_native_runtime_closure_review_v2` can exclusively persist an
already-created review record as a private mode-`0400` file. It does not call
the review constructor or make the external conclusion it stores.

`create_native_linux_qualification_request_v2` is only a mechanical request
builder. It validates the canonical review record and corpus archive and copies
their identities; it does not inspect the external evidence named by the
review, discover a closure, select a corpus, or make a reviewer conclusion.

## Commands

Use the exact installed ProofGraph package with isolated Python startup and
provide normalized absolute paths. The package also installs a convenient
`proofgraph-native-linux-qualification-v2` console command for development and
inspection. A generated console wrapper does not supply Python `-I`; it is not
equivalent to the production invocation below and is not the qualification
startup boundary.

```console
python3.14 -I -m proofgraph.verification_native_linux_operator_cli_v2 \
  create-request \
  --runtime-closure-review /secure/review/native-runtime-closure-v2.json \
  --corpus-input-archive /secure/corpus/production-corpus-input-v2.json \
  --qualification-root /srv/proofgraph/execution/qualification \
  --publication-directory /secure/evidence/native-linux-run-0001 \
  --request-output /secure/operator/native-linux-request-v2.json

python3.14 -I -m proofgraph.verification_native_linux_operator_cli_v2 \
  preflight /secure/operator/native-linux-request-v2.json

python3.14 -I -m proofgraph.verification_native_linux_operator_cli_v2 \
  run /secure/operator/native-linux-request-v2.json

# After an independently controlled, exact transfer of the completed six-file
# publication into the reviewer evidence store:
python3.14 -I -m proofgraph.verification_native_linux_operator_cli_v2 \
  verify-output /secure/reviewer-evidence/native-linux-run-0001

python3.14 -I \
  -m proofgraph.verification_native_linux_deployment_review_cli_v2 \
  review-output /secure/reviewer-evidence/native-linux-run-0001 \
  --review-input /secure/reviews/native-linux-run-0001-review-input.json \
  --review-output /secure/reviews/native-linux-run-0001-review.json
```

The installed reviewer command is
`proofgraph-native-linux-deployment-review-v4`. It is deliberately separate
from `proofgraph-native-linux-qualification-v2`: the evidence producer cannot
make or default the external reviewer's conclusion, identity, time, or
statement. The reviewer first authors a canonical
`NativeLinuxDeploymentReviewInputV2` outside the producer boundary. In
addition to the candidate, completion-manifest, and pre-control closure-review
identities, that record requires five distinct retained evidence digests:

- the exact host/kernel/OS/runtime/toolchain environment;
- operator installation and execution;
- evidence-store durability and custody;
- lifecycle cleanup and recovery exercises; and
- the operational monitoring plan.

An optional baseline host-attestation digest is separate from all five; it is
mandatory when the reviewed candidate claims the high-assurance tier. The
record is authority-inert, must be published as an exact mode-`0400` file below
a private mode-`0700` reviewer directory, and is pinned and reread across
review-output publication. The CLI does not offer flags that would let the
evidence producer improvise those facts at review time.

The repository-local
`tools/run_native_linux_verifier_qualification_v2.py` launcher is retained for
locked-checkout development. It is not the production installation boundary.

`create-request` safely reads the two pre-existing persisted records, fully
reviews the corpus closure, validates the closure-review record and its exact
candidate binding, mechanically binds their identities and the supplied roots,
and exclusively writes one mode-`0400` canonical request. It does not validate
the semantics of the closure review's separately retained external evidence,
capture a candidate, run qualification, or make a reviewer conclusion.

`preflight` reconstructs the executor from the reviewed candidate, imports and
reviews the persisted corpus, rechecks the private roots, recaptures the live
candidate, and requires exact equality with the independently reviewed
candidate. It performs no qualification execution and creates no output.

`run` repeats that preflight and then:

1. creates the previously absent publication directory as mode `0700`;
2. retains mode-`0400` copies of the request, closure review, corpus input
   archive, and recaptured candidate;
3. runs the existing native Linux operational and baseline qualification
   harnesses under the explicit persistent roots;
4. persists, rereads, imports, semantically/structurally replays, and rechecks
   the qualification archive against the exact candidate;
5. recaptures the candidate and rereads both external inputs after the run;
6. writes the content-addressed output manifest last as the sole positive
   completion record, durably syncs the directory, and reviews the completed
   package through one pinned directory snapshot.

A failed run may leave its private publication directory for diagnosis, but it
cannot contain a successfully published manifest unless all earlier members
were already durable. The operator never overwrites or resumes a publication
directory; after a failure, preserve that directory for diagnosis and create a
new request naming a new publication path.
A completed directory has exactly:

```text
candidate.json
manifest.json
operational-corpus-input-v2.json
qualification.tar
request.json
runtime-closure-review.json
```

After the producer completes the package, transfer the exact six-member
directory into storage controlled by the independent reviewer; do not run the
review command against the producer's mutable custody path. `verify-output`
then pins that reviewer-controlled private directory snapshot, requires the exact
inventory, rehashes every member with role-specific size bounds, reparses the
request/review/candidate, imports the corpus, replays the qualification archive,
and checks every manifest-to-evidence binding. The content-addressed package may
be relocated after publication; the request's publication path records where
the producer initially wrote it, not where a reviewer must retain it.

The manifest explicitly labels its recapture and reread facts as producer
assertions, while the retained request defines the manifest as the completion
record. It also binds the operator's defined implementation source-set digest.
An offline replay can validate the retained bytes and their internal consistency;
it does not require the reviewer's current checkout to match that historical
producer digest. It also cannot prove which process ran, when operations
occurred, or that the selected storage is nonvolatile. Those claims require
separately retained producer source plus reviewed host environment, operator,
storage/custody, lifecycle/recovery, and monitoring evidence. This verification
is evidence review only; a separate
trusted reviewer and authority workflow remain necessary before any verifier
can authorize claim upgrades.

## Authority-inert deployment-review handoff

`verification_native_linux_deployment_review_v2` is the reviewer-side bridge
from one completed six-member publication to
`ReviewedVerifierDeploymentV4`. It replays the exact publication before and
after independently acquiring every member, strictly reimports the retained
corpus and qualification archive, checks every available candidate, report,
closure, corpus, root, role, digest, size, and mode binding, and replays the
publication once more after constructing the review. The reviewed deployment
stores the complete canonical `NativeLinuxQualificationOutputManifestV2`, not
only the candidate and qualification-archive identities. That preserves the
producer-request, implementation, input-custody, execution-root, and completion
identities and assertions under the deployment-review digest.

The API returns only `ReviewedVerifierDeploymentV4`. It does not issue a
`VerifierApprovalV3`, change authority state or claim status, or write a
journal entry. The public acquisition snapshot is likewise
explicitly authority-inert and is not accepted as review input; callers must
use the publication path so the package is replayed again.

The next authority step, outside this operator, is one owner-issued
`VerifierApprovalV3` binding the exact reviewed deployment, certification
scope, validity window, and run configuration. Authenticated V3 state may then
enable that approval. Its lifecycle is `[enabled_at, disabled_at)`; once a
successor state supplies `disabled_at`, that approval is closed permanently
and later authorization requires a fresh approval. A trusted
`VerifierRevocationV3` can invalidate the approval according to its effective
time. None of those steps changes the authority-inert qualification evidence.

The CLI exclusively creates one mode-`0400` review file. Its resolved output
path, reviewer-input path, and publication must be pairwise disjoint; both
reviewer-input and output parents must be current-user-owned mode-`0700`
directories. Pinned parent and input descriptors are held and rechecked
throughout review and publication. The writer
reserves the final name with `O_EXCL` at mode `0600`, writes and durably syncs
the complete bytes, performs repeated descriptor-bound readback, and closes
the writable descriptor. All acceptance-critical input, source-set, inventory,
and parent checks run again before `fchmod` changes the same pinned inode to
mode `0400`; that one-way mode transition is the logical commit. The writer
then syncs and revalidates the file and parent. On Darwin, the shared primitive
also rejects extended ACLs and requires `F_FULLFSYNC` after `fsync`.

No failure path deletes a pathname. A precommit failure preserves an
unreadable-by-contract mode-`0600` residue; a failure at or after the commit
gate preserves a potentially valid mode-`0400` record and reports an ambiguous
outcome that must be independently reopened. Official readers accept only an
exact current-user-owned, single-link mode-`0400` file. Never retry at the same
name: retain the residue and use a fresh private output path. The filesystem
must provide exclusive create plus durable file and directory sync semantics
(for example, ext4 or APFS); unsupported network/FAT-style stores are not a
production evidence boundary.

### Experimental identity rotation

Requiring categorized native host, operator, evidence-storage,
lifecycle/recovery, and monitoring evidence in
`ReviewedVerifierDeploymentV4` intentionally rotates new deployment-review
digests. Experimental `/2` and `/3` reviewed-deployment records are retired and
are not accepted or reinterpreted by the `/4` parser. No production authority
evidence existed under those identities.

`verification_deployment_review_v2.py` is also a member of the qualification
operator's defined implementation source set. Consequently this schema change
rotates `native_linux_qualification_operator_v2_implementation_digest()` and
new request digests even though the live producer module and its artifact set
were not changed. Regenerate unexecuted experimental requests against the new
source-set identity. Already completed historical publications remain
replayable and reviewable because output verification validates their retained
producer digest rather than substituting the reviewer's current checkout.

## Deliberate remaining external gates

This module makes durable, exclusive publication possible at an
operator-selected path, but cannot establish that the selected filesystem is
persistent storage. It also does not provide the production inputs. An operator
still needs:

- one frozen Linux host/runtime/toolchain deployment;
- a real production validator registry, policy, and operational corpus input
  archive rather than the synthetic CI corpus;
- retained declarative runtime-closure evidence and an independent closure
  review bound to the exact candidate;
- reviewed nonvolatile storage plus the required host/operator implementation
  evidence; the separate host-attestation digest is optional at baseline and
  required for high assurance; and
- the explicit deployment-review handoff described above, an owner-issued
  `VerifierApprovalV3`, rollback-independent V3 authority state and approval
  lifecycle/revocation handling, lifecycle/recovery evidence, and operational
  monitoring.

Portable CI exercises the complete publication and replay path with only the
three Linux-live seams mocked. The Linux live lanes still exercise the
lower-level qualification harness, not this complete wrapper, because the
repository does not contain an independently reviewed production closure basis.
CI must not fabricate that conclusion merely to make the wrapper run live.

Do not treat a successful operator manifest as any of those external decisions.

## Filesystem prerequisites

Execution roots, the qualification directory, and a completed publication
must be current-user-owned mode-`0700` directories. The qualification
directory must already exist, be a strict descendant of an execution root, and
be empty before and after the run. Closure, corpus, and request files are exact
mode-`0400`, single-link regular files under trusted, non-shared-writable
parents with no symlinked path component. The publication parent must be
current-user-owned and non-shared-writable, the publication path must not yet
exist, and all external-input and publication paths must be outside every
execution root.

The deployment-review CLI additionally requires a current-user-owned
mode-`0700` review-output parent. The review-output path must not exist and must
be neither inside, equal to, nor an ancestor of the completed publication.
